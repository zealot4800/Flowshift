"""Raw-capture reader: PCAP/PCAPNG -> labelled bidirectional flows of packets.

Every packet row is (time_ns, direction, ip_bytes, ip_header_bytes,
transport_payload_bytes); direction 0 is the side that sent the first packet.
"""
from collections import defaultdict
from pathlib import Path
import struct

import numpy as np

LINK_OFFSETS = {1: 14, 113: 16, 276: 20, 12: 0, 101: 0, 228: 0, 229: 0}

# Service category of each capture, by case-insensitive file-name prefix.
ISCX_CATEGORIES = {
    'CHAT': ('aim_chat', 'aimchat', 'facebook_chat', 'facebookchat', 'hangouts_chat', 'hangout_chat',
             'icq_chat', 'icqchat', 'skype_chat', 'gmailchat'),
    'STREAMING': ('netflix', 'spotify', 'vimeo', 'youtube'),
    'FT': ('ftps', 'sftp', 'scp', 'skype_file', 'skype_files'),
    'VOIP': ('facebook_audio', 'hangouts_audio', 'skype_audio', 'voipbuster'),
}


def read_flows(path):
    """Group the TCP/UDP packets of one capture into bidirectional 5-tuple flows."""
    from scapy.utils import RawPcapReader

    flows = defaultdict(list)
    with RawPcapReader(str(path)) as capture:
        for raw, metadata in capture:
            link = getattr(metadata, 'linktype', getattr(capture, 'linktype', None))
            if link not in LINK_OFFSETS:
                raise ValueError(f'{path}: unsupported capture link type {link}')
            offset = LINK_OFFSETS[link]
            if link == 1:
                kind = int.from_bytes(raw[12:14], 'big')
                while kind in (0x8100, 0x88a8):
                    kind = int.from_bytes(raw[offset + 2:offset + 4], 'big')
                    offset += 4
                if kind not in (0x0800, 0x86dd):
                    continue
            elif link in (113, 276):
                field = 14 if link == 113 else 0
                if int.from_bytes(raw[field:field + 2], 'big') not in (0x0800, 0x86dd):
                    continue
            raw = raw[offset:]
            if len(raw) < 20:
                continue
            version = raw[0] >> 4
            if version == 4:
                size = int.from_bytes(raw[2:4], 'big')
                header, protocol = (raw[0] & 15) * 4, raw[9]
                source, destination = raw[12:16], raw[16:20]
                if int.from_bytes(raw[6:8], 'big') & 0x1fff:
                    continue  # later IP fragments carry no ports
            elif version == 6 and len(raw) >= 40:
                size, header, protocol = 40 + int.from_bytes(raw[4:6], 'big'), 40, raw[6]
                source, destination = raw[8:24], raw[24:40]
            else:
                continue
            # Captures may truncate packets; lengths come from the IP header.
            if protocol not in (6, 17) or header < 20 or len(raw) < header + (14 if protocol == 6 else 8):
                continue
            ports = struct.unpack_from('!HH', raw, header)
            transport = (raw[header + 12] >> 4) * 4 if protocol == 6 else 8
            if transport < 8 or header + transport > size:
                continue
            endpoints = (source, ports[0]), (destination, ports[1])
            key = (version, protocol, *sorted(endpoints))
            if hasattr(metadata, 'sec'):
                timestamp = metadata.sec * 10**9 + metadata.usec * (1 if capture.nano else 1000)
            else:
                timestamp = round(((metadata.tshigh << 32) | metadata.tslow) * 10**9 / metadata.tsresol)
            flows[key].append((timestamp, int(endpoints[0] != key[2]), size, header, size - header - transport))
    result = {}
    for key, packets in flows.items():
        packets = np.asarray(sorted(packets), dtype=np.int64)
        packets[:, 1] ^= packets[0, 1]
        result[key] = packets
    return result


def captures(root, dataset):
    """Yield (environment, category, path) for every labelled capture under `root`."""
    root = Path(root).expanduser()
    paths = sorted(p for pattern in ('*.pcap', '*.pcapng') for p in root.rglob(pattern))
    for path in paths:
        if dataset == 'vnat':
            yield path.parent.parent.name, path.parent.name, path
            continue
        stem = path.stem.lower()
        environment = 'VPN' if stem.startswith('vpn_') else 'Non VPN'
        stem = stem.removeprefix('vpn_')
        for category, prefixes in ISCX_CATEGORIES.items():
            if stem.startswith(prefixes):
                yield environment, category, path
                break


# ---- Flow windows, features and splits -------------------------------------
MTU = 1500
WINDOW_SECONDS, WINDOW_PACKETS, MIN_PACKETS = 15., 5000, 8  # 5000-packet traces as in the Minos evaluation
MIN_FLOW_SHARE = .05         # a flow must carry this share of its capture's bytes
WINDOWS_PER_CAPTURE = 300
BACKGROUND_PORTS = frozenset((53, 67, 68, 123, 137, 138, 1900, 5353, 5355))
SPLITS = ('train', 'val', 'test')
SIZE_BINS = (0, 100, 200, 400, 800, 1200, 1400, MTU + 1)
QUANTILES = (10, 25, 50, 75, 90)


def wire_packets(packets):
    """(time_ns, direction, ip_bytes) rows; offload-merged packets are re-cut at the MTU."""
    large = packets[:, 2] > MTU
    if not large.any():
        return packets[:, :3]
    headers = packets[:, 2] - packets[:, 4]
    counts = np.where(large, -(-packets[:, 4] // np.maximum(1, MTU - headers)), 1)
    rows = np.repeat(packets[:, :3], counts, axis=0)
    last = np.cumsum(counts) - 1
    rows[:, 2] = np.repeat(np.where(large, MTU, packets[:, 2]), counts)
    rows[last[large], 2] = (packets[large, 2] - (counts[large] - 1) * (MTU - headers[large]))
    return rows


def windows(packets):
    """Consecutive windows of one flow, closed by time span or packet count."""
    start, times = 0, packets[:, 0]
    for end in range(1, len(packets) + 1):
        if end == len(packets) or end - start >= WINDOW_PACKETS or times[end] - times[start] >= WINDOW_SECONDS * 1e9:
            if end - start >= MIN_PACKETS:
                window = packets[start:end].copy()
                window[:, 0] -= window[0, 0]
                yield window
            start = end


def capture_windows(path):
    """Windows of a capture's main flows as (flow_index, split, packets), evenly thinned.

    Later, non-overlapping time segments of each flow are held out: the first
    70% of a flow's windows train, the next 15% validate and the last 15% test.
    """
    flows = read_flows(path)
    total = sum(int(p[:, 2].sum()) for p in flows.values()) or 1
    result = []
    for index, (key, packets) in enumerate(sorted(flows.items(), key=lambda item: -int(item[1][:, 2].sum()))):
        if packets[:, 2].sum() < MIN_FLOW_SHARE * total:
            break
        if key[2][1] in BACKGROUND_PORTS or key[3][1] in BACKGROUND_PORTS:
            continue
        result.extend((index, window) for window in windows(wire_packets(packets)))
    if len(result) > WINDOWS_PER_CAPTURE:
        result = [result[i] for i in np.linspace(0, len(result) - 1, WINDOWS_PER_CAPTURE).round().astype(int)]
    counts, seen, output = defaultdict(int), defaultdict(int), []
    for index, _ in result:
        counts[index] += 1
    for index, window in result:
        position = seen[index] / counts[index]
        seen[index] += 1
        split = SPLITS[index % 3] if counts[index] < 7 else 'train' if position < .7 else 'val' if position < .85 else 'test'
        output.append((index, split, window))
    return output


def features(packets):
    """Size, timing, rate and burst statistics of one window, overall and per direction."""
    times, directions, sizes = packets[:, 0] / 1e9, packets[:, 1], packets[:, 2].astype(np.float64)
    times = times - times[0]
    duration = max(float(times[-1]), 1e-3)
    values = [duration, len(packets), len(packets) / duration, sizes.sum() / duration]
    for mask in (slice(None), directions == 0, directions == 1):
        s, t = sizes[mask], times[mask]
        if len(s):
            values += [len(s) / len(packets), s.sum() / sizes.sum(), len(s) / duration, s.sum() / duration,
                       s.mean(), s.std(), s.min(), s.max(), *np.percentile(s, QUANTILES)]
        else:
            values += [0.] * 13
        gaps = np.diff(t) if len(s) > 1 else np.zeros(1)
        values += [gaps.mean(), gaps.std(), gaps.max(), *np.percentile(gaps, QUANTILES)]
        values += (np.histogram(s, SIZE_BINS)[0] / max(len(s), 1)).tolist()
    runs = np.diff(np.flatnonzero(np.diff(directions, prepend=-1, append=-1)))
    values += [runs.mean(), runs.max(), len(runs) / len(packets)]
    return np.asarray(values, dtype=np.float32)


def _capture_job(job):
    environment, category, path = job
    return environment, category, path.name, capture_windows(path)


def build(root, dataset, environment, classes, workers=None):
    """Read every capture of one environment into a flat, labelled window store."""
    from multiprocessing import Pool

    jobs = [job for job in captures(root, dataset) if job[0] == environment and job[1] in classes]
    with Pool(workers) as pool:
        rows = pool.map(_capture_job, sorted(jobs, key=lambda job: -job[2].stat().st_size), chunksize=1)
    packets, lengths, labels, splits, names, flows = [], [], [], [], [], []
    for _, category, name, items in sorted(rows, key=lambda row: (row[1], row[2])):
        for index, split, window in items:
            packets.append(window)
            lengths.append(len(window))
            labels.append(classes.index(category))
            splits.append(SPLITS.index(split))
            names.append(name)
            flows.append(index)
    if not packets:
        raise ValueError(f'No {environment} captures of {classes} under {root}')
    return dict(packets=np.concatenate(packets), offsets=np.concatenate(([0], np.cumsum(lengths))),
                labels=np.asarray(labels), splits=np.asarray(splits), captures=np.asarray(names),
                flows=np.asarray(flows), class_names=np.asarray(classes))


def split_path(config, environment, split):
    return Path(config['data']['root']) / environment / f'{split}.npz'


def save(config, environment, store):
    """Write one self-contained file per split: train.npz, val.npz and test.npz."""
    paths = []
    for index, split in enumerate(SPLITS):
        rows = np.flatnonzero(store['splits'] == index)
        lengths = np.diff(store['offsets'])[rows]
        packets = np.concatenate([store['packets'][store['offsets'][r]:store['offsets'][r + 1]] for r in rows])
        path = split_path(config, environment, split)
        path.parent.mkdir(parents=True, exist_ok=True)
        np.savez_compressed(path, packets=packets, offsets=np.concatenate(([0], np.cumsum(lengths))),
                            labels=store['labels'][rows], captures=store['captures'][rows], flows=store['flows'][rows],
                            class_names=store['class_names'])
        paths.append(path)
    return paths


def load(config, environment, split):
    """Return (windows, labels, class_names) of one prepared split."""
    path = split_path(config, environment, split)
    if not path.exists():
        raise FileNotFoundError(f'{path} is missing; run packmorph-prepare first')
    with np.load(path) as store:
        data = {name: store[name] for name in store.files}
    if tuple(data['class_names']) != tuple(config['data']['categories']):
        raise ValueError(f'{path} was prepared for other categories; rerun packmorph-prepare')
    offsets = data['offsets']
    return ([data['packets'][offsets[i]:offsets[i + 1]] for i in range(len(data['labels']))],
            data['labels'], tuple(data['class_names']))
