"""Raw-capture reader: PCAP/PCAPNG -> labelled bidirectional flows of packets.

Every packet row is (time_ns, direction, ip_bytes, ip_header_bytes,
transport_payload_bytes); direction 0 is the side that sent the first packet.
"""
from collections import defaultdict
import json
from pathlib import Path
import struct

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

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


def windows(packets, limit=WINDOW_PACKETS):
    """Consecutive windows of one flow, closed by time span or `limit` packets."""
    start, times = 0, packets[:, 0]
    for end in range(1, len(packets) + 1):
        if end == len(packets) or end - start >= limit or times[end] - times[start] >= WINDOW_SECONDS * 1e9:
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


def build(root, dataset, classes, workers=None):
    """Read VPN and Non VPN captures into one labelled window store."""
    from multiprocessing import Pool

    jobs = [job for job in captures(root, dataset) if job[1] in classes]
    with Pool(workers) as pool:
        rows = pool.map(_capture_job, sorted(jobs, key=lambda job: -job[2].stat().st_size), chunksize=1)
    packets, lengths, labels, splits, names, flows, environments = [], [], [], [], [], [], []
    for environment, category, name, items in sorted(rows, key=lambda row: (row[0], row[1], row[2])):
        for index, split, window in items:
            packets.append(window)
            lengths.append(len(window))
            labels.append(classes.index(category))
            splits.append(SPLITS.index(split))
            names.append(name)
            flows.append(index)
            environments.append(environment)
    if not packets:
        raise ValueError(f'No captures of {classes} under {root}')
    return dict(packets=np.concatenate(packets), offsets=np.concatenate(([0], np.cumsum(lengths))),
                labels=np.asarray(labels), splits=np.asarray(splits), captures=np.asarray(names),
                flows=np.asarray(flows), environments=np.asarray(environments), class_names=np.asarray(classes))


def split_path(config, split):
    root = Path(config['data']['root'])
    if split == 'val' and not (root / 'val.parquet').exists() and (root / 'validation.parquet').exists():
        return root / 'validation.parquet'
    return root / f'{split}.parquet'


def _write_split(path, store):
    """Store one window per row, with an ordered list of integer packet structs."""
    packets = pa.StructArray.from_arrays(
        [pa.array(store['packets'][:, index], type=pa.int64()) for index in range(3)],
        names=['time_ns', 'direction', 'ip_bytes'])
    table = pa.table({
        'packets': pa.ListArray.from_arrays(pa.array(store['offsets'], type=pa.int32()), packets),
        'label': pa.array(store['labels'], type=pa.int64()),
        'capture': pa.array(store['captures'], type=pa.string()),
        'flow': pa.array(store['flows'], type=pa.int64()),
        'environment': pa.array(store['environments'], type=pa.string()),
    }).replace_schema_metadata({'class_names': json.dumps(store['class_names'].tolist())})
    path.parent.mkdir(parents=True, exist_ok=True)
    pq.write_table(table, path, compression='zstd', row_group_size=256)


def save(config, store):
    """Write self-contained train.parquet, val.parquet and test.parquet files."""
    paths = []
    for index, split in enumerate(SPLITS):
        rows = np.flatnonzero(store['splits'] == index)
        lengths = np.diff(store['offsets'])[rows]
        packets = (np.concatenate([store['packets'][store['offsets'][r]:store['offsets'][r + 1]] for r in rows])
                   if len(rows) else np.empty((0, 3), dtype=np.int64))
        path = split_path(config, split)
        _write_split(path, dict(packets=packets, offsets=np.concatenate(([0], np.cumsum(lengths))),
                               labels=store['labels'][rows], captures=store['captures'][rows], flows=store['flows'][rows],
                               environments=store['environments'][rows], class_names=store['class_names']))
        paths.append(path)
    return paths


def load(config, split):
    """Return (windows, labels, class_names) of one prepared split.

    `data.format` says how the split is stored; every format is returned as the
    same (time_ns, direction, ip_bytes) windows:
      packets  windows written by `save` (VNAT, CIC-ISCX)
      wf       website-fingerprinting traces of Tor cell directions (DF, AWF)
      cic_iot  one row per packet of CIC IoT captures, labelled by device
    """
    path = split_path(config, split)
    if not path.exists():
        raise FileNotFoundError(f'{path} is missing')
    form = config['data'].get('format', 'packets')
    if form == 'wf':
        return wf_windows(path, config)
    if form == 'cic_iot':
        return cic_iot_windows(path, config)
    table = pq.read_table(path)
    metadata = table.schema.metadata or {}
    if b'class_names' not in metadata:
        raise ValueError(f'{path} has no class_names metadata')
    classes = tuple(json.loads(metadata[b'class_names']))
    if classes != tuple(config['data']['categories']):
        raise ValueError(f'{path} was prepared for other categories')
    windows = table['packets'].combine_chunks()
    offsets = windows.offsets.to_numpy()
    packets = np.column_stack([windows.values.field(name).to_numpy()
                               for name in ('time_ns', 'direction', 'ip_bytes')])
    labels = table['label'].combine_chunks().to_numpy()
    return ([packets[offsets[i]:offsets[i + 1]] for i in range(len(labels))], labels, classes)


# ---- Splits stored in other layouts ------------------------------------------
TOR_CELL_BYTES = 512        # every Tor cell is a fixed-size 512-byte record
CELL_INTERVAL_MS = 1.       # WF traces carry no times: cells are placed on this synthetic clock
IOT_PROTOCOLS = (6, 17)     # TCP and UDP, as read_flows keeps


def cell_clock(config):
    """ns between cells on the WF traces' synthetic clock; None for datasets with measured times."""
    if config['data'].get('format') != 'wf':
        return None
    return round(float(config['data'].get('cell_interval_ms', CELL_INTERVAL_MS)) * 1e6)


def reclock(window, interval):
    """What a classifier sees of a flow: the flow itself, or for WF traces its Tor cells on the clock.

    WF traces have no measured times or sizes, so the classifiers learn from cell order and
    direction on an evenly spaced clock. A Tor eavesdropper infers cells from the bytes of each burst
    (consecutive packets in one direction), so a defended trace is read the same way: each burst
    becomes round(bytes / 512) cells, at least one, put back on the clock. A dummy then takes slots
    of its own instead of a half-interval gap no training trace has, and fragments or headers
    added to a cell do not count as extra cells unless they add up to one. A clean trace is unchanged.
    """
    if interval is None:
        return window
    starts = np.flatnonzero(np.diff(window[:, 1], prepend=-1))
    count = np.maximum(np.rint(np.add.reduceat(window[:, 2], starts) / TOR_CELL_BYTES).astype(np.int64), 1)
    directions = np.repeat(window[starts, 1], count)
    return np.column_stack([np.arange(len(directions), dtype=np.int64) * interval, directions,
                            np.full(len(directions), TOR_CELL_BYTES, dtype=np.int64)])


def _check_classes(path, classes, config):
    if tuple(classes) != tuple(config['data']['categories']):
        raise ValueError(f'{path} holds classes {list(classes)[:5]}..., not the configured categories')


def wf_windows(path, config):
    """Tor cell directions -> windows of fixed-size cells on a synthetic, evenly spaced clock.

    Outgoing cells (+1) are direction 0, the client side; incoming (-1) are 1.
    Sizes are exact; times are not measured, so timing features carry no signal
    and FCT is in units of `data.cell_interval_ms`.
    """
    table = pq.read_table(path, columns=['direction', 'label'])
    metadata = table.schema.metadata or {}
    if b'class_names' not in metadata:
        raise ValueError(f'{path} has no class_names metadata')
    classes = tuple(json.loads(metadata[b'class_names']))
    _check_classes(path, classes, config)
    cells = table['direction'].combine_chunks()
    offsets = cells.offsets.to_numpy()
    values = cells.values.to_numpy()[offsets[0]:offsets[-1]]
    offsets = offsets - offsets[0]
    interval = cell_clock(config)
    position = np.arange(len(values), dtype=np.int64) - np.repeat(offsets[:-1], np.diff(offsets))
    packets = np.column_stack([position * interval, (values < 0).astype(np.int64),
                               np.full(len(values), TOR_CELL_BYTES, dtype=np.int64)])
    labels = table['label'].combine_chunks().to_numpy()
    return [packets[offsets[i]:offsets[i + 1]] for i in range(len(labels))], labels, classes


def cic_iot_windows(path, config):
    """Per-packet CIC IoT rows -> windows of each capture's TCP/UDP flows, labelled by device.

    The rows hold the destination address but not the source, so a flow is a
    capture's packets sharing protocol and port pair. Direction 0 is the side
    that sent the first packet: packets with the first packet's destination. Sizes are the IP total length. Flows on background ports are
    skipped and flows are cut into windows as for the captures (`windows`),
    of at most `data.window_packets` packets.
    """
    columns = ['CaptureFile', 'DeviceName', 'epoch_timestamp', 'protocol', 'source_port', 'dest_port',
               'ip_dst_new', 'total_length']
    data = {name: column.to_numpy(zero_copy_only=False) for name, column in
            zip(columns, pq.read_table(path, columns=columns).columns)}
    classes = tuple(config['data']['categories'])
    limit = int(config['data'].get('window_packets', WINDOW_PACKETS))
    index = {name: i for i, name in enumerate(classes)}
    keep = np.isin(data['protocol'], IOT_PROTOCOLS) & np.isin(data['DeviceName'], classes)
    data = {name: values[keep] for name, values in data.items()}
    low = np.minimum(data['source_port'], data['dest_port'])
    high = np.maximum(data['source_port'], data['dest_port'])
    capture = np.unique(data['CaptureFile'], return_inverse=True)[1]
    order = np.lexsort((data['epoch_timestamp'], high, low, data['protocol'], capture))
    key = np.column_stack([capture, data['protocol'], low, high])[order]
    starts = np.flatnonzero(np.r_[True, (key[1:] != key[:-1]).any(axis=1), True])
    times = np.round(data['epoch_timestamp'][order] * 1e9).astype(np.int64)
    result, labels = [], []
    for start, end in zip(starts[:-1], starts[1:]):
        if low[order[start]] in BACKGROUND_PORTS or high[order[start]] in BACKGROUND_PORTS:
            continue
        rows = order[start:end]
        packets = np.column_stack([times[start:end], (data['ip_dst_new'][rows] != data['ip_dst_new'][rows[0]]),
                                   data['total_length'][rows]]).astype(np.int64)
        for window in windows(packets, limit):
            result.append(window)
            labels.append(index[data['DeviceName'][rows[0]]])
    if not result:
        raise ValueError(f'{path}: no flow of {MIN_PACKETS}+ packets from the configured devices')
    return result, np.asarray(labels, dtype=np.int64), classes
