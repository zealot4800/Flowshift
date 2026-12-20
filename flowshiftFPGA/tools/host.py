"""Host control of the FlowShift box on the U55C (design.md, Hardware interfaces and memory).

  python3 tools/host.py media S5            encode the 4K stream, cut it into 2 KiB slots (build/media)
  python3 tools/host.py reference F10       the generated file's SHA-256 (build/media)
  sudo python3 tools/host.py run F2 --mode FLOW_SHIFT --seed 1 [--bdf 0000:01:00.0] [--iface NAME]
  python3 tools/host.py run F2 --dry-run    the same run without the card: its register writes
  python3 tools/host.py report              overhead and completion time per configuration (build/results)
  sudo python3 tools/host.py status         bring-up check: signature, clock, HBM, preload, endpoints

The card needs the FlowShift bitstream (fpga/build.sh). Register access maps PF0 BAR2 through sysfs and
needs root. A stream run preloads its slots over the OpenNIC interface (open-nic-driver's netdev) with
raw frames, which also needs root; `--no-preload` reuses what an earlier run left in HBM.
The register map is spec/protocol.yaml `registers`. A run is a dict:
  run_id, mode, windows, cycles_per_byte, stream, total, chunk, src_seed, slot_base, slots, desc (64 bytes),
  receiver / sender: mac, ip, peer_ip, mask, gateway, seed, steps [('send'|'expect', bytes)],
                     tx and rx (key, iv), policy (the 32-bit words of sim/golden.image)
"""
import argparse, glob, hashlib, json, mmap, os, random, secrets, socket, struct, subprocess, sys, time
from pathlib import Path

import yaml

FPGA = Path(__file__).resolve().parents[1]
SPEC = yaml.safe_load((FPGA / 'spec' / 'protocol.yaml').read_text())
WORKLOADS = yaml.safe_load((FPGA / 'spec' / 'workloads.yaml').read_text())
REG = SPEC['registers']
GLOBAL = {name: offset for name, offset, _, _ in REG['global']}
ENDPOINT = {name: offset for name, offset, _, _ in REG['endpoint']}
BASE = REG['endpoints']                              # RECEIVER, SENDER
RESET, START = 1, 2                                  # CONTROL bits
CLOCK = SPEC['clock_hz']
ROOM = SPEC['record']['mss'] - SPEC['record']['tls_bytes'] - SPEC['record']['header_bytes']
SLOT, SLOT_BASE = 2048, 0
MEDIA, RESULTS = FPGA / 'build' / 'media', FPGA / 'build' / 'results'
M64 = (1 << 64) - 1


# ---- the run -------------------------------------------------------------------------------------
def words(value, n):
    return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(n)]


def script(data):
    assert len(data) <= 512, 'a handshake script holds at most 512 bytes'
    data = data.ljust(512, b'\0')
    return [int.from_bytes(data[i:i + 4], 'little') for i in range(0, 512, 4)]


def descriptor(config, run):
    """The 64-byte HELLO body both endpoints get: everything that must match at both ends."""
    workload = run['slots'] if run['stream'] else run['total']
    return struct.pack('<4s4sBBBBHHQQQQ16s', b'FSD1', config.encode()[:4], run['mode'], int(run['stream']),
                       run['windows'], 0, run['chunk'], run['cycles_per_byte'], workload, run['src_seed'],
                       run['receiver']['seed'], run['sender']['seed'], run['policy_digest'][:16])


def build_run(config, mode, tables, policy_digest, rng, *, stream, total=0, slots=0, src_seed=0,
              cycles_per_byte=None, scale=1.0):
    """A run of `config`. `tables` are the policy tables by direction; `scale` shortens the planner
    epoch for simulation (allowance and gap scale with it). Keys come from `rng`."""
    sys.path.insert(0, str(FPGA / 'tools'))
    sys.path.insert(0, str(FPGA / 'sim'))
    import golden
    import tls13
    layout, at = {}, 0
    for name, count in SPEC['policy_layout']:
        layout[name] = at
        at += count
    link = SPEC['link']
    run = {'run_id': rng.getrandbits(32), 'mode': SPEC['modes'][mode], 'windows': 1,
           'cycles_per_byte': CLOCK * 8 // (link['mbps'] * 10**6) if cycles_per_byte is None else cycles_per_byte,
           'stream': stream, 'total': total, 'chunk': ROOM, 'src_seed': src_seed, 'slot_base': SLOT_BASE,
           'slots': slots, 'policy_digest': bytes.fromhex(policy_digest)}
    flights = tls13.flights(rng.randbytes(32), b'flowshift', rng.randbytes(32), rng.randbytes(32))
    for side, role, name in ((0, 'receiver', 'client'), (1, 'sender', 'server')):   # the receiver is the TLS client
        image = list(golden.image(tables[side]))
        for field in ('allowance', 'gap'):
            value = round((image[layout[field] + 1] << 32 | image[layout[field]]) * scale)
            image[layout[field]], image[layout[field] + 1] = value & 0xFFFFFFFF, value >> 32
        f = flights[name]
        run[role] = {'mac': 0x020000000001 + side, 'ip': 0x0A0A0001 + side, 'peer_ip': 0x0A0A0002 - side,
                     'mask': 0xFFFFFF00, 'gateway': 0x0A0A00FE, 'seed': rng.getrandbits(64), 'steps': f['steps'],
                     'tx': (f['tx'].key, f['tx'].iv), 'rx': (f['rx'].key, f['rx'].iv), 'policy': image}
    run['desc'] = descriptor(config, run)
    return run


def run_writes(run):
    out = []
    put = lambda offset, values: out.extend((offset + 4 * i, v) for i, v in enumerate(values))
    put(GLOBAL['RUN_ID'], [run['run_id']])
    put(GLOBAL['MODE'], [run['mode'] | run['windows'] << 2])
    put(GLOBAL['CYCLES_PER_BYTE'], [run['cycles_per_byte']])
    put(GLOBAL['SRC_STREAM'], [int(run['stream'])])
    put(GLOBAL['SRC_TOTAL'], words(run['total'], 2))
    put(GLOBAL['SRC_CHUNK'], [run['chunk']])
    put(GLOBAL['SRC_SEED'], words(run['src_seed'], 2))
    put(GLOBAL['SLOT_BASE'], words(run['slot_base'], 2))
    put(GLOBAL['SLOTS'], words(run['slots'], 2))
    put(GLOBAL['DESC'], words(int.from_bytes(run['desc'], 'little'), 16))
    for role in ('receiver', 'sender'):
        e, base = run[role], BASE[role.upper()]
        at = lambda name, values: put(base + ENDPOINT[name], values)
        at('MAC', words(e['mac'], 2))
        for name in ('IP', 'PEER_IP', 'MASK', 'GATEWAY'):
            at(name, [e[name.lower()]])
        at('SEED', words(e['seed'], 2))
        at('STEP_SEND', [sum(1 << i for i, (kind, _) in enumerate(e['steps']) if kind == 'send')])
        at('STEP_LEN', [len(b) for _, b in e['steps']] + [0] * (SPEC['tls']['steps'] - len(e['steps'])))
        for name, (key, iv) in (('TX', e['tx']), ('RX', e['rx'])):
            at(f'{name}_KEY', words(int.from_bytes(key, 'big'), 4))
            at(f'{name}_IV', words(int.from_bytes(iv, 'big'), 3))
        at('POLICY', e['policy'])
        at('SCRIPT_OWN', script(b''.join(b for kind, b in e['steps'] if kind == 'send')))
        at('SCRIPT_PEER', script(b''.join(b for kind, b in e['steps'] if kind == 'expect')))
    return out


def preload_frames(slots, base, src_mac=b'\x02\0\0\0\0\xfe'):
    """Frames that write `slots` (bytes) to HBM at `base`: one per KiB."""
    pre = REG['preload']
    data = b''.join(slots) if isinstance(slots, list) else slots
    for offset in range(0, len(data), pre['max_bytes']):
        chunk = data[offset:offset + pre['max_bytes']]
        yield (b'\xff' * 6 + src_mac + pre['ethertype'].to_bytes(2, 'big') + b'\0\0' + pre['magic'].to_bytes(4, 'little')
               + (base + offset).to_bytes(8, 'little') + len(chunk).to_bytes(4, 'little') + chunk)


# ---- workloads ---------------------------------------------------------------------------------
def file_chunks(seed, total, start=0, count=None):
    """The generated file's chunks, as fs_source makes them: byte k of chunk c is byte k % 8 of
    SplitMix64(seed, c << 8 | k / 8)."""
    import numpy as np
    n = -(-total // ROOM)
    count = n - start if count is None else count
    w = np.arange(-(-ROOM // 8), dtype=np.uint64)
    for c0 in range(start, start + count, 4096):
        c = np.arange(c0, min(c0 + 4096, start + count), dtype=np.uint64)
        with np.errstate(over='ignore'):
            z = np.uint64(seed) + ((c[:, None] << np.uint64(8)) | w[None, :]) * np.uint64(0x9E3779B97F4A7C15)
            z = (z ^ (z >> np.uint64(30))) * np.uint64(0xBF58476D1CE4E5B9)
            z = (z ^ (z >> np.uint64(27))) * np.uint64(0x94D049BB133111EB)
            z ^= z >> np.uint64(31)
        rows = z.astype('<u8').view(np.uint8).reshape(len(c), -1)[:, :ROOM]
        for i, ci in enumerate(c.tolist()):
            yield rows[i, :min(ROOM, total - ci * ROOM)].tobytes()


def reference(config, seed, total=None):
    """SHA-256 of a generated file (cached per size and seed)."""
    total = total or WORKLOADS['configurations'][config]['bytes']
    path = MEDIA / f'file_{total}_seed{seed:x}.json'
    if path.exists():
        return json.loads(path.read_text())
    h, t0 = hashlib.sha256(), time.time()
    for chunk in file_chunks(seed, total):
        h.update(chunk)
    MEDIA.mkdir(parents=True, exist_ok=True)
    out = {'config': config, 'bytes': total, 'chunks': -(-total // ROOM), 'sha256': h.hexdigest()}
    path.write_text(json.dumps(out, indent=1))
    print(f'{config}: {total} bytes, sha256 {out["sha256"]} ({time.time() - t0:.0f} s)')
    return out


def encode(config, source=None):
    """The 4K MPEG-TS of spec/workloads.yaml: H.264 at a constant rate (filler included) and AAC. The
    multiplex adds no null packets, which a stream sent over TCP would not carry. Without a source
    video, ffmpeg's test pattern and a tone."""
    s, c = WORKLOADS['stream'], WORKLOADS['configurations'][config]
    out = MEDIA / f'{config}.ts'
    MEDIA.mkdir(parents=True, exist_ok=True)
    video, audio = s['video']['kbps'], s['audio']['kbps']
    inputs = (['-i', source] if source else
              ['-f', 'lavfi', '-i', f'testsrc2=size={s["width"]}x{s["height"]}:rate={s["fps"]}',
               '-f', 'lavfi', '-i', 'sine=frequency=440:sample_rate=48000'])
    command = ['ffmpeg', '-hide_banner', '-loglevel', 'error', '-y', *inputs, '-t', str(c['seconds']),
               '-vf', f'scale={s["width"]}:{s["height"]},fps={s["fps"]}', '-pix_fmt', 'yuv420p',
               '-c:v', 'libx264', '-preset', 'veryfast', '-b:v', f'{video}k', '-minrate', f'{video}k',
               '-maxrate', f'{video}k', '-bufsize', f'{video}k', '-x264-params', 'nal-hrd=cbr:force-cfr=1',
               '-g', str(2 * s['fps']), '-c:a', 'aac', '-b:a', f'{audio}k', '-ar', '48000',
               '-f', 'mpegts', '-pcr_period', '20', str(out)]   # no -muxrate: no null-packet padding
    env = {k: v for k, v in os.environ.items() if k != 'LD_LIBRARY_PATH'}   # Vivado's libraries break ffmpeg
    subprocess.run(command, check=True, env=env)
    return out


def ts_chunks(path):
    """(release tick, chunk) per chunk of seven TS packets. Each packet's time is interpolated
    between the PCRs around it (27 MHz), and a chunk is released once its last packet is due."""
    data = Path(path).read_bytes()
    n = len(data) // 188
    assert n and all(data[188 * i] == 0x47 for i in range(0, n, max(1, n // 1000))), 'not an MPEG-TS'
    pcr = []                                         # (packet index, 27 MHz time)
    for i in range(n):
        p = data[188 * i:188 * (i + 1)]
        if p[3] & 0x20 and p[4] >= 7 and p[5] & 0x10:
            base = int.from_bytes(p[6:11], 'big') >> 7
            pcr.append((i, base * 300 + (int.from_bytes(p[10:12], 'big') & 0x1FF)))
    assert len(pcr) >= 2, 'the stream carries fewer than two PCRs'
    out, k = [], 0
    for c in range(0, n, 7):
        last = min(c + 6, n - 1)
        while k + 2 < len(pcr) and pcr[k + 1][0] <= last:
            k += 1
        (i0, t0), (i1, t1) = pcr[k], pcr[k + 1]
        t = t0 + (t1 - t0) * (last - i0) / (i1 - i0)          # extrapolates past the ends
        tick = max(0, round((t - pcr[0][1]) * CLOCK / 27_000_000))
        out.append((tick, data[188 * c:188 * (last + 1)]))
    return out


def media(config, source=None):
    """Encode, chunk and lay out S5/S10/S30 as HBM slots: build/media/<config>.slots and .json."""
    ts = MEDIA / f'{config}.ts'
    if not ts.exists() or source:
        t0 = time.time()
        encode(config, source)
        print(f'encoded {ts} in {time.time() - t0:.0f} s')
    chunks = ts_chunks(ts)
    h, last = hashlib.sha256(), 0
    with open(MEDIA / f'{config}.slots', 'wb') as f:
        for tick, body in chunks:
            assert tick >= last, 'release ticks go backwards'
            last = tick
            h.update(body)
            f.write(((tick.to_bytes(8, 'little') + len(body).to_bytes(2, 'little')).ljust(32, b'\0') + body).ljust(SLOT, b'\0'))
    out = {'config': config, 'chunks': len(chunks), 'bytes': sum(len(b) for _, b in chunks), 'sha256': h.hexdigest(),
           'seconds': last / CLOCK, 'mbps': sum(len(b) for _, b in chunks) * 8 / (last / CLOCK) / 1e6}
    (MEDIA / f'{config}.json').write_text(json.dumps(out, indent=1))
    print(f'{config}: {out["chunks"]} chunks, {out["bytes"]} bytes, {out["seconds"]:.1f} s at {out["mbps"]:.2f} Mb/s')
    return out


# ---- the card -----------------------------------------------------------------------------------
class Card:
    """32-bit accesses to the box's window of PF0 BAR2 (root)."""
    def __init__(self, bdf):
        import numpy as np
        path = f'/sys/bus/pci/devices/{bdf}/resource2'
        fd = os.open(path, os.O_RDWR | os.O_SYNC)
        self.map = mmap.mmap(fd, os.fstat(fd).st_size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        os.close(fd)
        self.regs = np.frombuffer(self.map, dtype=np.uint32)   # one aligned 32-bit access per element
        self.base = REG['bar2_offset'] // 4
        if self.read(GLOBAL['SIGNATURE']) != REG['signature']:
            raise SystemExit(f'{bdf}: no FlowShift box at BAR2 {REG["bar2_offset"]:#x} (load the FlowShift bitstream)')

    def read(self, offset):
        return int(self.regs[self.base + offset // 4])

    def write(self, offset, value):
        self.regs[self.base + offset // 4] = value

    def read64(self, offset):
        lo = self.read(offset)
        return self.read(offset + 4) << 32 | lo

    def read_n(self, offset, n):
        return sum(self.read(offset + 4 * i) << (32 * i) for i in range(n))


def find_card():
    for path in sorted(glob.glob('/sys/bus/pci/devices/*')):
        try:
            if Path(path, 'vendor').read_text().strip() == '0x10ee' and path.endswith('.0'):
                return Path(path).name
        except OSError:
            pass
    raise SystemExit('no Xilinx PCIe function found; pass --bdf')


def preload(card, iface, slots_path, base):
    """Send the slots file as preload frames on `iface`; confirm every frame reached HBM."""
    before = card.read(GLOBAL['PRELOAD_FRAMES']), card.read(GLOBAL['PRELOAD_ERRORS'])
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((iface, 0))
    sent, t0 = 0, time.time()
    with open(slots_path, 'rb') as f:
        while block := f.read(1 << 20):
            for frame in preload_frames(block, base + sent * REG['preload']['max_bytes']):
                sock.send(frame)
                sent += 1
    deadline = time.time() + 10
    while (card.read(GLOBAL['PRELOAD_FRAMES']) - before[0]) & 0xFFFFFFFF < sent and time.time() < deadline:
        time.sleep(0.1)
    landed = (card.read(GLOBAL['PRELOAD_FRAMES']) - before[0]) & 0xFFFFFFFF
    errors = (card.read(GLOBAL['PRELOAD_ERRORS']) - before[1]) & 0xFFFFFFFF
    print(f'preload: {sent} frames sent, {landed} written, {errors} errors in {time.time() - t0:.0f} s')
    if landed != sent or errors:
        raise SystemExit('preload incomplete: rerun it (the kernel may have dropped frames)')


def results(card):
    out = {}
    for role in ('receiver', 'sender'):
        b = BASE[role.upper()]
        flags = card.read(b + ENDPOINT['FLAGS'])
        field = lambda name: (flags >> REG['flag_fields'][name][0]) & ((1 << REG['flag_fields'][name][1]) - 1)
        out[role] = {name.lower(): field(name) for name in REG['flag_fields']}
        out[role]['result_status'] = card.read(b + ENDPOINT['RESULT_STATUS'])
        for name in ('PEER_BYTES', 'PEER_RECORDS', 'OWN_BYTES', 'OWN_RECORDS', 'FRAMES', 'WIRE_BYTES', 'CREDIT', 'LATE'):
            out[role][name.lower()] = card.read64(b + ENDPOINT[name])
        for name in ('PLANS_TRUNCATED', 'PLANS_DROPPED', 'TX_SEGMENTS', 'TX_TRANSPORT_ONLY', 'RX_SEGMENTS', 'RX_TRANSPORT_ONLY'):
            out[role][name.lower()] = card.read(b + ENDPOINT[name])
        for name in ('PEER_DIGEST', 'OWN_DIGEST'):
            out[role][name.lower()] = f'{card.read_n(b + ENDPOINT[name], 8):064x}'
    return out


def run(args):
    c = WORKLOADS['configurations'][args.config]
    source_class = c['class']
    bank = json.loads((FPGA / 'build' / 'policy' / f'{source_class.replace(" ", "_")}.json').read_text())['bank']
    index = args.seed % len(bank) if args.policy is None else args.policy   # the simulation draws one per flow
    policy = bank[index]
    rng = random.Random(secrets.randbits(128))       # fresh run ID, keys and planner seeds every run
    src_seed = 0x5EED_0000 + args.seed
    if c['source'] == 'stream':
        meta = json.loads((MEDIA / f'{args.config}.json').read_text())
        r = build_run(args.config, args.mode, policy['tables'], policy['digest'], rng, stream=True, slots=meta['chunks'])
    else:
        meta = reference(args.config, src_seed, args.bytes)
        r = build_run(args.config, args.mode, policy['tables'], policy['digest'], rng, stream=False,
                      total=meta['bytes'], src_seed=src_seed)
    writes = run_writes(r)
    if args.dry_run:
        print(f'{args.config} {args.mode} seed {args.seed}, policy {index} of {len(bank)} (decoy {policy["decoy"]}, '
              f'rate {policy["rate"]:.4f}): run {r["run_id"]:08x}, {len(writes)} register writes, '
              f'expect {meta["bytes"]} bytes in {meta["chunks"]} chunks, sha256 {meta["sha256"]}')
        return
    card = Card(args.bdf or find_card())
    card.write(GLOBAL['CONTROL'], RESET)
    time.sleep(0.01)
    if c['source'] == 'stream' and not args.no_preload:
        iface = args.iface or next(iter(os.listdir(f'/sys/bus/pci/devices/{args.bdf or find_card()}/net')))
        preload(card, iface, MEDIA / f'{args.config}.slots', r['slot_base'])
    for offset, value in writes:
        card.write(offset, value)
    hbm = card.read(GLOBAL['HBM_STATUS'])
    if r['stream'] and not hbm & 1:
        raise SystemExit('HBM is not calibrated')
    start = card.read64(GLOBAL['NOW'])
    card.write(GLOBAL['CONTROL'], START)
    status, last = 0, 0
    while True:
        time.sleep(0.05)
        status = card.read(GLOBAL['STATUS'])
        if status >> REG['status_bits']['DONE'] & 1 or status >> REG['status_bits']['FAIL'] & 1:
            break
        if time.time() - last > 5:
            last = time.time()
            got = card.read64(BASE['RECEIVER'] + ENDPOINT['OWN_BYTES'])
            t = (card.read64(GLOBAL['NOW']) - start) / CLOCK
            print(f'  {t:7.1f} s  {got / max(meta["bytes"], 1):6.1%} received, HBM {card.read(GLOBAL["HBM_STATUS"]) >> 8 & 0x7F} C', flush=True)
    end = card.read64(GLOBAL['NOW'])
    out = {'config': args.config, 'class': source_class, 'mode': args.mode, 'seed': args.seed, 'run_id': r['run_id'],
           'policy': {k: policy[k] for k in ('index', 'decoy', 'rate', 'digest')},
           'status': status, 'pass': bool(status >> REG['status_bits']['PASS'] & 1), 'seconds': (end - start) / CLOCK,
           'expect': meta, 'hbm_status_end': card.read(GLOBAL['HBM_STATUS']), **results(card)}
    out['reference_ok'] = out['sender']['own_digest'] == out['receiver']['own_digest'] == meta['sha256']
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f'{args.config}{f"_{args.bytes}B" if args.bytes else ""}_{args.mode}_seed{args.seed}.json'
    path.write_text(json.dumps(out, indent=1))
    print(f'{"PASS" if out["pass"] and out["reference_ok"] else "FAIL"} {args.config} {args.mode} seed {args.seed}: '
          f'{out["seconds"]:.1f} s, sender {out["sender"]["wire_bytes"]} wire bytes in {out["sender"]["frames"]} frames -> {path}')
    if not out['pass']:
        raise SystemExit(f'failed: {json.dumps({k: out[k] for k in ("receiver", "sender")})}')


def status(args):
    """Bring-up check of the box on the card."""
    card = Card(args.bdf or find_card())
    t0, w0 = time.time(), card.read64(GLOBAL['NOW'])
    time.sleep(0.2)
    mhz = (card.read64(GLOBAL['NOW']) - w0) / (time.time() - t0) / 1e6
    hbm, st = card.read(GLOBAL['HBM_STATUS']), card.read(GLOBAL['STATUS'])
    print(f'signature {card.read(GLOBAL["SIGNATURE"]):08x}, version {card.read(GLOBAL["VERSION"])}, box clock {mhz:.1f} MHz')
    print(f'HBM: calibrated {hbm & 1}, CATTRIP {hbm >> 1 & 1}, {hbm >> 8 & 0x7F} C')
    print(f'preload: {card.read(GLOBAL["PRELOAD_FRAMES"])} frames, {card.read(GLOBAL["PRELOAD_OTHERS"])} others, '
          f'{card.read(GLOBAL["PRELOAD_ERRORS"])} errors')
    print('STATUS ' + ', '.join(f'{name.lower()} {st >> bit & 1}' for name, bit in REG['status_bits'].items()))
    for role, out in results(card).items():
        print(f'{role}: ' + ', '.join(f'{k} {v}' for k, v in out.items() if k in ('ready', 'done', 'fail', 'pass', 'fail_code')))


def report(args):
    rows = {}
    for path in sorted(RESULTS.glob('*.json')):
        r = json.loads(path.read_text())
        rows.setdefault((r['config'], r['seed']), {})[r['mode']] = r
    print(f'{"config":6} {"seed":>4} {"IDENTITY s":>11} {"FLOW_SHIFT s":>12} {"time +%":>8} {"bytes +%":>9} {"pass":>5}')
    for (config, seed), modes in sorted(rows.items()):
        i, f = modes.get('IDENTITY'), modes.get('FLOW_SHIFT')
        if not (i and f):
            continue
        wire = lambda r: r['sender']['wire_bytes'] + r['receiver']['wire_bytes']
        print(f'{config:6} {seed:4} {i["seconds"]:11.1f} {f["seconds"]:12.1f} {100 * (f["seconds"] / i["seconds"] - 1):8.2f} '
              f'{100 * (wire(f) / wire(i) - 1):9.2f} {str(i["pass"] and f["pass"]):>5}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('media')
    p.add_argument('config', choices=[k for k, v in WORKLOADS['configurations'].items() if v['source'] == 'stream'])
    p.add_argument('--source', help='a video to encode instead of the test pattern')
    p = sub.add_parser('reference')
    p.add_argument('config', choices=[k for k, v in WORKLOADS['configurations'].items() if v['source'] == 'generated'])
    p.add_argument('--seed', type=int, default=1)
    p = sub.add_parser('run')
    p.add_argument('config', choices=list(WORKLOADS['configurations']))
    p.add_argument('--mode', choices=['IDENTITY', 'FLOW_SHIFT'], default='FLOW_SHIFT')
    p.add_argument('--seed', type=int, default=1)
    p.add_argument('--policy', type=int, help="which policy of the class's bank (default: seed mod bank size)")
    p.add_argument('--bytes', type=int, help='a generated file of this size instead (a short bring-up run)')
    p.add_argument('--bdf')
    p.add_argument('--iface')
    p.add_argument('--no-preload', action='store_true')
    p.add_argument('--dry-run', action='store_true')
    sub.add_parser('report')
    p = sub.add_parser('status')
    p.add_argument('--bdf')
    args = parser.parse_args()
    if args.command == 'media':
        media(args.config, args.source)
    elif args.command == 'reference':
        reference(args.config, 0x5EED_0000 + args.seed)
    elif args.command == 'run':
        run(args)
    elif args.command == 'status':
        status(args)
    else:
        report(args)


if __name__ == '__main__':
    main()
