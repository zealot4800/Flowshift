"""TLS 1.3 with an external PSK (RFC 8446): psk_ke mode only, TLS_AES_128_GCM_SHA256 only.

The endpoints protect records in hardware; the host runs the handshake here, as TLS offload NICs do.
The host chooses the PSK and both hello randoms, so a run's handshake is fixed before it starts:
`flights` runs this client and this server against each other and records what each one writes. Each
endpoint then sends its own flights and accepts its peer's only if they match byte for byte, which
checks the binder and both Finished MACs, and loads the application traffic keys.

  python3 tools/tls13.py interop    # this client against openssl s_server, this server against s_client
"""
import hashlib, hmac, os, socket, struct, subprocess, sys, threading

os.environ.setdefault('CRYPTOGRAPHY_OPENSSL_NO_LEGACY', '1')   # AES-GCM needs no legacy provider; Vivado's
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # libraries on the path cannot load it

SUITE, VERSION = 0x1301, 0x0304                 # TLS_AES_128_GCM_SHA256, TLS 1.3
CCS, ALERT, HANDSHAKE, DATA = 20, 21, 22, 23    # record content types
CLOSE_NOTIFY = b'\x01\x00'


class TLSError(Exception):
    pass


def u16(n): return struct.pack('>H', n)
def vec8(b): return bytes([len(b)]) + b
def vec16(b): return u16(len(b)) + b
def ext(kind, body): return u16(kind) + vec16(body)
def message(kind, body): return bytes([kind]) + len(body).to_bytes(3, 'big') + body
def plain(kind, body): return bytes([kind]) + u16(0x0303) + vec16(body)
def sha(b): return hashlib.sha256(b).digest()
def mac(key, b): return hmac.new(key, b, hashlib.sha256).digest()
def label(secret, name, ctx, n): return mac(secret, u16(n) + vec8(b'tls13 ' + name) + vec8(ctx) + b'\x01')[:n]
def derive(secret, name, transcript): return label(secret, name, sha(transcript), 32)
def finished(secret, transcript): return mac(label(secret, b'finished', b'', 32), sha(transcript))


class Direction:
    """One direction's traffic key, IV and record sequence number."""
    def __init__(self, secret):
        self.key, self.iv, self.seq = label(secret, b'key', b'', 16), label(secret, b'iv', b'', 12), 0

    def nonce(self):
        return (int.from_bytes(self.iv, 'big') ^ self.seq).to_bytes(12, 'big')

    def seal(self, content, kind=DATA):
        inner = content + bytes([kind])
        head = bytes([DATA, 3, 3]) + u16(len(inner) + 16)
        record = head + AESGCM(self.key).encrypt(self.nonce(), inner, head)
        self.seq += 1
        return record

    def open(self, record):
        if record[0] != DATA:
            raise TLSError(f'unprotected record of type {record[0]}')
        try:
            inner = AESGCM(self.key).decrypt(self.nonce(), record[5:], record[:5]).rstrip(b'\0')
        except Exception:
            raise TLSError('bad record tag') from None
        self.seq += 1
        if not inner:
            raise TLSError('no content type')
        return inner[:-1], inner[-1]


class Channel:
    """Records over a stream socket. `sent` keeps each write: one flight."""
    def __init__(self, sock):
        self.sock, self.sent = sock, []

    def write(self, data):
        self.sent.append(data)
        self.sock.sendall(data)

    def read(self, n):
        out = b''
        while len(out) < n:
            part = self.sock.recv(n - len(out))
            if not part:
                raise TLSError('peer closed the connection')
            out += part
        return out

    def record(self):
        head = self.read(5)
        return head + self.read(int.from_bytes(head[3:], 'big'))


class Messages:
    """Handshake messages from plaintext records, or from protected ones once `rx` is set."""
    def __init__(self, channel):
        self.channel, self.rx, self.buf = channel, None, b''

    def next(self, want):
        while len(self.buf) < 4 or len(self.buf) < 4 + int.from_bytes(self.buf[1:4], 'big'):
            record = self.channel.record()
            if record[0] == CCS:                        # middlebox compatibility: ignored
                continue
            if self.rx is None:
                if record[0] != HANDSHAKE:
                    raise TLSError(f'expected a handshake record, got type {record[0]}')
                self.buf += record[5:]
            else:
                content, kind = self.rx.open(record)
                if kind != HANDSHAKE:
                    raise TLSError(f'expected a handshake message, got type {kind}')
                self.buf += content
        n = 4 + int.from_bytes(self.buf[1:4], 'big')
        msg, self.buf = self.buf[:n], self.buf[n:]
        if msg[0] != want:
            raise TLSError(f'expected handshake message {want}, got {msg[0]}')
        return msg


class Session:
    """Application records after the handshake."""
    def __init__(self, channel, tx, rx):
        self.channel, self.tx, self.rx = channel, tx, rx

    def send(self, data):
        self.channel.write(self.tx.seal(data))

    def recv(self):
        """The next application data, or None after the peer's close_notify."""
        while True:
            content, kind = self.rx.open(self.channel.record())
            if kind == DATA:
                return content
            if kind == ALERT:
                if content != CLOSE_NOTIFY:
                    raise TLSError(f'alert {content.hex()}')
                return None
            if kind != HANDSHAKE:                       # post-handshake messages, such as tickets, are ignored
                raise TLSError(f'unexpected content type {kind}')

    def close(self):
        self.channel.write(self.tx.seal(CLOSE_NOTIFY, ALERT))


def early_secret(psk):
    return mac(b'\0' * 32, psk)


def binder(early, partial_hello):
    return finished(derive(early, b'ext binder', b''), partial_hello)


def handshake_secrets(early, transcript):
    """Client and server handshake traffic secrets and the master secret, after the ServerHello."""
    hs = mac(derive(early, b'derived', b''), b'\0' * 32)
    master = mac(derive(hs, b'derived', b''), b'\0' * 32)
    return derive(hs, b'c hs traffic', transcript), derive(hs, b's hs traffic', transcript), master


def fields(data, at, end):
    """Extensions in data[at:end] as {type: body}."""
    out = {}
    while at < end:
        kind, n = struct.unpack_from('>HH', data, at)
        out[kind] = (at + 4, data[at + 4:at + 4 + n])
        at += 4 + n
    if at != end:
        raise TLSError('malformed extensions')
    return out


def client(channel, psk, identity, random):
    early = early_secret(psk)
    identities = vec16(vec16(identity) + b'\0\0\0\0')       # obfuscated_ticket_age 0: an external PSK
    exts = (ext(43, vec8(u16(VERSION))) + ext(45, vec8(b'\x00'))
            + ext(41, identities + vec16(vec8(bytes(32)))))  # pre_shared_key last; binder filled below
    hello = message(1, u16(0x0303) + random + vec8(b'') + vec16(u16(SUITE)) + vec8(b'\x00') + vec16(exts))
    partial = hello[:-35]                                    # up to the binders list
    hello = partial + vec16(vec8(binder(early, partial)))
    channel.write(plain(HANDSHAKE, hello))
    messages = Messages(channel)
    server_hello = messages.next(2)
    at = 4 + 2 + 32
    at += 1 + server_hello[at]                               # legacy_session_id_echo
    if struct.unpack_from('>H', server_hello, at)[0] != SUITE:
        raise TLSError('server chose another cipher suite')
    at += 3
    exts = fields(server_hello, at + 2, at + 2 + struct.unpack_from('>H', server_hello, at)[0])
    if exts.get(43, (0, b''))[1] != u16(VERSION):
        raise TLSError('server did not choose TLS 1.3')
    if exts.get(41, (0, b''))[1] != u16(0):
        raise TLSError('server did not accept the PSK')
    if 51 in exts:
        raise TLSError('server answered with a key share')
    transcript = hello + server_hello
    c_hs, s_hs, master = handshake_secrets(early, transcript)
    messages.rx = Direction(s_hs)
    transcript += messages.next(8)                           # EncryptedExtensions
    server_finished = messages.next(20)
    if not hmac.compare_digest(server_finished[4:], finished(s_hs, transcript)):
        raise TLSError('bad server Finished')
    transcript += server_finished
    c_ap, s_ap = derive(master, b'c ap traffic', transcript), derive(master, b's ap traffic', transcript)
    channel.write(Direction(c_hs).seal(message(20, finished(c_hs, transcript)), HANDSHAKE))
    return Session(channel, Direction(c_ap), Direction(s_ap))


def server(channel, psk, identity, random):
    early = early_secret(psk)
    messages = Messages(channel)
    hello = messages.next(1)
    at = 4 + 2 + 32
    session_id = hello[at + 1:at + 1 + hello[at]]
    at += 1 + hello[at]
    n = struct.unpack_from('>H', hello, at)[0]
    suites = [struct.unpack_from('>H', hello, at + 2 + i)[0] for i in range(0, n, 2)]
    at += 2 + n
    at += 1 + hello[at]                                      # legacy_compression_methods
    exts = fields(hello, at + 2, at + 2 + struct.unpack_from('>H', hello, at)[0])
    versions = exts.get(43, (0, b'\x00'))[1]
    modes = exts.get(45, (0, b'\x00'))[1]
    if SUITE not in suites:
        raise TLSError('client does not offer TLS_AES_128_GCM_SHA256')
    if u16(VERSION) not in [versions[1 + i:3 + i] for i in range(0, versions[0], 2)]:
        raise TLSError('client does not offer TLS 1.3')
    if 0 not in modes[1:1 + modes[0]]:
        raise TLSError('client does not offer psk_ke')
    if 41 not in exts:
        raise TLSError('client offers no PSK')
    base, psk_ext = exts[41]
    n = struct.unpack_from('>H', psk_ext)[0]
    names, i = [], 2
    while i < 2 + n:
        m = struct.unpack_from('>H', psk_ext, i)[0]
        names.append(psk_ext[i + 2:i + 2 + m])
        i += 2 + m + 4
    binders, j = [], i + 2
    while j < len(psk_ext):
        binders.append(psk_ext[j + 1:j + 1 + psk_ext[j]])
        j += 1 + psk_ext[j]
    if identity not in names:
        raise TLSError('unknown PSK identity')
    chosen = names.index(identity)
    if not hmac.compare_digest(binders[chosen], binder(early, hello[:base + i])):
        raise TLSError('bad PSK binder')
    server_hello = message(2, u16(0x0303) + random + vec8(session_id) + u16(SUITE) + b'\x00'
                           + vec16(ext(43, u16(VERSION)) + ext(41, u16(chosen))))
    transcript = hello + server_hello
    c_hs, s_hs, master = handshake_secrets(early, transcript)
    encrypted_extensions = message(8, vec16(b''))
    transcript += encrypted_extensions
    server_finished = message(20, finished(s_hs, transcript))
    transcript += server_finished
    channel.write(plain(HANDSHAKE, server_hello)
                  + Direction(s_hs).seal(encrypted_extensions + server_finished, HANDSHAKE))
    c_ap, s_ap = derive(master, b'c ap traffic', transcript), derive(master, b's ap traffic', transcript)
    messages.rx = Direction(c_hs)
    client_finished = messages.next(20)
    if not hmac.compare_digest(client_finished[4:], finished(c_hs, transcript)):
        raise TLSError('bad client Finished')
    return Session(channel, Direction(s_ap), Direction(c_ap))


def flights(psk, identity, client_random, server_random):
    """Runs both sides against each other. For each endpoint: its handshake steps, ('send' | 'expect',
    bytes) in order, and its transmit and receive Directions for application records."""
    a, b = socket.socketpair()
    result = {}

    def run_server():
        try:
            result['server'] = server(Channel(b), psk, identity, server_random)
        except Exception as e:
            result['error'] = e
            b.close()
    thread = threading.Thread(target=run_server)
    thread.start()
    try:
        c = client(Channel(a), psk, identity, client_random)
    finally:
        thread.join()
        a.close()
        b.close()
    if 'error' in result:
        raise result['error']
    s = result['server']
    (hello, client_finished), (server_flight,) = c.channel.sent, s.channel.sent
    keys = lambda session: {'tx': session.tx, 'rx': session.rx}
    return {'client': {'steps': [('send', hello), ('expect', server_flight), ('send', client_finished)], **keys(c)},
            'server': {'steps': [('expect', hello), ('send', server_flight), ('expect', client_finished)], **keys(s)}}


# ---- interoperability with OpenSSL -------------------------------------------------------------
def openssl(*args, **kw):
    env = {k: v for k, v in os.environ.items() if k != 'LD_LIBRARY_PATH'}   # Vivado's libraries break openssl
    return subprocess.Popen(['openssl', *args, '-tls1_3', '-ciphersuites', 'TLS_AES_128_GCM_SHA256',
                             '-allow_no_dhe_kex'], env=env, **kw)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def connect(port):
    for _ in range(100):
        try:
            return socket.create_connection(('127.0.0.1', port))
        except ConnectionRefusedError:
            threading.Event().wait(0.05)
    raise TLSError('openssl s_server did not start')


def interop():
    psk, identity = os.urandom(32), b'flowshift'
    # this client against s_server, which answers each line reversed
    port = free_port()
    srv = openssl('s_server', '-accept', str(port), '-naccept', '1', '-nocert', '-rev',
                  '-psk', psk.hex(), '-psk_identity', identity.decode(),
                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        session = client(Channel(connect(port)), psk, identity, os.urandom(32))
        session.send(b'flowshift endpoint\n')
        got = b''
        while not got.endswith(b'\n'):
            got += session.recv()
        if got.strip() != b'tniopdne tfihswolf':
            raise TLSError(f'unexpected answer {got!r}')
        session.close()
        print('PASS client against openssl s_server: handshake, data both ways, close_notify')
    finally:
        srv.kill()
        srv.wait()
    # this server against s_client, which sends its input and prints what arrives
    listener = socket.create_server(('127.0.0.1', 0))
    port = listener.getsockname()[1]
    cli = openssl('s_client', '-connect', f'127.0.0.1:{port}', '-quiet',
                  '-psk', psk.hex(), '-psk_identity', identity.decode(),
                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        conn, _ = listener.accept()
        session = server(Channel(conn), psk, identity, os.urandom(32))
        cli.stdin.write(b'ping\n')
        cli.stdin.flush()
        if session.recv() != b'ping\n':
            raise TLSError('unexpected data from s_client')
        session.send(b'pong\n')
        session.close()
        if session.recv() is not None:
            raise TLSError('expected close_notify from s_client')
        out, _ = cli.communicate(timeout=10)
        if out != b'pong\n':
            raise TLSError(f's_client printed {out!r}')
        print('PASS server against openssl s_client: handshake, data both ways, close_notify both ways')
    finally:
        cli.kill()
        cli.wait()
        listener.close()


if __name__ == '__main__':
    if sys.argv[1:] != ['interop']:
        sys.exit(__doc__)
    interop()
