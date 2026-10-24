#!/usr/bin/env python3
"""Prove client routing against distinct origins in disposable network namespaces.

STUNNEL_BIN_DIR must contain frozen certgen, stunnel_client and stunnel_server
binaries. Run with --revision SHA to identify the exact candidate under test.
Requires Linux user/network namespaces, iproute2 and nsenter. No host interfaces
or routes are changed. This is a focused routing check, not a transport matrix.
"""
import argparse
import contextlib
import http.server
import hashlib
import ipaddress
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
import verify_anytls as smoke
import verify_failover as failover
import verify_relay as relay

TCP, HTTP, REMOTE_ONLY, REVERSE = 25101, 25102, 25103, 25300
PRIVATE, PUBLIC = '192.168.71.1', '198.18.0.1'
SCRIPT = pathlib.Path(__file__).resolve()


def record(directory, marker, event, data):
    with (directory / (marker + '.events')).open('a') as output:
        output.write(json.dumps([event, data.hex()]) + '\n')


def fixture(directory, marker):
    class Tcp(smoke.socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(10)
            data = smoke.until_eof(self.request)
            record(directory, marker, 'tcp', data)
            self.request.sendall(marker.encode() + b':' + data[::-1])

    class Http(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = self.rfile.read(int(self.headers['Content-Length']))
            record(directory, marker, 'http', data)
            body = marker.encode() + b':' + data
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    class Tcp6(smoke.TcpServer):
        address_family = socket.AF_INET6

    def udp_echo(family, host):
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.bind((host, TCP))
            while True:
                data, address = udp.recvfrom(65535)
                record(directory, marker, 'udp', data)
                udp.sendto(marker.encode() + b':' + data, address)

    servers = [smoke.TcpServer(('0.0.0.0', TCP), Tcp),
               Tcp6(('::1', TCP), Tcp),
               http.server.ThreadingHTTPServer(('0.0.0.0', HTTP), Http)]
    if marker == 'server':
        servers.append(smoke.TcpServer(('0.0.0.0', REMOTE_ONLY), Tcp))
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    for family, host in [(socket.AF_INET, host) for host in ('127.0.0.1', PRIVATE, PUBLIC)] + [(socket.AF_INET6, '::1')]:
        threading.Thread(target=udp_echo, args=(family, host), daemon=True).start()
    (directory / (marker + '.ready')).touch()
    threading.Event().wait()


class Harness:
    def __init__(self, directory, stack):
        self.directory = directory
        self.topology = failover.Topology(directory, stack)
        self.serial = 0
        for node in ('a', 'primary'):
            for address in (PRIVATE + '/32', PUBLIC + '/32'):
                self.topology.ip(node, 'addr', 'add', address, 'dev', 'lo')
        for marker, node in [('client', 'a'), ('server', 'primary')]:
            command = self.topology.prefix(node) + [sys.executable, str(SCRIPT), '--fixture', marker, '--directory', str(directory)]
            child = stack.enter_context(relay.child_process(command))
            deadline = time.monotonic() + 5
            while not (directory / (marker + '.ready')).exists():
                assert child.poll() is None, marker + ' fixture exited'
                assert time.monotonic() < deadline, marker + ' fixture startup timed out'
                time.sleep(.02)
        keys = directory / 'primary'
        keys.mkdir()
        subprocess.run([str(smoke.BIN / 'certgen')], cwd=keys, check=True, capture_output=True)

    def events(self, marker, kind):
        path = self.directory / (marker + '.events')
        if not path.exists():
            return []
        return [bytes.fromhex(data) for event, data in map(json.loads, path.read_text().splitlines()) if event == kind]

    @contextlib.contextmanager
    def server(self, transport='anytls'):
        peer = self.topology.peer('primary', transport)
        with self.topology.server(peer) as child:
            yield child

    @contextlib.contextmanager
    def frontend(self, routing='', transport='anytls', reverse=False):
        self.serial += 1
        label = 'routing-%d-%s' % (self.serial, transport)
        path = self.directory / (label + '.toml')
        socks, http_port = smoke.free_port(), smoke.free_port()
        config = 'socks5_listen = "127.0.0.1:%d"\nhttp_listen = "127.0.0.1:%d"\n' % (socks, http_port)
        config += relay.peer(self.directory / 'primary', transport, '10.219.1.2:%d' % failover.CARRIER, 'primary-secret')
        if reverse:
            config += '\n[[reverse_proxy]]\nlisten = "127.0.0.1:%d"\ntarget = "127.0.0.1:%d"\n' % (REVERSE, TCP)
        config += '\n' + routing
        path.write_text(config)
        with smoke.process('stunnel_client', path, self.directory, label) as child:
            smoke.ready(child, http_port)
            yield socks, http_port

    def reverse_probe(self):
        code = '''import socket
s = socket.create_connection(('127.0.0.1', %d), 1)
s.sendall(b'reverse-registration')
s.shutdown(socket.SHUT_WR)
data = b''
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
assert data == b'client:noitartsiger-esrever', data
''' % REVERSE
        result = self.topology.command('primary', [sys.executable, '-c', code], capture_output=True)
        assert result.returncode == 0, result.stderr.decode()


def authority(host, port):
    return '[%s]:%d' % (host, port) if ':' in host else '%s:%d' % (host, port)


def halfclose(conn, marker, payload):
    conn.sendall(payload)
    conn.shutdown(socket.SHUT_WR)
    assert smoke.until_eof(conn) == marker.encode() + b':' + payload[::-1], 'wrong origin marker or half-close data'


@contextlib.contextmanager
def http_request(proxy_port, request):
    with socket.create_connection(('127.0.0.1', proxy_port), timeout=5) as conn:
        conn.sendall(request)
        assert b' 200 ' in smoke.headers(conn), 'HTTP setup rejected'
        yield conn


def connect(http_port, host, marker, payload=b'connect-halfclose', port=TCP):
    target = authority(host, port)
    request = ('CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' % (target, target)).encode()
    with http_request(http_port, request) as conn:
        halfclose(conn, marker, payload)


def plain_post(http_port, host, marker):
    target = authority(host, HTTP)
    payload = b'buffered-post-body-' + bytes(range(256)) * 4
    request = ('POST http://%s/buffered HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % (target, target, len(payload))).encode()
    with http_request(http_port, request + payload) as conn:
        assert smoke.until_eof(conn) == marker.encode() + b':' + payload, 'plain HTTP buffered body lost or wrong machine selected'


def address_bytes(host, port):
    try:
        address = ipaddress.ip_address(host)
        kind, packed = (1, address.packed) if address.version == 4 else (4, address.packed)
        return bytes([kind]) + packed + struct.pack('!H', port)
    except ValueError:
        encoded = host.encode()
        return b'\x03' + bytes([len(encoded)]) + encoded + struct.pack('!H', port)


def socks_tcp(socks, host, marker):
    with socket.create_connection(('127.0.0.1', socks), timeout=5) as conn:
        conn.sendall(b'\x05\x01\x00')
        assert smoke.exact(conn, 2) == b'\x05\x00'
        payload = b'socks-halfclose'
        conn.sendall(b'\x05\x01\x00' + address_bytes(host, TCP))
        assert smoke.exact(conn, 3) == b'\x05\x00\x00', 'SOCKS TCP setup failed'
        bound = smoke.socks_address(conn)
        assert bound[1] != 0 and not ipaddress.ip_address(bound[0]).is_unspecified, 'SOCKS returned invalid TCP bound address'
        halfclose(conn, marker, payload)


class UdpAssociation:
    def __init__(self, socks):
        self.control, bound = smoke.socks_open(socks, 3, ('0.0.0.0', 0))
        assert bound[1] != 0, 'SOCKS returned invalid UDP bound port'
        self.address = ('127.0.0.1', bound[1])
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.settimeout(5)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.control.close()
        self.udp.close()

    def send(self, host, payload):
        self.udp.sendto(b'\x00\x00\x00' + address_bytes(host, TCP) + payload, self.address)

    def receive(self, host, marker, payload):
        packet, _ = self.udp.recvfrom(65535)
        assert packet[:3] == b'\x00\x00\x00', 'invalid SOCKS UDP prefix'
        kind = packet[3]
        size, family = (4, socket.AF_INET) if kind == 1 else (16, socket.AF_INET6)
        assert kind in (1, 4), 'non-numeric UDP reply address'
        reply_host = ipaddress.ip_address(socket.inet_ntop(family, packet[4:4 + size]))
        expected = ipaddress.ip_address(host)
        expected = expected.ipv4_mapped or expected if expected.version == 6 else expected
        reply_host = reply_host.ipv4_mapped or reply_host if reply_host.version == 6 else reply_host
        assert reply_host == expected, 'UDP reply source address changed'
        assert struct.unpack('!H', packet[4 + size:6 + size])[0] == TCP, 'UDP reply source port changed'
        assert packet[6 + size:] == marker.encode() + b':' + payload, 'UDP payload corrupted or wrong machine selected'

    def flow(self, host, marker, payload):
        self.send(host, payload)
        self.receive(host, marker, payload)


def local_flows(ports):
    socks, http_port = ports
    for host in ('127.0.0.1', PRIVATE, 'LOCALHOST.', '::1', '::ffff:127.0.0.1'):
        connect(http_port, host, 'client')
        socks_tcp(socks, host, 'client')
    plain_post(http_port, '127.0.0.1', 'client')
    with UdpAssociation(socks) as udp:
        for host in ('127.0.0.1', PRIVATE, '::1', '::ffff:127.0.0.1'):
            for payload in (bytes(range(256)) * 4, b'x'):
                udp.flow(host, 'client', payload)


def retry(check, label, timeout=20):
    deadline = time.monotonic() + timeout
    while True:
        try:
            check()
            return
        except (OSError, AssertionError) as error:
            if time.monotonic() >= deadline:
                raise AssertionError(label + ' timed out') from error
            time.sleep(.15)


def verify_udp_recovery(harness):
    failed = b'remote-before-recovery-must-not-replay'
    with harness.frontend() as ports, UdpAssociation(ports[0]) as udp:
        udp.udp.settimeout(.5)
        udp.send(PUBLIC, failed)
        try:
            udp.udp.recvfrom(65535)
        except TimeoutError:
            pass
        else:
            raise AssertionError('offline remote packet unexpectedly received a reply')
        udp.flow('127.0.0.1', 'client', b'local-before-recovery')
        for cycle in range(2):
            with harness.server():
                def recovered():
                    udp.flow('127.0.0.1', 'client', b'local-during-recovery')
                    udp.flow(PUBLIC, 'server', ('new-packet-after-recovery-%d' % cycle).encode())
                retry(recovered, 'same-association remote UDP recovery')
                assert failed not in harness.events('server', 'udp'), 'failed remote UDP packet was replayed'
            udp.flow('127.0.0.1', 'client', b'local-after-disconnect')
    print('PASS AnyTLS same-association remote UDP recovery after offline setup and carrier loss, local stays live and failed packet is never replayed', flush=True)


def verify(harness):
    with harness.frontend() as ports:
        local_flows(ports)
    print('PASS AnyTLS default offline local HTTP CONNECT/POST, SOCKS TCP/UDP, private/localhost/IPv6/mapped, POST buffering and bound replies', flush=True)
    with harness.server():
        with harness.frontend() as ports:
            connect(ports[1], PUBLIC, 'server')
            socks_tcp(ports[0], PUBLIC, 'server')
            plain_post(ports[1], PUBLIC, 'server')
            with UdpAssociation(ports[0]) as udp:
                for host, marker in [('127.0.0.1', 'client'), (PUBLIC, 'server'), ('::1', 'client'), (PUBLIC, 'server'), (PRIVATE, 'client')]:
                    for payload in (bytes(range(256)) * 4, b'x'):
                        udp.flow(host, marker, payload)
            before = len(harness.events('server', 'tcp'))
            relay.no_success(ports[1], REMOTE_ONLY)
            time.sleep(.1)
            assert len(harness.events('server', 'tcp')) == before, 'failed direct target fell back to reachable remote origin'
        print('PASS AnyTLS default public tunnel and mixed local/remote UDP association; failed direct target never reaches remote origin', flush=True)
        cases = [
            ('cidr = "127.0.0.0/8"\naction = "tunnel"', '127.0.0.1', 'server'),
            ('cidr = "192.168.71.1/32"\naction = "tunnel"', PRIVATE, 'server'),
            ('domain = "localhost"\naction = "tunnel"', 'localhost', 'server'),
            ('cidr = "::ffff:127.0.0.0/104"\naction = "tunnel"', '::ffff:127.0.0.1', 'server'),
        ]
        for rule, host, marker in cases:
            with harness.frontend('[routing]\n[[routing.rules]]\n' + rule + '\n') as ports:
                connect(ports[1], host, marker)
                socks_tcp(ports[0], host, marker)
                if host == '127.0.0.1':
                    connect(ports[1], 'LOCALHOST.', 'client')
                if host != 'localhost':
                    with UdpAssociation(ports[0]) as udp:
                        udp.flow(host, marker, b'explicit-tunnel')
        routing = '[routing]\n[[routing.rules]]\ncidr = "127.0.0.0/8"\naction = "direct"\n[[routing.rules]]\ncidr = "127.0.0.0/8"\naction = "tunnel"\n'
        with harness.frontend(routing) as ports:
            connect(ports[1], '127.0.0.1', 'client')
            socks_tcp(ports[0], '127.0.0.1', 'client')
            with UdpAssociation(ports[0]) as udp:
                udp.flow('127.0.0.1', 'client', b'first-match-direct')
        routing = '[routing]\nbypass_local = false\n[[routing.rules]]\ncidr = "127.0.0.0/8"\naction = "direct"\n'
        with harness.frontend(routing) as ports:
            connect(ports[1], '127.0.0.1', 'client')
            connect(ports[1], PRIVATE, 'server')
            with UdpAssociation(ports[0]) as udp:
                udp.flow('127.0.0.1', 'client', b'explicit-direct')
                udp.flow(PRIVATE, 'server', b'preset-disabled')
        print('PASS AnyTLS explicit CIDR/domain/mapped tunnel overrides, ordered first direct match, bypass_local=false retains explicit direct', flush=True)
    with harness.topology.backend('primary', 'hang'):
        routing = '[routing]\n[[routing.rules]]\ncidr = "192.168.71.1/32"\naction = "tunnel"\n'
        with harness.frontend(routing, transport='tlstcp') as ports, UdpAssociation(ports[0]) as udp:
            udp.send(PRIVATE, b'hanging-remote-setup')
            def carrier_attempted():
                assert harness.topology.events('primary', 'carrier'), 'hanging carrier not attempted'
            retry(carrier_attempted, 'hanging carrier attempted', timeout=3)
            udp.udp.settimeout(1)
            udp.flow('127.0.0.1', 'client', b'local-survives-remote-hang')
    print('PASS TLS/TCP hanging remote UDP setup does not block a local datagram in the same association', flush=True)
    verify_udp_recovery(harness)
    for transport in ('quic', 's2n-quic'):
        with harness.frontend(transport=transport, reverse=True) as ports:
            local_flows(ports)
            for cycle in range(2):
                with harness.server(transport):
                    retry(harness.reverse_probe, transport + ' reverse registration cycle %d' % cycle, timeout=90)
                    retry(lambda: connect(ports[1], PUBLIC, 'server'), 'reverse client public tunnel')
                    socks_tcp(ports[0], PUBLIC, 'server')
                    with UdpAssociation(ports[0]) as udp:
                        udp.flow(PUBLIC, 'server', b'reverse-public-udp')
                        udp.flow('127.0.0.1', 'client', b'reverse-local-udp')
                    local_flows(ports)
                    print('PASS', transport, 'reverse connection cycle', cycle, 'registration and public/local flows', flush=True)
                local_flows(ports)
        print('PASS', transport, 'reverse local HTTP/SOCKS/UDP before peer, registration/public tunnel on connect/reconnect, local survives disconnect', flush=True)


def binary_hashes():
    result = {}
    for name in ('certgen', 'stunnel_client', 'stunnel_server'):
        digest = hashlib.sha256()
        with (smoke.BIN / name).open('rb') as binary:
            while chunk := binary.read(1024 * 1024):
                digest.update(chunk)
        result[name] = digest.hexdigest()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision', help='frozen candidate Git SHA, printed with results')
    parser.add_argument('--output', type=pathlib.Path, help='retain configs, certificates, fixture events and process logs here')
    parser.add_argument('--fixture', choices=('client', 'server'), help=argparse.SUPPRESS)
    parser.add_argument('--directory', type=pathlib.Path, help=argparse.SUPPRESS)
    parser.add_argument('--isolated', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--outer-net-fd', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.fixture:
        fixture(args.directory, args.fixture)
        return
    if not args.revision:
        parser.error('--revision is required')
    if args.output:
        args.output = args.output.resolve()
    if not args.isolated:
        descriptor = os.open('/proc/self/ns/net', os.O_RDONLY)
        os.set_inheritable(descriptor, True)
        command = ['unshare', '--user', '--map-root-user', '--net', sys.executable, str(SCRIPT), '--isolated', '--outer-net-fd', str(descriptor), '--revision', args.revision]
        if args.output:
            command += ['--output', str(args.output)]
        os.execvp('unshare', command)
    if args.outer_net_fd is None or os.fstat(args.outer_net_fd).st_ino == os.stat('/proc/self/ns/net').st_ino:
        parser.error('launcher must create a separate network namespace')
    os.close(args.outer_net_fd)
    uid_map = pathlib.Path('/proc/self/uid_map').read_text().split()
    if len(uid_map) != 3 or uid_map[0] != '0' or uid_map[2] != '1':
        parser.error('launcher must use a single mapped root user')
    with contextlib.ExitStack() as stack:
        if args.output:
            args.output.mkdir(parents=True, exist_ok=False)
            directory = args.output
        else:
            directory = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='stunnel-routing-')))
        print('VERIFY revision=%s binaries=%s artifacts=%s' % (args.revision, smoke.BIN, directory), flush=True)
        hashes = binary_hashes()
        (directory / 'candidate.json').write_text(json.dumps({'revision': args.revision, 'binaries': str(smoke.BIN), 'sha256': hashes}, indent=2) + '\n')
        harness = Harness(directory, stack)
        verify(harness)
        assert binary_hashes() == hashes, 'candidate binaries changed during verification'
    print('PASS routing runtime checks revision=' + args.revision, flush=True)


if __name__ == '__main__':
    main()
