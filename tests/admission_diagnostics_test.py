"""Bounded startup settings and explicit rejection diagnostics, with isolated gateways."""
from contextlib import contextmanager
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

from process_support import gateway_command
from http2_client import Client as H2Client
from hpack import Decoder

EXE, ASSETS = sys.argv[1:3]
sys.argv = [sys.argv[0], *sys.argv[3:]]
DEFAULTS = dict(zip((f'rate-{kind}-{field}' for kind in ('anonymous', 'protected', 'crawler')
                    for field in ('global-burst', 'global-rps', 'client-burst', 'client-rps')),
                   (200, 100, 40, 20, 1000, 500, 200, 100, 10, 2, 10, 2)))
AUTH = {'Authorization': 'Bearer ' + 'b' * 64}


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def environment(extra=None):
    result = {k: v for k, v in os.environ.items() if not k.startswith('ANKAH_')}
    result.update(extra or {})
    return result


@contextmanager
def gateway(settings='', flags=(), env=None, tls=False):
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        public, dashboard = port(), port()
        host = f'localhost:{public}'
        (root / 'secret').write_text('a' * 64)
        (root / 'token').write_text('b' * 64)
        config = [f'listen=127.0.0.1:{public}', f'public-origin={"https" if tls else "http"}://{host}',
                  f'secret-file={root / "secret"}', f'assets-dir={ASSETS}',
                  f'dashboard-token-file={root / "token"}', f'dashboard-listen=127.0.0.1:{dashboard}',
                  'no-stats-file=true', 'no-session-state-file=true', 'proxy-abuse-profile=off',
                  'ankah-healthz=/health', 'trusted-proxy=127.0.0.1/32']
        if tls:
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                            '-subj', '/CN=localhost', '-keyout', str(root / 'key'), '-out', str(root / 'cert'),
                            '-days', '1'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            config += [f'tls-cert={root / "cert"}', f'tls-key={root / "key"}']
        (root / 'config').write_text('\n'.join(config) + '\n' + settings)
        process = subprocess.Popen(gateway_command(EXE, ['--config', str(root / 'config'), *flags]),
                                   cwd=root, env=environment(env), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

        def request(path, headers=None, method='GET', stats=False):
            cls = http.client.HTTPSConnection if tls and not stats else http.client.HTTPConnection
            options = {'context': ssl._create_unverified_context()} if tls and not stats else {}
            client = cls('127.0.0.1', dashboard if stats else public, timeout=8, **options)
            client.request(method, path, headers={'Host': host, **(headers or {})})
            response = client.getresponse()
            result = response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
            client.close()
            return result

        request.dashboard_port = dashboard

        def admission():
            result = request('/stats/admission', AUTH, stats=True)
            assert result[0] == 200, (result[0], result[1], result[2][:256])
            return json.loads(result[2])

        try:
            for _ in range(250):
                if process.poll() is not None:
                    raise AssertionError(process.stderr.read().decode())
                try:
                    # Readiness stays on the private, uncharged dashboard listener.
                    if request('/stats/admission', stats=True)[0] == 401:
                        break
                except OSError:
                    time.sleep(.02)
            else:
                raise AssertionError('gateway did not listen')
            yield request, admission, host
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            if process.returncode:
                print(process.stderr.read(8192).decode(errors='replace'), file=sys.stderr)
            process.stderr.close()


def proof(host, identity):
    fields = f'2.{identity:032x}.{int(time.time()) + 1800}'
    signature = hmac.new(bytes.fromhex('a' * 64), f'pass|{host}|{fields}'.encode(), hashlib.sha256).hexdigest()
    return 'ankah_pass=' + fields + '.' + signature


class Diagnostics(unittest.TestCase):
    def test_defaults_bounds_and_precedence(self):
        with gateway() as (request, admission, _):
            data = admission()
            self.assertEqual(data['v'], 1)
            self.assertTrue(data['restart_required'])
            self.assertEqual({name: v['value'] for name, v in data['limits'].items()}, DEFAULTS)
            for name, default in DEFAULTS.items():
                self.assertEqual(data['limits'][name], {'value': default, 'min': 1, 'max': default * 10})
            self.assertEqual(request('/stats/admission', stats=True)[0], 401)
            self.assertEqual(request('/stats/admission', AUTH, 'POST', stats=True)[0], 405)
        settings = ''.join(f'{name}=1\n' for name in DEFAULTS)
        env = {'ANKAH_' + name.upper().replace('-', '_'): '2' for name in DEFAULTS}
        flags = [part for name, default in DEFAULTS.items() for part in ('--' + name, str(default * 10))]
        with gateway(settings, env=env) as (_, admission, _):
            self.assertTrue(all(v['value'] == 2 for v in admission()['limits'].values()))
        with gateway(settings, flags, env) as (_, admission, _):
            self.assertEqual({n: v['value'] for n, v in admission()['limits'].items()}, {n: v * 10 for n, v in DEFAULTS.items()})

    def test_invalid_values(self):
        for name, default in DEFAULTS.items():
            for invalid in ('0', '-1', '1.5', 'garbage', str(default * 10 + 1), '18446744073709551616'):
                with self.subTest(name=name, value=invalid):
                    reply = subprocess.run(gateway_command(EXE, ['--' + name, invalid]), env=environment(),
                                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)
                    self.assertEqual(reply.returncode, 2, reply.stderr)
                    self.assertIn(f'{name}: permitted range 1..{default * 10}'.encode(), reply.stderr)

    def test_protocols_identity_and_accounting(self):
        for tls in (False, True):
            # Two independent proof identities share a two-token IP bucket.
            # Other IPs are independent; three accepted requests spend the global burst.
            settings = ('rate-protected-client-burst=2\nrate-protected-client-rps=1\n'
                        'rate-protected-global-burst=3\nrate-protected-global-rps=1\n')
            with self.subTest(tls=tls), gateway(settings, tls=tls) as (request, admission, host):
                for identity in (1, 2):
                    result = request('/private?secret-query', {'Cookie': proof(host, identity), 'X-Forwarded-For': '192.0.2.1'})
                    self.assertEqual(result[0], 502, result)  # Admitted; fixture has no upstream.
                result = request('/private?secret-query', {'Cookie': proof(host, 3), 'X-Forwarded-For': '192.0.2.1', 'Authorization': 'Bearer secret-credential'})
                self.assertEqual(result[0], 429, result)
                self.assertEqual(result[1]['x-ankah-admission-reason'], 'protected_client_rate', result)
                result = request('/private', {'Cookie': proof(host, 4), 'X-Forwarded-For': '192.0.2.2'})
                self.assertEqual(result[0], 502, result)
                result = request('/private', {'Cookie': proof(host, 5), 'X-Forwarded-For': '192.0.2.3'})
                self.assertEqual(result[1].get('x-ankah-admission-reason'), 'protected_global_rate', result)
                data = admission()
                self.assertEqual(sum(data['counters'].values()), 2, data)
                self.assertEqual([e['sequence'] for e in data['events']], [2, 1])
                self.assertEqual(data['events'][1]['ip'], '192.0.2.1')
                self.assertEqual(data['events'][1]['host'], host)
                self.assertEqual(data['events'][1]['protocol'], 'http/1.1-tls' if tls else 'http/1.1')
                self.assertNotIn('secret-query', json.dumps(data))
                self.assertNotIn('secret-credential', json.dumps(data))
                metrics = request('/metrics', AUTH, stats=True)
                self.assertIn(b'ankah_admission_rejections_total{reason="protected_client_rate"} 1', metrics[2])
                self.assertNotIn(b'192.0.2.', metrics[2])
                self.assertEqual(request('/stats/reset', AUTH, 'POST', stats=True)[0], 200)
                self.assertEqual(admission()['events'], [])
                self.assertEqual(request('/settings/disable', AUTH, 'POST', stats=True)[0], 204)
                with self.assertRaises(OSError):
                    request('/stats/admission', AUTH, stats=True)

    def test_session_reason_ring_overwrite_and_reset(self):
        # Exactly 324 charged requests fit in both initial bursts. Session
        # admission rejects after 64 unsolved challenges; no refill is needed.
        settings = 'rate-anonymous-client-burst=400\nrate-anonymous-global-burst=2000\n'
        with gateway(settings) as (request, admission, _):
            for _ in range(64):
                result = request('/private')
                self.assertEqual(result[0], 428, (result[0], result[1], result[2][:256]))
            for index in range(260):
                result = request(f'/private?fixture-secret={index}', {'Authorization': 'Bearer fixture-secret'})
                self.assertEqual((result[0], result[1].get('x-ankah-admission-reason')),
                                 (503, 'session_per_ip'), (result[0], result[1], result[2][:256]))
            data = admission()
            self.assertEqual((len(data['events']), data['overwritten']), (256, 4))
            self.assertEqual([event['sequence'] for event in data['events']], list(range(260, 4, -1)))
            self.assertEqual(data['counters']['session_per_ip'], 260)
            self.assertEqual(sum(data['counters'].values()), 260)
            self.assertNotIn('fixture-secret', json.dumps(data))
            self.assertEqual(request('/stats/reset', AUTH, 'POST', stats=True)[0], 200)
            cleared = admission()
            self.assertEqual(cleared['events'], [])
            self.assertEqual((cleared['overwritten'], sum(cleared['counters'].values())), (0, 0))
            # Resetting statistics leaves actual session occupancy intact.
            result = request('/private')
            self.assertEqual(result[1].get('x-ankah-admission-reason'), 'session_per_ip', result)
            self.assertEqual(admission()['events'][0]['sequence'], 1)

    def test_pending_socket_refusal_has_no_http_status(self):
        for tls in (False, True):
            with self.subTest(tls=tls), gateway(tls=tls) as (_, admission, host):
                port_number = int(host.split(':')[1])
                sockets = []
                try:
                    for _ in range(32):
                        sockets.append(socket.create_connection(('127.0.0.1', port_number), timeout=5))
                    with socket.create_connection(('127.0.0.1', port_number), timeout=5) as extra:
                        try:
                            extra.sendall(b'x')
                            self.assertEqual(extra.recv(16), b'')
                        except (BrokenPipeError, ConnectionResetError):
                            pass
                    event, = admission()['events']
                    self.assertEqual((event['reason'], event['status'], event['ip'], event['rate_class']),
                                     ('pending_header_capacity', None, '127.0.0.1', 'none'))
                finally:
                    for held in sockets:
                        held.close()

    def test_http2_reason_and_identity(self):
        settings = 'rate-protected-client-burst=1\nrate-protected-client-rps=1\n'
        with gateway(settings, tls=True) as (_, admission, host):
            class Client(H2Client):
                def __init__(self, *args):
                    self.headers = {}
                    self.decoder = Decoder()
                    super().__init__(*args)

                def process_frame(self, kind, flags, stream_id, payload):
                    if kind == 1:
                        self.headers.setdefault(stream_id, {}).update(self.decoder.decode(payload))
                    super().process_frame(kind, flags, stream_id, payload)

            client = Client('127.0.0.1', int(host.split(':')[1]), host.split(':')[0])
            try:
                for stream, identity in ((1, 1), (3, 2)):
                    client.request(stream, 'GET', '/private', host, 0,
                                   headers={'cookie': proof(host, identity), 'x-forwarded-for': '192.0.2.9'})
                    client.wait_for(lambda: stream in client.ended, 8, 'admission response')
                self.assertEqual(client.headers[1][':status'], '502', client.headers)
                self.assertEqual(client.headers[3][':status'], '429', client.headers)
                self.assertEqual(client.headers[3]['x-ankah-admission-reason'], 'protected_client_rate')
                event, = admission()['events']
                self.assertEqual((event['ip'], event['protocol'], event['reason']),
                                 ('192.0.2.9', 'h2', 'protected_client_rate'))
            finally:
                client.close()

    def test_bounded_increase(self):
        # Each budget is tested in a fresh process. No refill is assumed.
        for burst in (2, 4):
            with gateway(f'rate-anonymous-client-burst={burst}\nrate-anonymous-client-rps=1\n') as (request, _, _):
                for _ in range(burst):
                    result = request('/private')
                    self.assertEqual(result[0], 428, (result[0], result[1], result[2][:256]))
                result = request('/private')
                self.assertEqual(result[1].get('x-ankah-admission-reason'), 'anonymous_client_rate', result)


if __name__ == '__main__':
    unittest.main()
