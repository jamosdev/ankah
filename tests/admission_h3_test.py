"""Check HTTP/3 admission with the pinned protocol-matrix client image."""
import json
from pathlib import Path
import subprocess
import sys


def client(options):
    import asyncio
    import ssl
    from aioquic.asyncio import connect
    from aioquic.h3.connection import H3_ALPN
    from aioquic.quic.configuration import QuicConfiguration
    sys.path.insert(0, str(Path(__file__).parent / 'protocol_matrix'))
    from clients import H3Protocol

    async def run():
        configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
        configuration.verify_mode = ssl.CERT_NONE  # Local self-signed fixture only.
        configuration.server_name = 'localhost'
        async with connect('127.0.0.1', options['port'], configuration=configuration,
                           create_protocol=H3Protocol) as protocol:
            replies = []
            for cookie in options['cookies']:
                response = await protocol.request('GET', 'https', options['host'], '/private?secret-query',
                                                  {'cookie': cookie, 'x-forwarded-for': '192.0.2.10'})
                headers = {k.decode(): v.decode() for k, v in response['headers']}
                replies.append((headers, bytes(response['body'])[:256].decode()))
            assert replies[0][0][':status'] == '502', replies
            assert replies[1][0][':status'] == '429', replies
            assert replies[1][0]['x-ankah-admission-reason'] == 'protected_client_rate', replies
            assert replies[1][1] == 'Rate limit exceeded\n', replies
            print(json.dumps(replies))
    asyncio.run(run())


def main():
    if sys.argv[1] == '--client':
        client(json.loads(sys.argv[2]))
        return
    executable, assets, image = sys.argv[1:]
    sys.argv = [sys.argv[0], executable, assets]
    from admission_diagnostics_test import gateway, proof
    root = Path(__file__).resolve().parents[1]
    with gateway('rate-protected-client-burst=1\nrate-protected-client-rps=1\n', tls=True) as (_, admission, host):
        options = {'port': int(host.split(':')[1]), 'host': host,
                   'cookies': [proof(host, 1), proof(host, 2)]}
        command = ['docker', 'run', '--rm', '--network', 'host', '-v', f'{root}:/work:ro',
                   '--entrypoint', 'python3', image, '/work/tests/admission_h3_test.py', '--client', json.dumps(options)]
        reply = subprocess.run(command, capture_output=True, text=True, timeout=30)
        assert reply.returncode == 0, (command, reply.returncode, reply.stdout, reply.stderr)
        event, = admission()['events']
        assert (event['reason'], event['ip'], event['protocol']) == ('protected_client_rate', '192.0.2.10', 'h3'), event
        assert 'secret-query' not in json.dumps(admission())
        print(reply.stdout, end='')


if __name__ == '__main__':
    main()
