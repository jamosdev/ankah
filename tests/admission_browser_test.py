"""Check admission dashboard rendering using the challenge lab browser image."""
import subprocess
import sys
from pathlib import Path

executable, assets, image = sys.argv[1:]
sys.argv = [sys.argv[0], executable, assets]
from admission_diagnostics_test import gateway, proof

root = Path(__file__).resolve().parents[1]
with gateway('rate-protected-client-burst=1\nrate-protected-client-rps=1\n') as (request, admission, host):
    for identity in (1, 2):
        result = request('/private', {'Cookie': proof(host, identity), 'X-Forwarded-For': '192.0.2.1'})
    assert result[0] == 429, result
    subprocess.run(['docker', 'run', '--rm', '--network', 'host', '-v', f'{root}:/work:ro',
                    '--entrypoint', 'node', image, '/work/tests/dashboard_admission_test.cjs',
                    f'http://127.0.0.1:{request.dashboard_port}'], check=True, timeout=60)
