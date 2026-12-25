#!/usr/bin/env python3
"""Run shipped challenge solvers in fresh browser containers with cgroup CPU quotas."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import selectors
import shutil
import subprocess
import sys
import time

from report import summarize

ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(ROOT / 'tests'))
from docker_images import replacing  # noqa: E402


def command(args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kwargs).stdout.strip()


def stale_proof(port):
    nonce = '01' * 16
    issued = int(time.time()) - 600
    fields = f'{nonce}.{issued}.18'
    signature = hmac.new(bytes.fromhex('5a' * 32), f'challenge|submit.test:{port}|{fields}'.encode(), hashlib.sha256).hexdigest()
    counter = 0
    while int.from_bytes(hashlib.sha256(f'{nonce}:{counter}'.encode()).digest(), 'big') >> 238:
        counter += 1
    return {'challenge': fields + '.' + signature, 'answer': counter}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--executable', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--profile', choices=('smoke', 'reference'), default='smoke')
    parser.add_argument('--image', default='ankah-challenge-timing:local')
    parser.add_argument('--skip-build', action='store_true')
    parser.add_argument('--timeout-seconds', type=int, default=310)
    args = parser.parse_args()
    args.output = args.output.resolve()
    if args.output.exists() and any(args.output.iterdir()):
        parser.error("output directory must be empty to preserve previous evidence")
    args.output.mkdir(parents=True, exist_ok=True)
    frozen_executable = args.output / "gateway"
    shutil.copy2(args.executable.resolve(), frozen_executable)
    provenance = {'commit': command(['git', 'rev-parse', 'HEAD'], cwd=ROOT),
                  'dirty_status': command(['git', 'status', '--porcelain=v1'], cwd=ROOT),
                  'source_diff_sha256': hashlib.sha256(subprocess.check_output(['git', 'diff', 'HEAD'], cwd=ROOT)).hexdigest(),
                  'command': sys.argv, 'hardware': platform.uname()._asdict(), 'cpu_count': os.cpu_count(),
                  'cpuinfo': Path('/proc/cpuinfo').read_text(), 'profile': args.profile,
                  'executable_sha256': hashlib.sha256(args.executable.read_bytes()).hexdigest(),
                  'build_configuration': (args.build / 'CMakeCache.txt').read_text(), 'commands': [],
                  'quotas': [1.0, .25], 'simulation_quota': .25}
    # Include untracked publishable source in the dirty-source identity too.
    source_hash = hashlib.sha256()
    for path in sorted(set(command(['git', 'ls-files', '--cached', '--others', '--exclude-standard'], cwd=ROOT).splitlines())):
        source = ROOT / path
        if source.is_file():
            source_hash.update(path.encode() + b'\0' + source.read_bytes())
    provenance['source_tree_sha256'] = source_hash.hexdigest()
    def save():
        (args.output / 'provenance.json').write_text(json.dumps(provenance, indent=2) + '\n')
    save()
    if not args.skip_build:
        build = ['docker', 'build', '-t', args.image, '-f', 'examples/challenge-timing/Dockerfile', '.']
        provenance['commands'].append(build)
        with (args.output / 'image-build.log').open('w') as log, replacing(args.image):
            subprocess.run(build, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True)
    command(['docker', 'image', 'inspect', args.image])
    # "commit" says what the image was built from, if this run built it.
    provenance.update(image=args.image, image_built=not args.skip_build)
    expiry = ['ctest', '--test-dir', str(args.build.resolve()), '-R', '^pow$', '--output-on-failure', '--no-tests=error']
    provenance['commands'].append(expiry)
    checked = subprocess.run(expiry, capture_output=True, text=True)
    (args.output / 'expiry.txt').write_text(checked.stdout + checked.stderr)
    provenance['expiry_returncode'] = checked.returncode
    save()
    trials = []
    modes = ('wasm-worker', 'webcrypto', 'worker-unavailable', 'missing-webassembly', 'worker-startup-timeout')
    count = 2 if args.profile == 'smoke' else 100
    cells = [(cpu, mode, index) for cpu in (1.0, .25) for mode in modes for index in range(count)]
    cells += [(1.0, 'stale-proof', index) for index in range(2)]
    first_failure = False
    for number, (cpu, mode, index) in enumerate(cells):
        name = f'{number:04d}-{cpu}-{mode}-{index}'
        output = args.output / name
        output.mkdir()
        fixture_cmd = [sys.executable, str(ROOT / 'tests/browser_fixture.py'), str(frozen_executable), str(ROOT), '-', '--no-dashboard']
        provenance['commands'].append(fixture_cmd)
        result = {'cpu': cpu, 'mode': mode, 'trial': index, 'success': False}
        with (output / 'fixture.log').open('w') as log:
            fixture = subprocess.Popen(fixture_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(fixture.stdout, selectors.EVENT_READ)
                    if not selector.select(30):
                        raise RuntimeError('Fixture startup timeout')
                    metadata = json.loads(fixture.stdout.readline())
                options = {**result, 'port': metadata['port'], 'timeout_ms': args.timeout_seconds * 1000}
                if mode == 'stale-proof':
                    options['stale'] = stale_proof(metadata['port'])
                container_name = f'ankah-timing-{os.getpid()}-{number}'
                cmd = ['docker', 'run', '--rm', '--name', container_name, '--network', 'host', '--cpus', str(cpu), '--shm-size', '512m',
                       '--user', f'{os.getuid()}:{os.getgid()}', '-e', 'HOME=/tmp',
                       '-v', f'{output}:/output', args.image, json.dumps(options)]
                provenance['commands'].append(cmd)
                save()
                run = subprocess.run(cmd, capture_output=True, text=True, timeout=args.timeout_seconds + 90)
                (output / 'stdout.log').write_text(run.stdout)
                (output / 'stderr.log').write_text(run.stderr)
                if run.returncode:
                    raise RuntimeError(f'Browser container exited {run.returncode}: {run.stderr[:1024]}')
                result = json.loads(run.stdout.splitlines()[-1])
                result['fixture'] = metadata
                result['simulation'] = cpu == .25
            except Exception as error:
                result.update(failure=str(error), timeout='timeout' in str(error).lower())
            finally:
                if 'container_name' in locals():
                    subprocess.run(['docker', 'rm', '-f', container_name], capture_output=True)
                    del container_name
                fixture.stdin.close()
                try:
                    fixture.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    fixture.terminate()
                    fixture.wait(timeout=10)
                fixture.stdout.close()
        trials.append(result)
        (output / 'trial.json').write_text(json.dumps(result, indent=2) + '\n')
        if not result.get('success') and not first_failure:
            first_failure = True
            (args.output / 'first-failure.json').write_text(json.dumps({'trial_directory': name, 'result': result}, indent=2) + '\n')
        (args.output / 'trials.json').write_text(json.dumps(trials, indent=2) + '\n')
        (args.output / 'summary.json').write_text(json.dumps(summarize(trials), indent=2) + '\n')
        print(f'{name}: {"passed" if result.get("success") else result.get("failure")}', flush=True)
    save()
    return 1 if first_failure or checked.returncode else 0


if __name__ == '__main__':
    raise SystemExit(main())
