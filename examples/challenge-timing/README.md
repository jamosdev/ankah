# Challenge timing lab

This lab runs the shipped challenge controller, WebAssembly worker and WebCrypto
solver against the existing TLS browser fixture. Each trial starts a fresh
gateway with isolated persistence and a fresh browser container/context. It
leaves difficulty 18 and the five-minute expiry unchanged. Expiry includes
issuance +300 seconds; +301 is rejected. Future issuance is tolerated by 30
seconds, with 31 rejected. The native `pow` test exercises these boundaries
using explicit timestamps, without wall-clock sleeps.

Build a strict Release binary with WebAssembly enabled, then run:

```sh
cmake -S . -B build-access-release -DCMAKE_BUILD_TYPE=Release \
  -DANKAH_STRICT_WARNINGS=ON
cmake --build build-access-release --parallel 2
python3 -m unittest discover -s examples/challenge-timing -p 'test_*.py'
python3 examples/challenge-timing/run.py --executable build-access-release/ankah \
  --build build-access-release --profile smoke --output /tmp/challenge-timing-smoke
# Long reference run: 100 trials per solver/fallback/quota cell.
python3 examples/challenge-timing/run.py --executable build-access-release/ankah \
  --build build-access-release --profile reference --output /tmp/challenge-timing-reference
```

Requires Linux, Docker, Python with the repository's `brotli`/`hpack` test
dependencies, OpenSSL, and the native build prerequisites. The image reuses the
visitor-availability example's pinned Playwright package lock and Python base.
`--skip-build --image IMAGE` reuses a previously built lab image. Keep outputs
outside the source tree and use a fresh output directory for every run.

CPU quotas of 1.0 and 0.25 apply to the entire browser container cgroup, including
its WebAssembly worker and browser subprocesses. The 0.25 result is a simulation,
not a measurement of any particular mobile device. The gateway runs outside the
quota. The lab records the observed cgroup `cpu.max`, browser version and host
hardware; other host load remains a possible source of variation.

Both smoke trials and all 100 reference trials run in each of ten cells:
WebAssembly worker, WebCrypto, Worker unavailable, missing WebAssembly, and an
actual worker that never sends `ready`, at both quotas. The last case verifies
at least 4.9 seconds before termination and WebCrypto fallback, exercising the
shipped five-second startup timeout. The lab verifies worker solution messages
or WebCrypto entry to distinguish actual solver paths. Two extra browser trials
submit a fixture-signed, solved proof issued 600 seconds earlier, require a 403,
and then complete a fresh challenge and its continuation.

`trials.json` retains every success, failure and timeout. Each trial records
challenge-response-to-accepted-proof time, final continuation status, difficulty,
challenge age at response/acceptance, CPU quota and trace. `summary.json` reports
counts and nearest-rank conditional p50/p95/max among successful continuations.
No successful samples produces null percentiles. Two-trial smoke percentiles
only check the workflow; use the reference profile to study a distribution.

`provenance.json` records commit, dirty status, diff/tree identities (including
untracked source), executable hash, CMake configuration, exact commands, image
identity and hardware. Per-trial logs retain response statuses/headers, errors,
progress and a failure screenshot; `first-failure.json` retains the first failed
trial even if later trials pass. `expiry.txt` retains deterministic boundary
checks. An expired challenge or timed-out continuation remains a failed sample.
Do not infer a timing cause from these observations without controlled evidence.

The [recorded smoke run](smoke-2026-10-19/README.md) includes successful trials
and retained earlier harness failures.
