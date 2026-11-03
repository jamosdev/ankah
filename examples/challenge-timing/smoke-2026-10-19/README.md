# Smoke evidence, 19 October 2026

All 22 trials passed: two trials in each solver/fallback/quota cell, plus two
stale-proof rejection and fresh-continuation trials. These samples validate the
lab; two observations per cell do not establish a reference distribution. The
100-trial reference profile has not been run.

`summary.json` contains conditional nearest-rank percentiles and success counts;
`trials.json` retains each outcome, challenge age, difficulty, continuation,
observed CPU quota, browser version and worker trace. `expiry.txt` retains the
fixed-time +299/+300/+301 and future-clock boundary check.

`provenance.json` records the exact commands, commit, dirty source identities,
Release configuration, frozen executable hash, image identity and hardware. The
browser container uses the recorded 1.0 or 0.25 CPU quota; the latter is a
simulation. Native test validation ran concurrently on this host. No causal
claim about hardware or host differences follows from this smoke run.

The measured executable is frozen at
`/tmp/ankah-challenge-timing-verified/gateway`; later builds for denial accounting
verification do not alter these samples. The shipped solver sources, difficulty
18 and five-minute expiry were unchanged throughout the work.

`harness-failures/` retains earlier failures and their provenance. Initial
capture attempted to read a challenge document after successful continuation.
A subsequent run waited for a document event that could be replaced by
continuation. The corrected client captures metadata while parsing and waits
for navigation commit. The timeout-clock failure recorded 4813 ms between
asynchronously delivered trace messages despite accepted proof and successful
continuation. The final client records browser `performance.now()` timestamps
for the worker startup assertion, separately from message receipt timestamps.
These are observations about the lab checks, not evidence of a gateway expiry
or solver failure. Earlier unsuccessful samples remain in their original files.
