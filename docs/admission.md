# Admission limits and legitimate clients

Rate buckets belong to one gateway process and span all configured hosts.
Clients with the same resolved IP share a bucket, including clients with
independent proof cookies behind a NAT. Trusted forwarding headers affect this
identity only when the direct peer is a configured trusted proxy. Global and
per-IP settings are independent; the global bucket always constrains aggregate
admission. Completing or cancelling work releases concurrency, without refunding
rate tokens. Rejected attempts and polling probes can already have spent tokens.

## Startup settings

Each scalar accepts whole numbers from 1 through ten times its default:

| Class | Global burst | Global requests/s | Per-IP burst | Per-IP requests/s |
| --- | ---: | ---: | ---: | ---: |
| anonymous | 200 | 100 | 40 | 20 |
| protected (proved) | 1000 | 500 | 200 | 100 |
| crawler | 10 | 2 | 10 | 2 |

The twelve names follow `rate-CLASS-{global|client}-{burst|rps}`. For example:

```ini
rate-protected-client-burst=400
rate-protected-client-rps=150
```

The corresponding environment variables are
`ANKAH_RATE_PROTECTED_CLIENT_BURST=400` and
`ANKAH_RATE_PROTECTED_CLIENT_RPS=150`. Command-line equivalents are
`--rate-protected-client-burst 400 --rate-protected-client-rps 150`.
CLI values override environment values, which override the configuration file.
Invalid input reports the option and its allowed range at startup. Restart to
apply a change. Exact challenge-off upstream routes keep their existing
admission behavior and upstream policy capacity controls.

## Identify the rejection first

Attributable HTTP admission denials include `X-Ankah-Admission-Reason`, while
retaining their status and retry hints. Inspect the header before changing a
limit. A retry hint is neither reserved capacity nor a promise of success.

| Reason | Meaning | Response |
| --- | --- | --- |
| `anonymous_client_rate`, `protected_client_rate`, `crawler_client_rate` | Class bucket for the resolved IP is exhausted | Tune that class's client burst/rps after checking shared-IP demand |
| `anonymous_global_rate`, `protected_global_rate`, `crawler_global_rate` | Class bucket for the entire process is exhausted | Check aggregate demand across all hosts; tune global burst/rps |
| `crawler_concurrency` | Single crawler slot or Bing verification is occupied | Wait for active work or investigate its deadline; rates cannot free the slot |
| `connection_capacity`, `pending_header_capacity`, `anonymous_connection_capacity` | Socket or pending-header capacity is occupied | Investigate open/incomplete connections and proxy configuration |
| `upstream_policy_concurrency` | Configured upstream pool is occupied | Inspect policy occupancy; isolate callbacks and webhooks from browser pools |
| `shared_queue_capacity` | Shared or transport queue cannot hold more data | Investigate slow consumers, body bounds and process memory |
| `temporary_abuse_block` | Resolved address has an active abuse block | Review traffic and proxy identity; let the temporary block expire |
| `session_per_ip`, `session_anonymous_total`, `session_total` | 64 unsolved sessions/IP, 3072 anonymous unsolved sessions, or 4096 total sessions | Investigate unfinished challenges and shared-IP clients |
| `session_saved_body_memory` | Saved body memory budget is exhausted | Bound incoming POSTs and use exact API routes for machine clients |
| `session_allocation` | Session allocation or initialization failed | Inspect memory and allocation failures |

Increasing request rates cannot resolve fixed connection, queue, session or
crawler capacity. Policy concurrency is separately configurable and should be
increased only after checking backend capacity, deadlines and current occupancy.
Socket refusals and closures after a response starts have no new HTTP status.

Authenticated `GET /stats/admission` on the dashboard listener returns its own
version 1 JSON object with effective values/ranges, fixed capacities, current
policy occupancy, counters, collection start, overwritten count and the newest
256 denial events. The dashboard polls this endpoint while visible, explains
reasons, and supports reason/client filters and its existing address masking.
Masking changes presentation; authorized API clients receive resolved addresses.
Events contain sequence, Unix timestamp, reason, optional status, protocol, rate
class, address and configured host/route/policy identifiers. They exclude request
targets, queries, headers, cookies and bodies. Identifiers come from configuration.
Collection is in memory, starts fresh on restart/reset, and is cleared and
stopped when the dashboard is disabled. Existing statistics files are unchanged.

```sh
curl --fail -H "Authorization: Bearer $(cat dashboard.token)" \
  http://127.0.0.1:9000/stats/admission | python3 -m json.tool
curl --fail -H "Authorization: Bearer $(cat dashboard.token)" \
  http://127.0.0.1:9000/metrics
```

Prometheus exposes `ankah_admission_rejections_total{reason="..."}` and
`ankah_rate_limit{setting="rate-..."}`. Neither adds client-address labels.
Counters share the admission collection lifetime, including statistics resets.

## Webhooks and login callbacks

This complete layout gives browser requests, webhooks and callbacks independent
upstream pools. Paths and methods are exact unless `match=prefix` is explicit.
The primary host supplies gateway health and dashboard access; the application
host owns the routes. Create these files together, replacing the example names,
certificates and backend address for deployment.

```ini
# gateway.conf
listen=127.0.0.1:8443
public-origin=https://gateway.test:8443
upstream=127.0.0.1:8080
secret-file=secret
tls-cert=certificate.pem
tls-key=key.pem
http3=off
assets-dir=.
ankah-livez=/gateway-live
allow-prefix=/app-health
dashboard-listen=127.0.0.1:9000
dashboard-token-file=dashboard.token
virtual-host=application.conf
```

```ini
# application.conf
public-origin=https://app.test:8443
tls-cert=certificate.pem
tls-key=key.pem
route=login GET /login policy=browser query=allow challenge=on
route=account GET /account/ policy=browser match=prefix query=allow challenge=on
route=payment POST /hooks/payment policy=webhook challenge=off
route=callback-get GET /oauth/callback policy=callback query=allow challenge=off
route=callback-post POST /oauth/callback policy=callback query=allow challenge=off
route=backchannel POST /oauth/backchannel policy=callback challenge=off
upstream-policy=browser browser.conf
upstream-policy=webhook webhook.conf
upstream-policy=callback callback.conf
```

```ini
# browser.conf
upstream=127.0.0.1:8080
body-limit=65536
concurrency=2
connect-timeout-ms=5000
upload-timeout-ms=10000
response-timeout-ms=15000
```

```ini
# webhook.conf
upstream=127.0.0.1:8080
body-limit=262144
concurrency=4
connect-timeout-ms=3000
upload-timeout-ms=10000
response-timeout-ms=15000
```

```ini
# callback.conf
upstream=127.0.0.1:8080
body-limit=65536
concurrency=4
connect-timeout-ms=3000
upload-timeout-ms=5000
response-timeout-ms=10000
```

Generate local demonstration credentials and a certificate (use trusted
certificates and separately provisioned secrets for deployment):

```sh
python3 -c 'import secrets; print(secrets.token_hex(32))' > secret
python3 -c 'import secrets; print(secrets.token_hex(32))' > dashboard.token
chmod 600 secret dashboard.token
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=app.test \
  -addext 'subjectAltName=DNS:app.test,DNS:gateway.test' \
  -keyout key.pem -out certificate.pem
./build-access-release/ankah --config gateway.conf
```

The webhook backend must validate the provider signature/credential, signature
age and replay/idempotency key before side effects. Challenge exemption grants
no backend authorization. Ankah never retries these requests: the sender owns
bounded retries and the backend owns deduplication. A timeout may follow a
committed side effect, so retrying without an idempotency key is unsafe.

The login entry and account routes require browser proof. Configure the identity
provider's registered callback URL exactly and allow queries when its callback
contains `code`, `state` or similar fields. Callback/backchannel handlers still
validate state binding, tokens, issuer, audience, redirect URI, signatures and
credentials. Gateway proof does not replace those checks. Keep session and CSRF
validation in the backend. Do not replay callback POSTs as challenged browser
POSTs or share their upstream pool with long browser requests.

```sh
# Browser entry must remain challenged without proof (428).
curl --cacert certificate.pem --resolve app.test:8443:127.0.0.1 \
  -A 'Mozilla/5.0' -D - https://app.test:8443/login -o /tmp/login-challenge.html
# Exempt machine routes reach backend validation, which should reject invalid credentials.
curl --cacert certificate.pem --resolve app.test:8443:127.0.0.1 \
  -D - -X POST https://app.test:8443/hooks/payment --data-binary 'invalid-fixture'
curl --cacert certificate.pem --resolve app.test:8443:127.0.0.1 \
  -D - 'https://app.test:8443/oauth/callback?state=invalid-fixture&code=invalid-fixture'
# Run the synthetic backend tests, including browser-pool saturation with a separate callback pool.
ctest --test-dir build-access-release --output-on-failure -R '^route_policy$'
```

Use the browser host via local DNS/hosts configuration to complete a challenge
and verify return to `/login`. Exercise a real provider test delivery with valid
credentials, inspect the backend result and verify that only the intended exact
route/method is exempt. In the dashboard, inspect active/limit occupancy for each
pool while the browser pool is occupied.

## Monitoring and shared-IP tuning

With the configuration above:

```sh
# Gateway event loop, no backend call. Consumes the normal public rate budget.
curl --cacert certificate.pem --resolve gateway.test:8443:127.0.0.1 \
  --fail https://gateway.test:8443/gateway-live
# Backend implements /app-health. Its allowed prefix still consumes anonymous tokens without proof.
curl --cacert certificate.pem --resolve gateway.test:8443:127.0.0.1 \
  --fail https://gateway.test:8443/app-health
# Private dashboard metrics require authentication and do not consume public rate capacity.
curl --fail -H "Authorization: Bearer $(cat dashboard.token)" http://127.0.0.1:9000/metrics
```

Public dashboard requests may pass through public admission before dashboard
handling; prefer the private listener for monitoring. Application health on an
exact challenge-off route follows that route's policy capacity instead. Every
other public polling probe must be included in its class/IP budget.

Reproduce and verify bounded shared-IP tuning with the isolated fixture:

```sh
ctest --test-dir build-access-release --output-on-failure \
  -R '^(rate|admission_diagnostics)$' --repeat until-fail:5
```

`test_protocols_identity_and_accounting` admits two independent proof holders
from one IP, reports `protected_client_rate` for the next holder, admits another
IP, and then reports `protected_global_rate` when the aggregate budget is spent.
`test_bounded_increase` starts fresh processes with anonymous client bursts 2 and
4, admits each intended burst and rejects its excess. The fixed-time rate test
checks refill separately. These commands count all probes and do not sleep to
repair an exhausted budget.

For a production shared-IP denial, capture status, headers and a bounded body,
then find its matching reason/client event in the dashboard. Increase only the
relevant burst/rps within its displayed range, restart, reproduce the intended
burst, and verify that excess traffic still receives the expected rate reason.
If the event says policy concurrency, isolate the legitimate machine route in
its own pool instead of changing request rates. Keep all backend validation.

Optional browser and HTTP/3 checks use the images built by the challenge lab
and protocol matrix:

```sh
python3 tests/admission_browser_test.py "$PWD/build-access-release/ankah" "$PWD" ankah-challenge-timing:local
python3 tests/admission_h3_test.py "$PWD/build-access-release/ankah" "$PWD" ankah-protocol-client:local
```
