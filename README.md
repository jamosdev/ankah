# Ankah -- **A**utomatic.[NAC](https://www.cisco.com/site/us/en/learn/topics/security/what-is-network-access-control-nac.html).**K**eeping.**A**vailability.**H**igh

![Stylized corporate logo merging the number 41113 with the motif of the letters A N K](41113-corporate.png)

Ankah challenges unverified traffic and limits admitted requests to help
protect application capacity. It runs between your existing HTTPS proxy and
application on a VPS or in Docker.

## Protect an existing site

Keep your HTTPS proxy and application. Insert Ankah on a private HTTP hop:

```text
existing HTTPS proxy -> Ankah :8000 -> private application
```

- **[Docker Compose](docs/quickstart.md#docker-compose):** a separate unprivileged
  gateway container, your existing application image and command, and persistent
  credentials and state.
- **[Native Linux service](docs/quickstart.md#native-linux-with-systemd):** Ubuntu
  24.04 on x86-64, a versioned source build or verified release package, and systemd.

Both walkthroughs include complete configuration, proxy forwarding examples,
credential setup, and upgrade/rollback steps. Start with the
[required substitutions](docs/quickstart.md#before-starting).

### Verify before cutover

Check `/ankah/livez` with the public Host, then stage the HTTPS proxy change for
your testing source. Use a fresh browser to solve a challenge, continue to the
original application URL, revisit with the solved session, and sign in to the
dashboard. Only then route all traffic through Ankah. Follow the copyable
[verification and rollback steps](docs/quickstart.md#verification-and-cutover).

## Features and documentation

See the [operator dashboard and mascot settings](docs/dashboard.md),
[proxy trust and TLS](docs/tls-and-proxies.md), [monitoring](docs/monitoring.md),
[browser challenges](docs/browser-challenges.md), [static serving](docs/static-serving.md),
[virtual hosts](docs/virtual-hosts.md), [linked gateways](docs/gateway-links.md),
[release packages](docs/release-packages.md), and [limitations](docs/limitations.md).

This open-source lightweight web firewall is intended to help small websites and
servers handle aggressive scraper bots and automated traffic overload. It can also help
a python web app have its static files (like CSS, JavaScript, and images) served
directly in production without needing a separate web server configuration like
Nginx or an external storage service like Amazon S3.

  - It supports a [synology-DSM](https://kb.synology.com/en-global/DSM/help/DSM/AdminCenter/system_login_portal_advanced) style TLS terminating reverse proxy (no complex
    reverse proxy routing/nginx config is required unlike other solutions).
  - Trusted proxy networks are explicit and forwarded headers are rebuilt safely.
  - Static files are packaged at build time and served before Daphne / Gunicorn etc,
    so [WhiteNoise](https://pypi.org/project/whitenoise/) is unnecessary at runtime.
  - Django [collectstatic](https://docs.djangoproject.com/en/6.1/ref/contrib/staticfiles/) output is supported.
  - Upload limits, body timeouts, graceful docker shutdown, [health routes](https://kubernetes.io/docs/reference/using-api/health-checks/),
    [metrics](https://grafana.com/docs/grafana/latest/fundamentals/intro-to-prometheus/), and static caching are covered.
  - A full test suite (python 3.12 scripts and docker with caddy) with [git CI](https://docs.github.com/en/actions/get-started/continuous-integration)
  - Curl and Wget can obtain a pass through the terminal proof-of-work solver,
    so administrators do not need to open a browser. Admitted requests still
    follow rate limits; those limits may exceed an application's capacity.
  - It forwards the startup and shutdown of the wrapped script / process. So
    docker shutdown travels through Ankah connection draining, then to the wrapped
    script. And a script / process crash bubbles up through Ankah to then arrive at
    the Docker reporting and control layer, where you can manage it like normal.
  - Supports DOTS (Distributed Denial-of-Service Open Threat Signaling) data-channel
    filtering [RFC 8783](https://www.rfc-editor.org/rfc/rfc8783.html), which lets an upstream filtering point block repeat flooders before
    they reach your server. See [DOTS data-channel filtering](docs/dots.md) and the
    [worked example](examples/dots-benchmark/README.md).
  - The challenge mascot can be changed from the dashboard or customised with a single Dockerfile line when deploying.

## Visitor availability evidence

The useful question is whether legitimate visitors can reach your application
during the traffic you expect. The [visitor-availability benchmark](examples/visitor-availability/README.md)
compares the same Django application directly, behind Ankah, and behind Ankah
with DOTS. It covers unsolved floods and clients that earn and reuse proof,
with separate Chromium measurements for new and returning visitors. Its reports
include correct application responses per offered visit, successful-visit p95,
challenge delays and failures, backend work, and the resources of the complete
serving deployment, including the DOTS edge and database.

The [18 October local reference result](examples/visitor-availability/reference-2026-10-18/README.md)
completed all 75 trials with valid offered load. At 40 and 200 unsolved attacker
requests/second, both protected deployments delivered 100% of legitimate visits.
When the attacker solved and reused proof at 200 requests/second, Ankah delivered
0.4% of new visits and 6.2% of returning visits; Ankah with DOTS delivered 0.3%
and 3.2%. Read these success rates alongside the reported latency, challenge
time, and complete serving costs. Public raw-artifact hosting and remote CI
validation remain pending.

The full reference profile uses five five-minute repeats per scenario. Short
smoke runs check the harness and are not evidence of stable latency or a
capacity advantage. Use the documented commands to retain observations and
recalculate the report. The reference workload is one CPU-bound endpoint on
one Docker host; it does not establish performance for database-heavy sites,
distributed attacks, other devices, or your deployment. Challenge-solving
clients can reach the application and consume its capacity.

The separate [DOTS worked example](examples/dots-benchmark/README.md) demonstrates
upstream filtering of new connections from a source that never solves a
challenge. Neither backend receives attacker work in that example. Its two
different applications and client policies do not establish a comparable
visitor-availability or total-resource advantage. Gateway memory alone is not
a measurement of visitor availability.

## Why this is important
Bots making your site slow and causing timeouts hurts normal users, crawlers, APIs, SEO,
accessibility, and conversion.

Client-side proof-of-work challenges increase the cost of obtaining access;
they do not establish that a client is human or prevent an admitted client from
overloading an application. By default Ankah allows verified supported crawlers
and challenges other protected requests. Repeated per-client rate rejections
and other documented abuse patterns can trigger a temporary local ban with
the default conservative [abuse policy](docs/proxy-abuse.md).

Ankah is product neutral. It works just as well in front of nodejs as it does python.

## Crawler behaviour and monitoring

Google common-crawler address ranges bypass challenges. Bingbot claims are
verified through reverse and matching forward DNS lookups. Crawler traffic
shares a burst of ten requests, a refill of two requests per second, and one
concurrency slot across the process. A Bing lookup also occupies that slot.
Completing a request releases the slot without refunding its rate token.
Contention or exhausted rate capacity returns `429` with a one-second retry
hint; that hint does not reserve admission.

These controls do not guarantee unchanged crawling, indexing, or rankings.
[Google explains](https://developers.google.com/crawling/docs/crawlers-fetchers/reduce-crawl-rate)
that significant numbers of `429` or server-error responses reduce crawling
across the hostname, including URLs that still return content. Sustained
failures can also affect indexing.

Monitor verified crawler response statuses, rejection reasons, response times,
and application capacity. Check Search Console crawl statistics and indexing
reports after deployment and policy changes. Persistent crawler rejections
need investigation rather than an assumption that the bypass preserves search
visibility. See [monitoring and exact admission limits](docs/monitoring.md).

## Quick download
- Linux x64 (musl): [download the latest package](https://github.com/jamosdev/ankah/releases/latest/download/ankah-linux-musl-x64.tar.gz)
- macOS arm64: [download the latest package](https://github.com/jamosdev/ankah/releases/latest/download/ankah-macos-arm64.tar.gz)
- Windows x64: [download the latest package](https://github.com/jamosdev/ankah/releases/latest/download/ankah-windows-x64.zip)
- [Browse GitHub releases](https://github.com/jamosdev/ankah/releases) or [GitLab releases](https://gitlab.101174.xyz/public-releases/ankah/-/releases/permalink/latest).

Choose a version and verify its archive against that host's `SHA256SUMS`.
Keep the `assets` directory from the archive and pass its path with
`--assets-dir`. See [release packages](docs/release-packages.md) for a Dockerfile
that downloads a binary without compiling Ankah.
The Linux and macOS links become available with the first versioned release.


## Synopsis
The gateway accepts HTTP/1.1 and can negotiate HTTP/2 over its optional TLS
listener and HTTP/3 over QUIC on the same port. It forwards requests to a
local application server over HTTP/1.1.
It can start that server as a child process. The browser challenge can be
solved on the original device or by scanning a QR code with a phone. A browser
without JavaScript shows the QR code immediately; a browser that is stuck (still
solving after ten seconds) shows it too. The phone marks the original browser
session as solved, then the original browser uses its Finished button to
continue. A Python based terminal solver is available through a Bash/CMD script.
The gateway supports conditional requests and serves assets at paths containing
their SHA-256 digest with `Cache-Control: public, max-age=31536000, immutable`.
Challenge pages and scripts use `Cache-Control: no-store`.

The browser normally searches for an answer in a single WebAssembly worker.
If the worker or module cannot start, it falls back to the Web Crypto solver.
Both use the same challenge and answer endpoint. The QR option remains
available on the original page.

> Ankah Core is licensed under the GNU Lesser General Public License,
> version 3 or any later version. See [LICENSE](LICENSE)
>
> Ankah Core consists of the Ankah source files and public interfaces
> identified as core in the source tree and build system. Modifications
> to Ankah Core remain subject to the LGPL.
>
> Independent integration modules that use Ankah's documented integration
> interfaces may be distributed under terms chosen by their authors,
> including proprietary terms. Such modules are not part of Ankah Core
> and are not bound by the LGPL (unless they copied Ankah Core code).


Protocol upgrade requests require an existing solved browser session or pass.
Clients should complete an ordinary GET challenge before opening a WebSocket.
Requests sent upstream receive canonical forwarding headers derived from the
configured public origin and the resolved client address. Forwarded client
addresses can be accepted from explicitly configured proxy networks.

For a blocked GET, `Finished` redirects to the exact original path and query.
For a blocked POST, Ankah holds the original headers and raw body in process
memory and the page carries a one-use continuation token. The token form
submits to the original path; Ankah replaces that form with the saved request
before forwarding it. This preserves multipart boundaries and binary form
parts. The phone never receives the browser session cookie or saved request.

Saved POST bodies are limited to 2 MiB each and 64 MiB for the server in total.
**This only affects the case where an unrecognized POST method arrives from a
user who hasn't completed the proof of work challenge, and gets greeted with
the challenge page to prove themselves while Ankah holds onto their submitted
data before forwarding the original POST to the destination web application
once they successfully verify**. The receiving gateway keeps an unsolved POST
locally; linked peers receive its saved request only after proof and only when
the browser continues on another gateway. Session snapshots are enabled by
default and can contain saved POST bodies.
This will almost never happen to a normal user because how could someone even
get to the point of uploading a file (or posting a form) without having to have
loaded the website (and get challenged) to begin with? If the POST data is
abandoned then an unsolved session expires after five minutes, a solved but
unsent session after thirty. Normal posts go straight through in a streaming
manner and never enter into these buffer limits.

Session snapshots restore recent sessions and saved requests after a restart.
Snapshots are scheduled every 30 seconds and on clean shutdown. A sudden stop
can lose requests created since the last durable snapshot, and slow storage can
extend that window. A blocked POST larger
than 2 MiB, or a blocked request with a method other than GET or POST, is refused
with a link to the unlock page: a browser that accepts HTML gets a small page with
an Unlock link, curl and Wget get the terminal solver instructions, and other
clients get the link as text. The link returns to the page named by a
same-origin `Referer`, or to `/`.

`GET /ankah/unlock` is available on every configured virtual host and always issues a fresh challenge, even to a client that has
already passed one, and never reaches the application. After Finished it
redirects to `/`, or to the path given as `?return=<path>`. The return path is
used exactly as written, without percent decoding, and must be a local path
starting with a single `/`. Visiting the page replaces the browser session
cookie, so a browser that was already allowed must solve the new challenge
before continuing. `/ankah/unlock?return=/ankah/unlock` repeats the proof of
work on every visit, which is useful for testing the solvers.

Active challenge pages include the original particle background on every host.
It respects reduced motion and loads independently of the solver. See
[challenge backgrounds and browser verification](docs/browser-challenges.md).

Ankah can also serve packaged application static files directly. The build
helper detects common Python web app and frontend directories, then writes a
content addressed bundle for Ankah to load at startup. See
[build time static serving](docs/static-serving.md).
The builder also stores gzip and Brotli variants. Static responses support
single and multipart byte ranges, and a bounded memory cache retains hot
compressed files. Selected static prefixes can require proof of work and share
global and per-client connection and bandwidth limits, with a no-script browser
queue.

## Build and test

Requires C99 and C++17 compilers, CMake, libuv, Mbed TLS, nghttp2, Python 3,
and Clang with a WebAssembly target and LLD. Node is used for the browser solver
tests. The Python tests use `Brotli==1.2.0` and `hpack==4.2.0`. Set
`-DANKAH_WASM_SOLVER=OFF` to build with only the Web Crypto fallback.
CMake downloads llhttp 9.4.3, qrcodegen, stb_image_write, ngtcp2 1.25.0,
nghttp3 1.18.0, and AWS-LC 5.4.0 during the build. qrcodegen is MIT
licensed; stb_image_write is available under the public domain or MIT license.
Mascot upload optimization uses vendored ExoQuant (MIT) and LodePNG (zlib).
Their source revisions, local patches, and licence notices are recorded under
`third_party/`; release packages include both notices.

The generated HTTP header classifier and language registry are checked in, so
normal builds do not need gperf (or write into the source tree). After changing
either `.gperf` source, install GNU gperf 3.1 and run:

```sh
cmake -S . -B build
cmake --build build --target regenerate-header-names
cmake --build build --target regenerate-language-names
cmake --build build --target verify-header-names verify-language-names
```

If gperf was installed after the build directory was configured, rerun the
first command so CMake refreshes its cached program path.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

For changes to deployment templates, run the isolated
[deployment acceptance checks](tests/deployment/README.md) as well.

Windows x64 builds use MinGW and can be tested from Linux with Wine. A script
for Windows itself builds a commit and runs every test natively. The
Windows build uses pinned static copies of libuv, Mbed TLS, nghttp2, the QUIC
libraries, and AWS-LC and
produces a runtime package containing the executable and browser assets. See
[Windows builds](docs/windows.md).
Linux and macOS release packaging is described in
[release packages](docs/release-packages.md).

### Test isolation and timing

Keep independent admission scenarios in separate gateway processes. A crawler
request finishing releases the one concurrency slot; it does not restore a
rate token. The crawler bucket starts with ten tokens and refills at two per
second. Some paths charge rate admission before checking crawler contention,
so a rejected attempt may still consume a token. Count all requests and retry
probes in a scenario against the initial burst, assuming no time has passed.
Adding a scenario to an existing process can invalidate earlier budget counts.

Test token exhaustion and refill with explicit timestamps in
`tests/rate_test.c`. Use events or bounded polling for asynchronous completion,
with every probe included in the request budget. Sleeps and retries until a
test passes can hide accidental dependence on refill.

Check the status and rejection reason together. Direct HTTP/1 and HTTP/2
distinguish `Crawler concurrency exceeded` from `Rate limit exceeded`; TLS
HTTP/1 currently returns `Rate limit exceeded` for both. For that path, use a
held upstream request and a fresh, bounded request budget to establish
contention. Keep status, headers, and a bounded body sample in assertion
diagnostics. A response length alone does not establish success.

Every gateway fixture should place session, statistics, secret, and dashboard
token files in its temporary directory, or disable persistence when it is not
under test. Reuse paths only for intentional restart/recovery tests. CTest also
runs each Python integration test in a fresh temporary working directory via
`tests/process_support.py`, preventing default `ankah.sessions.*` and
`ankah.stats.*` files from leaking between test runs. To get the same isolation
when running a test directly, pass absolute script and executable paths:

```sh
python3 tests/process_support.py "$PWD/tests/admission_test.py" \
  "$PWD/build/ankah" "$PWD/build/libankah-crawler-dns-fixture.so"
```

The DNS fixture argument is for a dynamically linked Linux build. It uses
`LD_PRELOAD`; a static executable cannot load it. macOS and Windows run the
admission suite without that argument and omit verified-Bing fixture cases.
Linux static packaging currently excludes the admission test, so keep the
dynamic Linux CI job as a required check.

Choose a gateway port that must be known before the gateway starts with
`unused_port()` from `tests/process_support.py`. A port taken from a bind to
port 0 and then closed returns to the ephemeral range. Before the gateway binds
it, a helper server or the gateway's own TLS internal listener can be given
that port, and a restart reopens the same window. `unused_port()` picks a free
port outside that range and never returns the same port twice in one process.
A readiness check should confirm that the gateway itself is listening:
`wait_for_gateway()` waits for the gateway's own `Ankah listening on` line
before connecting, or the test waits for a response or certificate only the
gateway produces. A successful connection to the port does not show which
process accepted it. `tests/port_harness_test.py` holds a controlled collision
for these helpers; extend it when changing them.

For timing-sensitive changes, use an unused build directory with an explicit
build type, then repeat the focused tests. With the build prerequisites above:

```sh
cmake -S . -B build-release-check -DCMAKE_BUILD_TYPE=Release \
  -DANKAH_STRICT_WARNINGS=ON
cmake --build build-release-check --parallel 2
ctest --test-dir build-release-check --output-on-failure --timeout 180
ctest --test-dir build-release-check --output-on-failure --timeout 180 \
  -R '^(rate|admission)$' --repeat until-fail:5
```

GitLab tests Debug and Release builds on Linux and repeats the Release rate
and admission tests. Check that environment as well as the development host
before publishing. Repetition helps expose timing dependencies; fixed time and
isolated state are what remove them. Preserve the first failure, its command,
commit, build configuration, executable hash, and response diagnostics. A
later pass or an identical executable does not identify which host difference
affected timing without measurements.

Install Debian packages in CI jobs and their images with
`scripts/apt-install-bounded.sh`. It limits each download phase in wall-clock
time and retries it a bounded number of times, because apt's own timeout did
not end a stalled mirror connection. An image whose build context does not
contain `scripts/` receives it as the named build context `ankah_scripts`
(`additional_contexts` in compose, `--build-context` for `docker build`). Each
Docker CI job carries a `timeout` of about 2.5 times its slowest healthy run,
so a stall fails in minutes instead of at the one-hour project limit.

## Local example

Create a private 32-byte secret as 64 lowercase hexadecimal characters:

```sh
python3 -c 'import secrets; print(secrets.token_hex(32))' > ankah.secret
chmod 600 ankah.secret
./build/ankah --listen 127.0.0.1:8000 --upstream 127.0.0.1:8001 \
  --public-origin http://localhost:8000 --secret-file ankah.secret \
  --assets-dir . -- python3 -m daphne mysite.asgi:application -b 127.0.0.1 -p 8001
```

The same settings can be kept in a configuration file and selected explicitly:

```ini
# ankah.conf
listen=127.0.0.1:8000
upstream=127.0.0.1:8001
public-origin=http://localhost:8000
secret-file=ankah.secret
assets-dir=.
allow-prefix=/health
allow-prefix=/assets/
```

```sh
./build/ankah --config ankah.conf -- \
  python3 -m daphne mysite.asgi:application -b 127.0.0.1 -p 8001
```

Configuration is applied in this order: built-in defaults, the file named by
`--config`, process environment variables, and command-line options. A scalar
value in a later layer replaces an earlier value. Repeated `allow-prefix`,
`trusted-proxy`, `static-throttle-prefix`, and `ankah-link` values accumulate
across layers.
No file is read unless `--config path` is present.

File keys are the long command-line names without `--`. Blank lines and lines
whose first non-space character is `#` are ignored. Spaces around the key and
value are ignored, and the first `=` separates them. Values do not use quoting
or escapes. Relative paths in the file are made absolute relative to the
configuration file's directory, with `.` and `..` removed without following
symbolic links. Relative paths supplied through the environment or command
line remain relative to the process working directory.

Each option also has an environment variable formed by changing its name to
uppercase, replacing hyphens with underscores, and adding `ANKAH_`. For
example, `public-origin` is `ANKAH_PUBLIC_ORIGIN`. The health variables use the
shorter names `ANKAH_HEALTHZ`, `ANKAH_LIVEZ`, and `ANKAH_READYZ`. An environment
variable supplies one occurrence of a repeated option. `no-stats-file` and
`no-session-state-file` accept `true`, `false`, `1`, or `0` in the file and
environment; their command-line forms mean `true`.

`--allow-prefix /path` exempts a path prefix from the challenge. Use a distinct
secret for each deployment. The upstream address must be reachable only by
trusted local processes.

A client that has passed the challenge, or requests an allowed prefix, may
send a request body of up to 1 GiB to the application over HTTP/1.1.
`--max-upload-mb n` changes this limit, and `0` keeps the 16 MiB limit that
applies to every other request. Valid HTTP/1.1 chunked bodies are accepted on
upstream routes, with their decoded size counted against the same limit.
Chunked bodies are rejected on Ankah's own paths, health checks, and static
files; fixed-length bodies on those routes stay limited to 16 MiB. HTTP/1.1
bodies have 120 seconds of upload grace. After that, a body larger than 16 MiB
must keep up an average of 64 KiB per second from the start of the request.
Once a body larger than 16 MiB has arrived, the application has five minutes
to start its final reply. Interim responses do not extend that deadline.
Smaller requests use a 30-second reply idle timeout. HTTP/2 buffering, flow
control, and timeout behavior, including its connection idle timer, are
described in [TLS, HTTP/2, and proxy addresses](docs/tls-and-proxies.md).

Ankah's dashboard, challenge pages, command-line challenge, and local human-readable
responses negotiate `Accept-Language` in English (`en`), Japanese (`ja`), and
Spanish (`es`). Responses include `Content-Language` and `Vary: Accept-Language`.
Regional tags such as `ja-JP` and `es-MX` use their base language; unsupported
ranges fall back to English. `--log-unknown-languages path` records
unsupported normalized ranges, one per line, without client or request data.
The file is opened once in append mode, flushed after writes, and capped at
1 MiB.

When Ankah starts an application after `--`, the two processes share a
lifecycle. If the application exits, Ankah closes its listeners and exits
instead of restarting the application. Configure Docker, systemd, Kubernetes,
or another service supervisor to restart the complete service. These
supervisors are better equipped to apply restart backoff and retry limits,
avoid tight crash loops, and distinguish intentional shutdown from failure.

A complete [HTTPS HAProxy to Ankah to Django example](examples/haproxy-django/README.md)
shows trusted-proxy abuse blocking and connection flood rejection.

## Graceful shutdown in containers

On POSIX systems, `SIGTERM` or `SIGINT` starts a graceful shutdown. Ankah stops
admitting application work, returns `503 Service Unavailable` with
`Retry-After: 1` to new HTTP/1.1 requests, sends HTTP/2 clients a `GOAWAY`,
and sends HTTP/3 clients a shutdown notice. Requests and streams accepted
before the signal may finish. Configured
health and liveness routes remain available during the drain, while the
readiness route returns 503. Active static downloads are no longer bandwidth
limited, and queued downloads are discarded. A second signal forces remaining
connections to close.

An application started after `--` remains available until public requests have
drained. Ankah then sends it `SIGTERM`, waits for it to exit, saves statistics,
and exits successfully. An externally managed upstream is not signalled.

Docker sends its stop signal to the container's PID 1. Run Ankah directly with
an exec-form `ENTRYPOINT` or `CMD`, or make the last line of an entrypoint
script use `exec`. A container init may be PID 1 instead if it forwards signals
to Ankah. A shell that remains between Docker and Ankah may consume the signal
and prevent draining.

Docker Compose can provide the hard deadline for the drain:

```yaml
services:
  ankah:
    stop_signal: SIGTERM
    stop_grace_period: 2m
```

Choose a grace period long enough for the largest in-progress download at full
speed and, when using `--`, for the child application to stop afterward. Ankah
does not impose another drain deadline. When the Compose grace period expires,
Docker sends `SIGKILL`, which immediately ends the process and its connections.
Use `docker stop`, `docker compose stop`, or `docker compose down` for a normal
drain; `docker kill` bypasses it.

For direct TLS, HTTP/2, HTTP/3, certificate reload, IPv6 address syntax, and proxy
configuration, see [TLS and proxy configuration](docs/tls-and-proxies.md).

The dashboard is on at `/ankah-admin/` by default, with a generated token in
`ankah.dashboard.token`. `--dashboard-listen` selects a private listener instead;
`--dashboard-public-route` selects another public route. `--no-dashboard` turns
off access and collection from startup. Traffic statistics have hourly history
for 30 days and daily history for about 11 years in a fixed 1.2 MiB store. The
dashboard serves throughput, connections, resource limits and challenge
outcomes. Statistics are saved to bounded snapshots in the working directory
by default. Signed-in users can turn off the dashboard and its counters until
restart. See the [operator dashboard](docs/dashboard.md).

For public gateway health overrides, Prometheus scraping, application and
static asset checks, and a standalone Uptime Kuma example, see
[external health monitoring](docs/monitoring.md).

## Out of scope

See [out-of-scope features](docs/limitations.md) for features Ankah will not
implement.

## Linked gateways

Multiple gateways can share solved sessions and temporary client blocks through
authenticated links. Each gateway still checks browser sessions and signed
passes locally. See [linked gateway configuration](docs/gateway-links.md) for
mesh setup, POST continuation, and session storage.

![Port 41113 belongs to Ankah who defends your docker instances from spam](41113-artist.jpg)

The default listen port is `8000`. Use `--listen 127.0.0.1:8002` (or another
free address and port) for an additional instance, with its own credentials and
state paths.

## Licenses
Ankah itself is composed of original Ankah core files which are licensed [LGPL](LICENSE),
and the files vendored from other projects:

Ankah includes [particles.js](https://vincentgarreau.com/particles.js/), which is licensed under the MIT:
> The MIT License (MIT)
>
> Copyright (c) 2015, Vincent Garreau
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in
> all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
> THE SOFTWARE.

The DOTS benchmark worked example fetches a pinned copy of
[NTT DATA go-dots](https://github.com/nttdots/go-dots) at build time and applies
local patches from `examples/dots-benchmark/edge/third_party/patches/`.
go-dots is distributed under the Apache 2.0 license:
> Apache License
> Version 2.0, January 2004
> http://www.apache.org/licenses/
>
>   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION
>
>   1. Definitions.
>
>      "License" shall mean the terms and conditions for use, reproduction,
>      and distribution as defined by Sections 1 through 9 of this document.
>
>      "Licensor" shall mean the copyright owner or entity authorized by
>      the copyright owner that is granting the License.
>
>      "Legal Entity" shall mean the union of the acting entity and all
>      other entities that control, are controlled by, or are under common
>      control with that entity. For the purposes of this definition,
>      "control" means (i) the power, direct or indirect, to cause the
>      direction or management of such entity, whether by contract or
>      otherwise, or (ii) ownership of fifty percent (50%) or more of the
>      outstanding shares, or (iii) beneficial ownership of such entity.
>
>      "You" (or "Your") shall mean an individual or Legal Entity
>      exercising permissions granted by this License.
>
>      "Source" form shall mean the preferred form for making modifications,
>      including but not limited to software source code, documentation
>      source, and configuration files.
>
>      "Object" form shall mean any form resulting from mechanical
>      transformation or translation of a Source form, including but
>      not limited to compiled object code, generated documentation,
>      and conversions to other media types.
>
>      "Work" shall mean the work of authorship, whether in Source or
>      Object form, made available under the License, as indicated by a
>      copyright notice that is included in or attached to the work
>      (an example is provided in the Appendix below).
>
>      "Derivative Works" shall mean any work, whether in Source or Object
>      form, that is based on (or derived from) the Work and for which the
>      editorial revisions, annotations, elaborations, or other modifications
>      represent, as a whole, an original work of authorship. For the purposes
>      of this License, Derivative Works shall not include works that remain
>      separable from, or merely link (or bind by name) to the interfaces of,
>      the Work and Derivative Works thereof.
>
>      "Contribution" shall mean any work of authorship, including
>      the original version of the Work and any modifications or additions
>      to that Work or Derivative Works thereof, that is intentionally
>      submitted to Licensor for inclusion in the Work by the copyright owner
>      or by an individual or Legal Entity authorized to submit on behalf of
>      the copyright owner. For the purposes of this definition, "submitted"
>      means any form of electronic, verbal, or written communication sent
>      to the Licensor or its representatives, including but not limited to
>      communication on electronic mailing lists, source code control systems,
>      and issue tracking systems that are managed by, or on behalf of, the
>      Licensor for the purpose of discussing and improving the Work, but
>      excluding communication that is conspicuously marked or otherwise
>      designated in writing by the copyright owner as "Not a Contribution."
>
>      "Contributor" shall mean Licensor and any individual or Legal Entity
>      on behalf of whom a Contribution has been received by Licensor and
>      subsequently incorporated within the Work.
>
>   2. Grant of Copyright License. Subject to the terms and conditions of
>      this License, each Contributor hereby grants to You a perpetual,
>      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
>      copyright license to reproduce, prepare Derivative Works of,
>      publicly display, publicly perform, sublicense, and distribute the
>      Work and such Derivative Works in Source or Object form.
>
>   3. Grant of Patent License. Subject to the terms and conditions of
>      this License, each Contributor hereby grants to You a perpetual,
>      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
>      (except as stated in this section) patent license to make, have made,
>      use, offer to sell, sell, import, and otherwise transfer the Work,
>      where such license applies only to those patent claims licensable
>      by such Contributor that are necessarily infringed by their
>      Contribution(s) alone or by combination of their Contribution(s)
>      with the Work to which such Contribution(s) was submitted. If You
>      institute patent litigation against any entity (including a
>      cross-claim or counterclaim in a lawsuit) alleging that the Work
>      or a Contribution incorporated within the Work constitutes direct
>      or contributory patent infringement, then any patent licenses
>      granted to You under this License for that Work shall terminate
>      as of the date such litigation is filed.
>
>   4. Redistribution. You may reproduce and distribute copies of the
>      Work or Derivative Works thereof in any medium, with or without
>      modifications, and in Source or Object form, provided that You
>      meet the following conditions:
>
>      (a) You must give any other recipients of the Work or
>          Derivative Works a copy of this License; and
>
>      (b) You must cause any modified files to carry prominent notices
>          stating that You changed the files; and
>
>      (c) You must retain, in the Source form of any Derivative Works
>          that You distribute, all copyright, patent, trademark, and
>          attribution notices from the Source form of the Work,
>          excluding those notices that do not pertain to any part of
>          the Derivative Works; and
>
>      (d) If the Work includes a "NOTICE" text file as part of its
>          distribution, then any Derivative Works that You distribute must
>          include a readable copy of the attribution notices contained
>          within such NOTICE file, excluding those notices that do not
>          pertain to any part of the Derivative Works, in at least one
>          of the following places: within a NOTICE text file distributed
>          as part of the Derivative Works; within the Source form or
>          documentation, if provided along with the Derivative Works; or,
>          within a display generated by the Derivative Works, if and
>          wherever such third-party notices normally appear. The contents
>          of the NOTICE file are for informational purposes only and
>          do not modify the License. You may add Your own attribution
>          notices within Derivative Works that You distribute, alongside
>          or as an addendum to the NOTICE text from the Work, provided
>          that such additional attribution notices cannot be construed
>          as modifying the License.
>
>      You may add Your own copyright statement to Your modifications and
>      may provide additional or different license terms and conditions
>      for use, reproduction, or distribution of Your modifications, or
>      for any such Derivative Works as a whole, provided Your use,
>      reproduction, and distribution of the Work otherwise complies with
>      the conditions stated in this License.
>
>   5. Submission of Contributions. Unless You explicitly state otherwise,
>      any Contribution intentionally submitted for inclusion in the Work
>      by You to the Licensor shall be under the terms and conditions of
>      this License, without any additional terms or conditions.
>      Notwithstanding the above, nothing herein shall supersede or modify
>      the terms of any separate license agreement you may have executed
>      with Licensor regarding such Contributions.
>
>   6. Trademarks. This License does not grant permission to use the trade
>      names, trademarks, service marks, or product names of the Licensor,
>      except as required for reasonable and customary use in describing the
>      origin of the Work and reproducing the content of the NOTICE file.
>
>   7. Disclaimer of Warranty. Unless required by applicable law or
>      agreed to in writing, Licensor provides the Work (and each
>      Contributor provides its Contributions) on an "AS IS" BASIS,
>      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
>      implied, including, without limitation, any warranties or conditions
>      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
>      PARTICULAR PURPOSE. You are solely responsible for determining the
>      appropriateness of using or redistributing the Work and assume any
>      risks associated with Your exercise of permissions under this License.
>
>   8. Limitation of Liability. In no event and under no legal theory,
>      whether in tort (including negligence), contract, or otherwise,
>      unless required by applicable law (such as deliberate and grossly
>      negligent acts) or agreed to in writing, shall any Contributor be
>      liable to You for damages, including any direct, indirect, special,
>      incidental, or consequential damages of any character arising as a
>      result of this License or out of the use or inability to use the
>      Work (including but not limited to damages for loss of goodwill,
>      work stoppage, computer failure or malfunction, or any and all
>      other commercial damages or losses), even if such Contributor
>      has been advised of the possibility of such damages.
>
>   9. Accepting Warranty or Additional Liability. While redistributing
>      the Work or Derivative Works thereof, You may choose to offer,
>      and charge a fee for, acceptance of support, warranty, indemnity,
>      or other liability obligations and/or rights consistent with this
>      License. However, in accepting such obligations, You may act only
>      on Your own behalf and on Your sole responsibility, not on behalf
>      of any other Contributor, and only if You agree to indemnify,
>      defend, and hold each Contributor harmless for any liability
>      incurred by, or claims asserted against, such Contributor by reason
>      of your accepting any such warranty or additional liability.
>
>   END OF TERMS AND CONDITIONS


Additional exact-route TLS hosts, per-host certificates, Unix upstreams and
streaming limits are described in [virtual hosts](docs/virtual-hosts.md).

See [admission diagnostics and integration recipes](docs/admission.md) for bounded startup
rate settings, rejection causes, policy isolation and verification commands.
