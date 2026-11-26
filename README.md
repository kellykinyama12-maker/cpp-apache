# cpp-apache

A pure C++ web server for the dart-apache port, built on
[cpp-quiche](../cpp-quiche), our own QUIC and HTTP/3 stack. The first release
covers static files, CGI and FastCGI (PHP or anything else), and reverse
proxying, over HTTP/3 with an HTTPS/1.1 fallback. See [docs/PLAN.md](docs/PLAN.md).

## Status

| Sprint | Content | State |
|---|---|---|
| A | Config, PEM certificates, event loop, resolver, static files, HTTP/3 listener, access log, graceful stop | **Done**: aioquic, Edge and h3spec (85/85) pass |
| B | HTTPS/1.1 and plain HTTP/1.1 over TCP, with `Alt-Svc` advertising HTTP/3 | **Done**: pipelining, keep-alive, framing and smuggling checks, Edge discovers h3 |
| C | Reverse proxy to HTTP/1.1 upstreams over both transports | **Done**: streaming both ways, pooled keep-alive upstreams, failover, timeouts, cancellation |
| D | CGI/1.1 and FastCGI (php-cgi, php-fpm, any CGI program) | **Done**: php-cgi over CGI and FastCGI, Python CGI, uploads, cancellation, pooled FastCGI |
| E | Linux build, profiling-driven optimization, PMTU discovery, NGINX benchmarks | **Done**: Linux build (ASan clean), single-core results in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) (h3 100 KiB 1.82x, 1 MiB 1.46x; 1 KiB 0.86x) |
| F | Multicore: `--workers`, connection-ID routing, Linux `SO_REUSEPORT` forwarding, Windows dispatcher | **Done**: NAT-rebinding interop with 4 workers on Windows and Linux, TSan and ASan clean; with 4 workers each, h3 100 KiB 1.70x, h3 proxy 1.39x, h1 1 KiB 0.76x |
| G | Reload with worker generations: SIGHUP or `--reload=PID`, certificate and access log reopened | **Done**: 8 in-flight requests on 4 workers survive a reload on Windows and Linux (dart-apache keeps 1-3 of 8, A14); TSan and ASan clean |
| H | Hot static files in memory (`--static-cache`, dart-apache compatible) | **Done**: same responses from memory as from disk (unit and interop), changes noticed after 1 s; against nginx with `open_file_cache`, ratios unchanged (h3 100 KiB 1.88x, 1 KiB 0.86x) |
| I | Per-request cost in the transports (QPACK, stream bookkeeping, allocation); epoll/IOCP if profiles call for them | Next |

## Transports

| Flags | TCP | UDP |
|---|---|---|
| (none) | HTTP/1.1 | |
| `--https` | HTTPS/1.1 | |
| `--http3` | HTTPS/1.1 with `Alt-Svc: h3=":PORT"` | HTTP/3 on the same port number |
| `--h3-only` | | HTTP/3 |

- **HTTP/1.1** runs on AWS-LC's libssl (TLS 1.2 and 1.3, ALPN `http/1.1`)
  with the same certificate as HTTP/3. Connections are persistent, and
  pipelined requests are answered in order.
- **Request bodies** may be Content-Length or chunked, and are read only as
  the handler asks for them. `Expect: 100-continue` is answered only then.
  A body larger than `--max-body` gets 413, and an unread body closes the
  connection rather than being parsed as the next request.
- **Responses** are framed by Content-Length, chunked, or close (HTTP/1.0).
- **Framing is strict** (RFC 9112 sections 6.3 and 11.2):
  - Content-Length together with Transfer-Encoding, conflicting
    Content-Lengths, obs-fold, whitespace before the colon, bare CR, and a
    missing or repeated Host are all 400;
  - codings other than `chunked` are 501.
- **Idle timeout:** `--idle-timeout` (default 120 s) also ends slow heads
  (slowloris), and clients that stop sending a body or reading a response.
  It does not run while a request waits on its handler (an upstream); the
  proxy has its own timeout.
- **Browsers and Alt-Svc:** Chromium only follows `Alt-Svc` to QUIC when the
  certificate chains to a publicly trusted root, so with a self-signed or
  private-CA certificate Edge and Chrome stay on HTTPS/1.1. The interop test
  checks that Edge finds the Alt-Svc, connects to the advertised UDP port
  and stops only at that check.

## Static files

- DirectoryIndex (default `index.html`; `index.php,index.html` once PHP is
  mapped), and a 301 for a directory without its trailing slash (the query
  is kept).
- MIME types from the dart-apache table.
- Strong `ETag` and `Last-Modified`; conditional requests (If-Match,
  If-Unmodified-Since, If-None-Match, If-Modified-Since, If-Range) in RFC
  9110 order.
- Single byte ranges (206/416); several ranges get the whole file.
- HEAD, 405 with `Allow`, and the SPA fallback (`--spa`).
- Files are streamed in 64 KiB chunks as HTTP/3 stream credit allows. They
  are never buffered whole, unless the static cache holds them.
- **Static cache** (`--static-cache`, as in dart-apache): each worker keeps
  hot files of up to `--static-cache-max-bytes` (default 1 MiB) in memory,
  within a 64 MiB budget per worker (least recently used first out).
  - A hit costs no file-system access at all: no path resolution, no stat,
    no open or read. Responses are byte-for-byte the same as without it,
    with the same validators, conditional requests and ranges.
  - An entry is trusted for 1 s after it was loaded or checked (dart-apache's
    validity; nginx's `open_file_cache_valid` is 60 s by default). The next
    request after that resolves the path again with every check below, and
    keeps the bytes only if the same file has the same size and mtime. So a
    changed or deleted file can be served as it was for up to a second.
  - It holds no open files, so on Windows cached files can still be
    replaced or deleted.
  - Not implemented: dart-apache's precomputed gzip (cpp-apache does not
    compress), and its `--cache` response micro-cache (rejected).
- Refused: `..` (403); hidden files and directories except `.well-known`
  (403); symlinks and junctions that leave the root (403); unmapped
  `.php`/`.phtml`/`.phar` sources (403); and on Windows, names that alias
  another file (`x.php::$DATA`, trailing dots or spaces, device names). See
  [docs/dart-apache-defects.md](docs/dart-apache-defects.md) A1 for why.

## Reverse proxy

```powershell
cpp-apache.exe --http3 --dev --root=C:\sites\example `
  --proxy=/api=http://10.0.0.5:8080,http://10.0.0.6:8080 --proxy=/admin/=http://127.0.0.1:9000
```

- **Routes** are checked before the document root, longest prefix first. A
  prefix matches whole path segments: `/api` matches `/api` and `/api/x`,
  not `/apix`. Paths with `.` or `..` segments get 400 on proxy routes. The
  request target is forwarded unchanged.
- **Upstreams** are plain HTTP/1.1. They are resolved at startup and tried
  in round-robin order; one that refuses or times out on connect is skipped
  for the next. Idle keep-alive connections are pooled (up to 64 per
  upstream, for 15 s) and checked before reuse. A reused connection that
  closes before answering is retried once on a new connection, but only for
  idempotent requests without a body.
- **Streaming:** bodies stream both ways through 64 KiB buffers. A slow
  client pauses reading from the upstream, and a slow upstream pauses
  reading the request body. Request bodies keep their Content-Length, or
  are sent chunked when the length is unknown (HTTP/3 without
  Content-Length, chunked HTTP/1.1). An HTTP/3 body that disagrees with its
  Content-Length is refused, and never written past that length, so it
  cannot smuggle a second request onto a pooled connection.
- **Headers:** hop-by-hop fields, including those named in `Connection`, are
  dropped in both directions. `Host` is the upstream's. `X-Forwarded-For`
  (appended), `X-Forwarded-Proto` and `X-Forwarded-Host` describe the
  client. HTTP/3 cookie crumbs are joined into one `Cookie` field.
  `Set-Cookie` and `Content-Encoding` pass through unchanged.
- **Upstream responses** are parsed strictly: Content-Length together with
  Transfer-Encoding, conflicting lengths, obs-fold and bare CR get 502.
  Interim 1xx responses are not relayed.
- **Errors:** a dead upstream gets 502 and `--proxy-timeout` (default 60 s,
  for connect and for each period without progress) gets 504. After the
  head is sent, a failure aborts the response so the client sees it
  truncated. A client that goes away closes the upstream connection.

See [docs/dart-apache-defects.md](docs/dart-apache-defects.md) A2-A8 for
the dart-apache proxy defects these choices fix.

## CGI and FastCGI

```powershell
# PHP through CGI (one php-cgi process per request).
cpp-apache.exe --http3 --dev --root=C:\sites\app --php-cgi=php-cgi --front-controller=/index.php
# PHP through FastCGI: php-fpm, or on Windows `php-cgi -b 127.0.0.1:9000`.
cpp-apache.exe --http3 --dev --root=C:\sites\app --php-fpm=127.0.0.1:9000 --fastcgi-pool=4
# Any language: extension mappings and CGI directories.
cpp-apache.exe --root=C:\sites\x --cgi=.py=python --cgi=.pl=perl --cgi-dir=/cgi-bin
```

- **Mappings:**
  - `--php-cgi=PROG` and `--cgi=.ext=PROG` run PROG with the script's path.
    An empty PROG runs the script itself.
  - `--php-fpm=HOST:PORT` and `--fastcgi=.ext=HOST:PORT` send scripts to a
    FastCGI responder.
  - Every file under a `--cgi-dir` runs as a program, through its
    extension's mapping if it has one.
  - Interpreters are found on PATH at startup, and a missing one stops the
    server.
  - Scripts run only with a mapping. Without one, PHP sources get 403.
- **Request mapping:** `SCRIPT_NAME` and `PATH_INFO` are split at the
  first segment that names a script (`/app.php/extra`). With
  `--front-controller`, requests for missing files run that script with
  the original `REQUEST_URI` (Laravel, Symfony, WordPress permalinks).
- **Environment (RFC 3875):**
  - It carries the usual variables, plus `REQUEST_URI`, `HTTPS`,
    `REQUEST_SCHEME`, `REMOTE_PORT` and `REDIRECT_STATUS` (which php-cgi
    requires).
  - Request fields become `HTTP_*`, except `Proxy` (httpoxy) and names
    with characters other than letters, digits and `-`, which could
    impersonate other fields.
  - HTTP/3's `:authority` becomes `HTTP_HOST`.
  - CGI programs also get PATH and, on Windows, SystemRoot, COMSPEC, TEMP
    and the like. Nothing else from the server's environment is passed.
- **Request bodies:**
  - Bodies stream to stdin or FastCGI STDIN.
  - A body with no declared length (chunked HTTP/1.1, HTTP/3) is read
    first, up to `--max-body`, so `CONTENT_LENGTH` is always exact.
  - A body that differs from its declared length gets 400.
- **Responses:**
  - Output streams back as it arrives, with bounded buffers.
  - `Status`, `Location` (302 when there is no `Status`) and repeated
    fields such as `Set-Cookie` are kept, as is a declared Content-Length
    (enforced).
  - Stray lines before the head (php-cgi startup warnings) are dropped and
    logged.
  - A missing or malformed head gets 502. A script's stderr goes to the
    error log.
- **Processes:**
  - On Windows, a child inherits only its own pipes and runs in a job
    object, so killing it also ends anything it started.
  - `--cgi-timeout` (default 60 s) and a client that goes away both kill
    the script. A timeout gets 504 if the head was not yet sent.
  - Nothing from the request ever reaches the command line. Passing the
    query string as arguments caused CVE-2012-1823 and CVE-2024-4577 in
    php-cgi.
- **FastCGI connections:**
  - By default, one connection per request (as nginx does).
  - `--fastcgi-pool=N` keeps up to N connections per backend with
    `FCGI_KEEP_CONN`. When all N are busy, requests queue for one.
  - N must not exceed the backend's workers: a php-fpm worker or a
    `php-cgi -b` process stays with a kept connection. The limit is per
    cpp-apache worker (like nginx's `keepalive`), so N x `--workers` must
    not exceed them. On Windows, `php-cgi -b` is a single worker, so use
    `--fastcgi-pool=1 --workers=1` there.
  - `php-cgi -b` exits after 500 requests unless `PHP_FCGI_MAX_REQUESTS=0`
    is set.
- **Backend failures:** an overloaded backend (`FCGI_OVERLOADED`) gets
  503, and a backend that closes mid-request gets 502.

See [docs/dart-apache-defects.md](docs/dart-apache-defects.md) A9-A12 for
the dart-apache CGI defects these choices fix.

## Workers

`--workers=N` runs N event loops on their own threads (default `auto`, one
per logical CPU, as dart-apache's `--workers` does; at most 64). Each worker
owns its connections, upstream pool and pooled FastCGI connections; they
share only the configuration, the TLS identity and the logs.

- **HTTP/3 connection IDs name their worker.** cpp-quiche issues one server
  connection ID per connection, chosen by the worker that accepts it, and
  `cid[0] % N` is that worker. Packets that may start a connection
  (Initial, 0-RTT) carry the client's DCID and go where they arrive.
- **Linux:** every worker binds its own `SO_REUSEPORT` UDP and TCP sockets,
  so the kernel spreads flows by 4-tuple. When a client's address changes
  (NAT rebinding), the kernel may pick another worker's socket; that worker
  forwards the datagrams to the owner named by the connection ID through a
  bounded queue (8192 datagrams; more are dropped, as a full socket buffer
  would drop them).
- **Windows:** `SO_REUSEADDR` does not spread unicast UDP across sockets (and
  would let other processes bind the port), so the port stays exclusively
  owned. A dispatcher thread reads the UDP socket and routes each datagram
  by connection ID, or by a hash of the peer address for new connections;
  workers send on the same socket. Workers all poll the one TCP listener.
- With several workers, each logs at shutdown how many HTTP/3 connections it
  accepted and how many datagrams it forwarded.
- Not yet: migration with path validation (cpp-quiche follows a peer's new
  address without validating it, as before).

## Reload

SIGHUP (POSIX), or `cpp-apache --reload=PID` on any platform (on Windows it
sets the event `Local\cpp-apache-reload-PID`, as `nginx -s reload` does),
starts a new generation of workers and drains the old one:

- **Reopened:** the certificate and key are read again, so a renewed
  certificate takes effect, and the access log is reopened, so a rotated log
  file (renamed away first) is let go. Upstream names are resolved again.
  The command-line options themselves stay the same.
- **Kept:** the listening sockets. On Linux a new set of `SO_REUSEPORT`
  sockets would rehash established flows (dart-apache A14), so the new
  generation reads the same sockets. The old generation stops reading them,
  sends GOAWAY, finishes its requests within `--grace-seconds` (default 5),
  and receives its connections' datagrams by connection ID: bit 7 of the
  first byte names the generation.
- **Failures:** if the new generation cannot start (for example, the new key
  does not match the certificate), the error is logged and the current one
  keeps serving. A reload while the previous generation still drains is
  ignored, with a warning.
- **Handshakes in progress** at a reload are closed by the old generation,
  and the client connects again to the new one.
- **Windows:** a running server keeps its access log open, so the log can be
  rotated by copying and truncating, not by renaming.

## Build (Windows, WinLibs MinGW GCC; cpp-quiche checked out beside this folder)

```powershell
cmake -S . -B build\mingw-release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build\mingw-release
ctest --test-dir build\mingw-release
```

Configure with `-DCA_INTEROP_PYTHON=..\cpp-quiche\build\interop-venv\Scripts\python.exe`
(a Python with aioquic and cryptography) for the `interop` ctest entry,
which runs `tools/interop.py` against `--http3` and plain instances:
- static semantics over HTTP/3 with aioquic;
- with 4 workers: 32 concurrent connections, and one connection that
  changes its client port 12 times while it downloads (each worker must
  have accepted connections; on Linux some datagrams must be forwarded);
- a `--static-cache` instance: the static semantics again from memory, and
  a file that changes or disappears is noticed after the 1 s validity;
- a reload with 8 proxied requests in flight on 4 workers: all finish, each
  connection gets GOAWAY, and the new generation serves a renewed
  certificate and writes a reopened access log;
- the reverse proxy against a Python upstream over HTTP/3, HTTPS/1.1 and
  HTTP/1.1: header policy, uploads, a 5 MB download, slow streams, reuse,
  gzip pass-through, 400/404/502, and cancellation;
- with php-cgi on PATH: PHP through CGI and FastCGI (`php-cgi -b`) and a
  Python CGI script over HTTP/3 and HTTPS/1.1: environment, httpoxy, forms,
  cookies, 1 MB uploads (also chunked), redirects, the front controller,
  stderr logging, and killing a cancelled script;
- HTTPS/1.1 and HTTP/1.1 checks: pipelining, keep-alive, HEAD, a 1 MB body,
  ranges, HTTP/1.0, framing and smuggling rejections, `Expect`, and the idle
  timeout;
- headless Edge forced onto QUIC, then Edge discovering h3 through
  `Alt-Svc`;
- h3spec in WSL;
- graceful shutdown.

## Build on Linux (or WSL)

`tools/linux_build.sh [Release|Debug|asan|tsan] [ctest args]` copies the Windows
checkout (cpp-apache and cpp-quiche) to `~/ca-linux` and builds it with
g++-14, CMake and Ninja, then runs ctest. `asan` builds Debug with
AddressSanitizer and UndefinedBehaviorSanitizer; `tsan` builds with
ThreadSanitizer (it lowers `vm.mmap_rnd_bits` to 28, which TSan needs on
recent kernels). Set `CA_INTEROP_PYTHON` to a
Python with aioquic and cryptography to include the interop test (h3spec and
Edge run from Windows).

```bash
sudo apt-get install g++-14 ninja-build cmake python3-venv
tr -d '\r' < /mnt/c/projects/webserver/cpp-apache/tools/linux_build.sh > /tmp/lb.sh
bash /tmp/lb.sh asan -E interop
CA_INTEROP_PYTHON=~/ca-venv/bin/python bash /tmp/lb.sh Release
```

## Run

```powershell
# Development: self-signed certificate for localhost, HTTP/3 + HTTPS/1.1 on 8443.
build\mingw-release\cpp-apache.exe --http3 --dev --root=C:\sites\example --port=8443

# Production: PEM chain (leaf first) and unencrypted key (PKCS#8, EC or RSA).
build\mingw-release\cpp-apache.exe --http3 --root=C:\sites\example --address=0.0.0.0 --port=443 `
  --tls-cert=C:\certs\fullchain.pem --tls-key=C:\certs\privkey.pem --access-log=C:\logs\access.log
```

The key is checked against the certificate at startup. Ctrl+C, Ctrl+Break
or SIGTERM drain connections gracefully: GOAWAY, then up to
`--grace-seconds` (default 5) for open requests. SIGHUP or `--reload=PID`
reloads (see Reload). `--max-requests=N` sends
GOAWAY after N requests on a connection. The access log uses the Combined
Log Format (stdout by default; `--no-access-log` turns it off). Run
`cpp-apache --help` for all options.

## Layout

```text
src/config.*       command line (dart-apache compatible flags)
src/http.*         headers, request targets, HTTP dates
src/exchange.h     the transport/handler seam
src/resolver.*     URL path -> document root (scripts, PATH_INFO, index, containment)
src/static_handler.*  static file responses and streaming
src/static_cache.*    hot static files in memory (--static-cache)
src/router.*       handler selection
src/proxy_handler.*  reverse proxy: header policy and the streaming handler
src/upstream.*     upstream addresses, round-robin, keep-alive pool
src/reactor.*      handler-owned sockets and deadlines in the event loop
src/cgi.*          CGI environment and script response parsing
src/script_handler.*  shared CGI/FastCGI handler: body, timeout, stderr
src/cgi_handler.cpp   CGI programs
src/fastcgi.*      FastCGI records and handler
src/child_process.*   child processes with pollable stdio (Windows pipe bridges)
src/h1_parser.*    HTTP/1.1 request and response heads, chunked bodies
src/h1_listener.*  HTTP/1.1 and HTTPS/1.1 over TCP (AWS-LC libssl)
src/h3_listener.*  HTTP/3 on cpp-quiche
src/tls_context.*  the TLS identity shared by both transports
src/server.*       setup, worker generations (one event loop per worker), signals and reload, the Windows UDP dispatcher
src/dispatch.*     connection-ID routing, cross-worker datagram queues
src/net.*, src/fsutil.*, src/pem.*, src/log.*, src/mime.*
tests/             Catch2 unit tests
tools/interop.py   aioquic, Edge and h3spec against the built server
```
