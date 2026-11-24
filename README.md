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
| D | CGI/1.1 and FastCGI (php-cgi, php-fpm, any CGI program) | Next |
| E | Multicore, Linux build, NGINX benchmarks | Planned |

The CGI and FastCGI options are parsed but rejected at startup until sprint
D lands.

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
  are never buffered whole.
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
- the reverse proxy against a Python upstream over HTTP/3, HTTPS/1.1 and
  HTTP/1.1: header policy, uploads, a 5 MB download, slow streams, reuse,
  gzip pass-through, 400/404/502, and cancellation;
- HTTPS/1.1 and HTTP/1.1 checks: pipelining, keep-alive, HEAD, a 1 MB body,
  ranges, HTTP/1.0, framing and smuggling rejections, `Expect`, and the idle
  timeout;
- headless Edge forced onto QUIC, then Edge discovering h3 through
  `Alt-Svc`;
- h3spec in WSL;
- graceful shutdown.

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
`--grace-seconds` (default 5) for open requests. `--max-requests=N` sends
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
src/router.*       handler selection
src/proxy_handler.*  reverse proxy: header policy and the streaming handler
src/upstream.*     upstream addresses, round-robin, keep-alive pool
src/reactor.*      handler-owned sockets and deadlines in the event loop
src/h1_parser.*    HTTP/1.1 request and response heads, chunked bodies
src/h1_listener.*  HTTP/1.1 and HTTPS/1.1 over TCP (AWS-LC libssl)
src/h3_listener.*  HTTP/3 on cpp-quiche
src/tls_context.*  the TLS identity shared by both transports
src/server.*       event loop, signals
src/net.*, src/fsutil.*, src/pem.*, src/log.*, src/mime.*
tests/             Catch2 unit tests
tools/interop.py   aioquic, Edge and h3spec against the built server
```
