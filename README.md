# cpp-apache

A pure C++ web server for the dart-apache port, built on
[cpp-quiche](../cpp-quiche), our own QUIC and HTTP/3 stack. The first release
covers static files, CGI and FastCGI (PHP or anything else), and reverse
proxying, over HTTP/3 with an HTTPS/1.1 fallback. See [docs/PLAN.md](docs/PLAN.md).

## Status

| Sprint | Content | State |
|---|---|---|
| A | Config, PEM certificates, event loop, resolver, static files, HTTP/3 listener, access log, graceful stop | **Done**: aioquic, Edge and h3spec (85/85) pass |
| B | HTTPS/1.1 over TCP with `Alt-Svc` | Next |
| C | Reverse proxy | Planned |
| D | CGI/1.1 and FastCGI (php-cgi, php-fpm, any CGI program) | Planned |
| E | Multicore, Linux build, NGINX benchmarks | Planned |

Until sprint B, start the server with `--h3-only`; clients must reach it
over QUIC directly (curl `--http3-only`, a browser forced onto QUIC, or a
DNS HTTPS record). The proxy and CGI options are parsed but rejected at
startup until their sprints land.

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

## Build (Windows, WinLibs MinGW GCC; cpp-quiche checked out beside this folder)

```powershell
cmake -S . -B build\mingw-release -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build\mingw-release
ctest --test-dir build\mingw-release
```

Configure with `-DCA_INTEROP_PYTHON=..\cpp-quiche\build\interop-venv\Scripts\python.exe`
(a Python with aioquic and cryptography) for the `interop` ctest entry,
which runs `tools/interop.py`. It checks static semantics with aioquic, a
page in headless Edge forced onto QUIC, h3spec in WSL, and graceful
shutdown.

## Run

```powershell
# Development: self-signed certificate for localhost.
build\mingw-release\cpp-apache.exe --h3-only --dev --root=C:\sites\example --port=8443

# Production: PEM chain (leaf first) and unencrypted key (PKCS#8, EC or RSA).
build\mingw-release\cpp-apache.exe --h3-only --root=C:\sites\example --address=0.0.0.0 --port=443 `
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
src/h3_listener.*  HTTP/3 on cpp-quiche
src/server.*       TLS identity, event loop, signals
src/net.*, src/fsutil.*, src/pem.*, src/log.*, src/mime.*
tests/             Catch2 unit tests
tools/interop.py   aioquic, Edge and h3spec against the built server
```
