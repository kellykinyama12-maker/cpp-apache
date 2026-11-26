# cpp-apache plan

cpp-apache is the pure C++ web server of the dart-apache port
([doc 23](../../dart-apache/docs/23-cpp-http3-port-plan.md)). It runs on
cpp-quiche, our own QUIC and HTTP/3 stack
([doc 24](../../dart-apache/docs/24-cpp-quic-port-plan.md)). No Dart runtime is
involved. The first release serves static files, runs CGI and FastCGI
applications (PHP or anything else), and reverse-proxies, over HTTP/3 with an
HTTPS/1.1 fallback on the same port.

## Scope of the first release

| In | Out (later) |
|---|---|
| HTTP/3 over cpp-quiche (UDP) | WebTransport |
| HTTPS/1.1 over TCP with AWS-LC libssl, `Alt-Svc: h3` | HTTP/2 (deferred, as in dart-apache) |
| Static files: DirectoryIndex, MIME, ETag/Last-Modified, conditional requests, single byte ranges, HEAD, 301/304/403/404/405/412/416, traversal protection, SPA fallback, hot-file cache (`--static-cache`) | Directory listings, compression, the response micro-cache (`--cache`) |
| CGI/1.1 (RFC 3875) for any executable or interpreter: extension mappings (`.php` -> `php-cgi`, `.py` -> `python`, ...) and CGI directories; PATH_INFO, front controller | |
| FastCGI responder (php-fpm or any FastCGI app) with persistent, bounded connection pools | FastCGI over Unix sockets on Windows |
| Reverse proxy: longest prefix, round-robin upstreams, streaming bodies, pooled HTTP/1.1 upstream connections, hop-by-hop and `X-Forwarded-*` policy | HTTPS upstreams, health checks |
| PEM certificate chain and key; `--dev` self-signed | SNI with several certificates |
| Access log (Common Log Format) and error log | Metrics endpoint, qlog |
| Graceful stop: GOAWAY, drain, deadline; reload with worker generations | Respawning a crashed worker (threads, not processes) |
| Multicore: `--workers` event loops, CID routing (Linux `SO_REUSEPORT` plus forwarding, Windows dispatcher) | Connection migration with path validation |

## Architecture

```text
main: Config (CLI flags) -> Server -> N Workers (threads), each:
  Loop: poll() over its UDP and TCP sockets, its inbox, plus timers
    H3Listener (UDP) -- cq::Connection + cq::h3::ServerConnection per client
    H1Listener (TCP) -- AWS-LC SSL + HTTP/1.1 parser per connection
        both produce Exchanges ->
  Router: proxy routes (longest prefix)
       -> Resolver (document root): script mapping?  -> CgiHandler | FastCgiHandler
                                    file/directory?  -> StaticHandler
                                    nothing?         -> front controller | SPA fallback | 404
Windows with N > 1: a dispatcher thread reads the UDP socket into the
workers' inboxes by connection ID.
```

- **Resolver** maps a URL path onto the document root the way dart-apache
  (and Apache) do. It applies DirectoryIndex, redirects a directory with no
  trailing slash, and splits PATH_INFO at the first segment that names an
  existing mapped script. A file whose extension has a script mapping is
  never served as static content. On Windows, names that alias another file
  (alternate data streams `x.php::$DATA`, trailing dots or spaces, device
  names) are refused, so script mappings cannot be bypassed.
- **CGI** spawns the program per request (CreateProcess on Windows,
  fork/exec on POSIX), with the RFC 3875 environment. It streams the request
  body to stdin and parses the response head from stdout (Status, Location,
  multi-value headers). stderr goes to the error log. Timeouts and client
  cancellation kill the process.
- **FastCGI** keeps a bounded pool of persistent connections per backend
  (`FCGI_KEEP_CONN`) and speaks the responder role with the same
  parameters as CGI. It streams the body as `FCGI_STDIN` records and sends
  `FCGI_ABORT_REQUEST` on cancellation.

- **Exchange** is the seam between transports and handlers. It holds the
  request (method, target, path, query, authority, scheme, multi-value
  headers, peer address) and exposes streaming operations:
  - request body reads that return what is buffered, and pause when nothing
    is (flow control stays with the transport);
  - `send_head` once, then `send_body` returning the bytes accepted, with a
    writable callback when it accepts nothing;
  - cancellation when the peer resets.
  Handlers never see QUIC or TLS types.
- **Handlers** are state machines driven by the loop: no thread or task per
  request. Static files are read in bounded chunks as stream credit allows.
  The proxy streams both directions with bounded buffers.
- **Ownership:** everything belongs to one worker's loop; sockets and
  handles are RAII. Workers share only the configuration, the TLS identity
  and the logs, and exchange nothing but datagrams (the bounded inboxes).
  See the README's Workers section for the routing rules.

## Command line (compatible with dart-apache where it overlaps)

`--address=`, `--port=`, `--root=`, `--server-name=`, `--tls-cert=`,
`--tls-key=`, `--dev`, `--http3` (h3 on the TCP port number, advertised with
Alt-Svc), `--https`, `--advertise-h3=`, `--idle-timeout=`, `--max-body=`,
`--proxy=/prefix=http://host:port[,http://host2:port]` (repeatable),
`--spa`, `--spa-fallback=`, `--no-access-log`, `--directory-index=a,b`,
`--php-cgi=PATH` (`.php` through CGI), `--php-fpm=host:port` (`.php`
through FastCGI), `--front-controller=/index.php`, `--static-cache` and
`--static-cache-max-bytes=N` (hot files in memory), and `--workers=N`
(default: one per logical CPU, as in dart-apache; `0` or `auto` also mean
that).

cpp-apache only: `--h3-only` (no TCP listener), `--grace-seconds=`,
`--reload=PID` (make a running server reload; it also reloads on SIGHUP),
`--max-requests=` (GOAWAY after N requests per connection),
`--access-log=FILE`, `--proxy-timeout=` (upstream connect and inactivity),
`--fastcgi-pool=N` (FCGI_KEEP_CONN connections per backend; default 0, one
per request), `--cgi=.ext=PROGRAM` (repeatable; an empty program runs
the script itself), `--cgi-dir=/cgi-bin` (every file under it is a CGI
program), `--fastcgi=.ext=host:port` (repeatable) and `--cgi-timeout=`.
Options it does not support (for example `--wt-path`, `--laravel`,
`--dart-cgi`, `--cache`) are rejected rather than ignored.

When a `.php` handler is configured, the default DirectoryIndex becomes
`index.php,index.html`, as in dart-apache. Without one it is `index.html`
only, so PHP source is never served by accident.

## Sprints

| Sprint | Content | Exit gate |
|---|---|---|
| A | Scaffold, config, PEM, event loop, Exchange, resolver, static handler, HTTP/3 listener, access log, graceful stop | Unit tests for static semantics; aioquic, Edge (forced QUIC) and h3spec pass against cpp-apache |
| B | HTTPS/1.1 over TCP (AWS-LC libssl), HTTP/1.1 parser, keep-alive, limits, `Alt-Svc` | curl or Python over HTTPS/1.1; Edge *without* forced QUIC discovers and switches to h3 |
| C | Reverse proxy, upstream pool, streaming, header policy | Proxy tests against a local upstream over both transports, including large and slow bodies and cancellation |
| D | CGI/1.1 and FastCGI handlers, script mappings, PATH_INFO, front controller | php-cgi and php-fpm (and a non-PHP CGI script) over both transports: environment, uploads, headers, redirects, errors, cancellation; dart-apache CGI golden responses |
| E | Linux build, profiling-driven optimization, PMTU discovery, NGINX benchmarks (doc 23 section 3) | Per-workload NGINX report: [BENCHMARKS.md](BENCHMARKS.md) (single core) |
| F | Multicore: `--workers`, connection-ID routing, Linux `SO_REUSEPORT` with cross-worker forwarding, Windows UDP dispatcher | NAT-rebinding and multi-connection interop with 4 workers on Windows and Linux, TSan and ASan clean; multicore NGINX comparison |
| G | Reload with worker generations (SIGHUP, `--reload=PID`), certificate and access log reopened, sockets kept | Reload under load keeps HTTP/3 connections (old CIDs reach old workers) on Windows and Linux |
| H | Hot static files in memory (`--static-cache`, dart-apache compatible) | Same responses from memory and from disk (unit and interop), changes noticed after the 1 s validity; NGINX comparison with its `open_file_cache` |
| I | Per-request cost in the transports (QPACK, stream bookkeeping, allocation); epoll on Linux and IOCP on Windows if profiles at high connection counts call for them; the response micro-cache (`--cache`) | Profile evidence first (doc 23 section 8); a repeatable gain on the 1 KiB workloads |

Correctness first: every sprint ends with interop and conformance runs before
any optimization.
