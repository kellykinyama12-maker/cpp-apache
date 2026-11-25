# cpp-apache versus nginx

Sprint E measurements (doc 23 section 3). The numbers only describe this setup.
Read the limits section before quoting a ratio.

## Method

- **Harness:** [tools/bench/bench.py](../tools/bench/bench.py), with tools from
  [tools/bench/setup.sh](../tools/bench/setup.sh) and the server from
  [tools/linux_build.sh](../tools/linux_build.sh) (Release, g++-14).
- **Host:** WSL2 Ubuntu 24.04 on 16 CPUs, kernel 6.18.58.1-microsoft-standard-WSL2.
- **Versions:**
  - h2load is nghttp2 1.71, built on ngtcp2 1.26 and nghttp3 1.19.
  - nginx 1.31.10 has `http_v3_module`.
  - h2load and nginx are linked against the same AWS-LC as cpp-quiche.
- **Placement:**
  - Each server runs one worker pinned to CPU 2.
  - h2load runs on CPUs 8-11.
  - The proxy upstream (nginx) and php-fpm run on CPUs 4-6.
  - Each server gets its own php-fpm pool. A kept-alive FastCGI connection
    holds a php-fpm worker, so a shared pool would starve one server.
- **Trials:** 5 paired trials per workload, 60 s each after a 3 s warm-up.
  - The two servers run in random order within each trial.
  - Each workload starts on a fresh server.
  - A run with more than 0.01% failed requests counts as an error.
- **Equivalent settings:**
  - Both servers serve the same files with the same certificate (ECDSA P-256).
  - Access logs are off on both.
  - nginx uses `http3_max_concurrent_streams 128` and a keep-alive upstream.
  - Neither server has an open-file cache.
- **Loopback MTU:** set to 1500 during runs.
  - At the default 64 KiB, nginx's PMTU discovery sends datagrams of about
    5 KiB. That is a path no real NIC offers, so it would skew the results.
  - At 1500, both servers send datagrams of at most 1472 bytes. cpp-apache
    reaches that size through DPLPMTUD (cpp-quiche `enable_pmtud`). Without
    it, cpp-apache would stay at 1200 bytes.
- **Raw data:** `~/ca-bench/results/bench-20261125-101738.json` on the
  benchmark host (2026-11-25). It holds every trial with latency
  percentiles and server CPU seconds.

## Results

Medians of 5 trials. "Per core" divides by the server's CPU seconds from `/proc`.

| Workload | h2load load | cpp-apache req/s | nginx req/s | Ratio | p99 cpp-apache / nginx |
|---|---|---|---|---|---|
| HTTP/3 static 1 KiB | 32 conns x 16 streams | 151,440 | 176,709 | **0.86x** | 7.5 / 6.1 ms |
| HTTP/3 static 100 KiB | 16 x 8 | 9,810 | 5,387 | **1.82x** | 21 / 116 ms |
| HTTP/3 static 1 MiB | 8 x 4 | 921 | 629 | **1.46x** | 51 / 147 ms |
| HTTP/1.1 static 1 KiB | 64 conns | 108,104 | 143,856 | **0.75x** | 1.7 / 1.2 ms |
| HTTP/3 proxy 1 KiB | 32 x 16 | 47,633 | 77,016 | **0.62x** | 31 / 43 ms |
| HTTP/3 PHP hello (php-fpm) | 16 x 8 | 38,878 | 18,001 | 2.16x (1.03x per core) | 17 / 1.3 ms |

No run had any failures, except 2 failed requests in one nginx PHP trial.

### What this shows

- **Large HTTP/3 responses are a win.** At 100 KiB and 1 MiB, cpp-apache moves
  1.5-1.8x the requests on one core, and its p99 latency is about a third of
  nginx's.
- **Small responses are a miss.** At 1 KiB, nginx's per-request cost is
  lower: 0.86x over HTTP/3, 0.75x over HTTP/1.1.
- **The HTTP/3 proxy is the largest gap**, at 0.62x. The earlier 30 s
  baseline measured 0.80x, and the cause of the drop is not yet known (see
  below).
- **The PHP result cannot be claimed.**
  - Both servers are bound by php-fpm rather than by their own work, and per
    core they are level (1.03x).
  - nginx's trials ranged from 4.4k to 20k req/s.
  - cpp-apache's p99 is higher.

### Compared with the 30 s baseline

The baseline was taken before the PMTUD change, with 30 s trials. In this run
both servers were about 1.8x faster in absolute terms on the same host. WSL
CPU frequency and host load vary between sessions, so only the paired ratios
compare.

| Workload | Baseline | This run |
|---|---|---|
| h3 static 1 KiB | 0.83x | 0.86x |
| h3 static 100 KiB | 1.66x | 1.82x |
| h3 static 1 MiB | 1.49x | 1.46x |
| h1 static 1 KiB | 0.75x | 0.75x |
| h3 proxy 1 KiB | 0.80x | 0.62x |

## Limits

- **One host and loopback.**
  - The client, the backends and the server share memory bandwidth and the
    kernel.
  - There is no NIC, packet loss or real RTT, and no offload except UDP GSO
    on `lo`.
  - Results on real networks, where congestion control and loss recovery
    matter, may differ in either direction.
- **One worker.** Neither server is measured multicore. cpp-apache does not
  have multicore yet: `SO_REUSEPORT` with CID routing is planned.
- **h2load is the only client.** It is efficient at 1 KiB, but it is a
  synthetic load, not browser traffic.
- **Run-to-run variance** within a session is about ±10%, which matters for
  ratios near 1.

## Optimizations so far

Each was profiled with [tools/bench/profile.sh](../tools/bench/profile.sh)
and re-verified with the interop and conformance gates (doc 23 section 8):

- **Path resolution:** one `stat` per request, and on Linux one `openat2`
  that resolves the path beneath the root and opens the file. A
  `pread`-based `File` replaces `ifstream`.
- **Response headers:** a cached `Date` header, ETag built with `to_chars`,
  and MIME types looked up by hash.
- **UDP:** `recvmmsg`/`sendmmsg` with UDP GSO in batches of 32, and an
  advertised `max_udp_payload_size` of 1472.
- **QPACK:** the static table is indexed by name, and headers are encoded
  from views without copying.
- **Path MTU:** DPLPMTUD with don't-fragment sockets.
- **cpp-quiche defect D29:** the control and QPACK streams are sent before
  responses, so h2load no longer fails requests on new connections.

## Next

- **The 1 KiB gap** (h3, h1 and proxy). The profile shows:
  - the allocator at about 9%;
  - QPACK encoding at about 11%;
  - path resolution syscalls at about 11%;
  - `SendBuf::write` and stream-set updates.
- **Proxy:** profile the drop from 0.80x to 0.62x.
- **Multicore:** `SO_REUSEPORT` with CID routing on Linux, and a dispatcher
  on Windows. Then rerun this suite against nginx with `worker_processes`
  set to the same number of workers.
