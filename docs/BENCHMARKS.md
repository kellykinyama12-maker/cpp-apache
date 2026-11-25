# cpp-apache versus nginx

Sprint E (single core) and sprint F (4 workers) measurements (doc 23
section 3). The numbers only describe this setup. Read the limits section
before quoting a ratio.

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
- **Worker counts.** The tables above use one worker per server, and the
  multicore section below uses 4. Nothing was measured beyond 4 workers.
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

## Multicore: 4 workers each

Sprint F, 2026-11-25:

- **Command:** `bench.py --workers 4`, 5 paired trials of 60 s.
- **cpp-apache:** `--workers=4`.
- **nginx:** `worker_processes 4`, with `reuseport` on the QUIC and TLS
  listeners.
- **Placement:**
  - Both servers are confined to CPUs 0-3.
  - h2load runs 8 threads on CPUs 8-15.
  - The backends run on CPUs 4-7: the origin nginx has 4 workers, and each
    php-fpm pool has 16 children for 4 x 4 pooled connections.
- **Raw data:** `~/ca-bench/results/bench-20261125-132837.json`.

| Workload | cpp-apache req/s | nginx req/s | Ratio | Per CPU-second | p99 cpp-apache / nginx |
|---|---|---|---|---|---|
| HTTP/3 static 1 KiB | 250,771 | 321,083 | 0.78x (not established, see below) | 0.64x | 16 / 5.3 ms |
| HTTP/3 static 100 KiB | 26,717 | 15,700 | **1.70x** | 1.59x | 14 / 40 ms |
| HTTP/3 static 1 MiB | 2,049 | 1,660 | **1.23x** | 1.37x | 33 / 62 ms |
| HTTP/1.1 static 1 KiB | 224,782 | 294,047 | **0.76x** | 0.75x | 1.3 / 1.0 ms |
| HTTP/3 proxy 1 KiB | 161,979 | 116,911 | **1.39x** | 1.37x | 13 / 23 ms |
| HTTP/3 PHP hello | 54,163 | 45,837 | 1.18x (not claimable) | 0.86x | 17 / 6.0 ms |

### What this shows

- **Large files:** the HTTP/3 lead holds with 4 workers: 1.70x at 100 KiB
  and 1.23x at 1 MiB, with lower p99 latency.
- **Proxy:** the HTTP/3 proxy turns from a single-core miss (0.62x) into a
  1.39x win. nginx's HTTP/3 proxy scales worse than cpp-apache's here.
- **HTTP/1.1 at 1 KiB** stays at 0.75x, as on one core.
- **HTTP/3 at 1 KiB is not established either way.** Both servers sped up
  together from trial to trial (cpp-apache 233k to 382k req/s, nginx 98k
  to 443k), so the host's state, not the server, set the level. The paired
  ratio per trial was 2.38, 1.53, 0.78, 0.74 and 0.86. nginx also failed
  11, 89 and 102 requests in its last three trials (below the 0.01% that
  invalidates a run); cpp-apache failed none.
- **PHP** is bound by php-fpm, as on one core.
- **Scaling** from the single-core run (a different session; only the
  shape compares):
  - cpp-apache: HTTP/3 100 KiB 2.7x, proxy 3.4x, HTTP/1.1 1 KiB 2.1x.
  - nginx: 2.9x, 1.5x and 2.0x.
  - Neither reaches 4x on this host. Profiles put about 28% of samples in
    the kernel's wake-up path (`_raw_spin_unlock_irqrestore`), as
    cross-CPU wake-ups are expensive under Hyper-V.
- **Heterogeneous CPUs:** the host (Core Ultra 7 255H) mixes P- and E-cores,
  and WSL does not expose which CPU is which. Pinning cannot give both
  servers the same core types, and the paired, randomized order only
  averages that out.

### Harness note

In this run nginx's first trial of a workload sometimes recorded no CPU
time. Its master accepts connections before it forks the workers, so the
process list was read too early. Requests per second were unaffected, and
the medians above exclude the missing values. The harness now waits for the
workers and reads the process list after the warm-up.

## Next

- **The 1 KiB gap** (h3, h1 and proxy). The profile shows:
  - the allocator at about 9%;
  - QPACK encoding at about 11%;
  - path resolution syscalls at about 11%;
  - `SendBuf::write` and stream-set updates.
- **Single-core proxy:** profile the drop from 0.80x to 0.62x (with 4 workers it is 1.39x).
- **HTTP/3 1 KiB with 4 workers:** a run on a quieter host, or bare-metal
  Linux, to settle the ratio.
- **Scaling:** measure on a host where cross-CPU wake-ups are cheap, and at
  8 or more workers.
