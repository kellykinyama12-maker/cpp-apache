#!/usr/bin/env python3
"""cpp-apache versus nginx: paired benchmark runs with h2load (doc 23 section 3).

Runs on Linux after tools/bench/setup.sh (h2load with HTTP/3 and nginx with
http_v3_module, both on AWS-LC) and tools/linux_build.sh (cpp-apache):

  python3 tools/bench/bench.py [--workloads a,b] [--trials 5] [--duration 60]
                               [--workers N] [--cache] [--baseline BIN] [--out DIR]

--baseline adds a second cpp-apache binary (say, the previous commit) to
every trial, so an optimization is measured against its baseline and nginx
under the same host conditions; ratios are also reported per trial.

Both servers run the same number of workers (one by default) confined to
the same CPUs, with access logs off, the same
certificate and the same files; backends (nginx for the proxy workload,
php-fpm for PHP) and the h2load client get their own CPUs. In each trial the
two servers run in random order. Reported per workload: successful req/s,
failures, p50/p99 request latency, and server CPU seconds (from /proc),
hence req/s per server core.

Limitations: one host (the client competes for memory bandwidth and the
loopback path is not a NIC); see the report for what this does and does not
establish.
"""
import argparse
import datetime
import json
import os
import random
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

HOME = os.path.expanduser("~")
BENCH = os.environ.get("CA_BENCH", os.path.join(HOME, "ca-bench"))
H2LOAD = os.path.join(BENCH, "bin", "h2load")
NGINX = os.path.join(BENCH, "nginx", "sbin", "nginx")
CPP_APACHE = os.environ.get("CA_SERVER", os.path.join(HOME, "ca-linux/cpp-apache/build/linux-release/cpp-apache"))
PHP_FPM = shutil.which("php-fpm8.3") or shutil.which("php-fpm")

# CPU placement (16 CPUs on the reference machine): servers, client, backends.
# One worker: server CPU 2, client 8-11 (4 h2load threads), backends 4-6.
# N workers (--workers): servers 0..N-1, backends the next four, client 8-15
# with 8 threads. CA_* variables override either.
WORKERS = 1
CACHE = False  # --cache: cpp-apache --static-cache, nginx open_file_cache
SERVER_CPU = CLIENT_CPUS = BACKEND_CPUS = ""
CLIENT_THREADS = 4


def place(workers: int):
    global WORKERS, SERVER_CPU, CLIENT_CPUS, BACKEND_CPUS, CLIENT_THREADS
    WORKERS = workers
    if workers == 1:
        server, client, backends, threads = "2", "8-11", "4-6", 4
    else:
        server, client, backends, threads = f"0-{workers - 1}", "8-15", f"{workers}-{workers + 3}", 8
    SERVER_CPU = os.environ.get("CA_SERVER_CPU", server)
    CLIENT_CPUS = os.environ.get("CA_CLIENT_CPUS", client)
    BACKEND_CPUS = os.environ.get("CA_BACKEND_CPUS", backends)
    CLIENT_THREADS = int(os.environ.get("CA_CLIENT_THREADS", threads))

WORKLOADS = {
    # name: (protocol, path, h2load args)
    "h3-static-1k": ("h3", "/1k.bin", ["-c", "32", "-m", "16"]),
    "h3-static-100k": ("h3", "/100k.bin", ["-c", "16", "-m", "8"]),
    "h3-static-1m": ("h3", "/1m.bin", ["-c", "8", "-m", "4"]),
    "h1-static-1k": ("h1", "/1k.bin", ["-c", "64"]),
    "h3-proxy-1k": ("h3", "/api/1k.bin", ["-c", "32", "-m", "16"]),
    "h3-php": ("h3", "/hello.php", ["-c", "16", "-m", "8"]),
}


def free_port() -> int:
    for _ in range(100):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t:
            t.bind(("127.0.0.1", 0))
            p = t.getsockname()[1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            try:
                u.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError("no free port")


def wait_port(port: int, timeout: float = 10):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"nothing listening on {port}")


def cpu_seconds(pids) -> float:
    tick = os.sysconf("SC_CLK_TCK")
    total = 0
    for pid in pids:
        try:
            with open(f"/proc/{pid}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
            total += int(fields[11]) + int(fields[12])  # utime, stime
        except (FileNotFoundError, ProcessLookupError):
            pass
    return total / tick


def children(pid: int):
    out = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split()
    return [int(p) for p in out]


def make_site(work: str):
    root = os.path.join(work, "root")
    os.makedirs(root, exist_ok=True)
    for name, size in [("1k.bin", 1024), ("100k.bin", 100 * 1024), ("1m.bin", 1024 * 1024)]:
        with open(os.path.join(root, name), "wb") as f:
            f.write(os.urandom(size))
    with open(os.path.join(root, "hello.php"), "w") as f:
        f.write("<?php echo 'hello from php';\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", os.path.join(work, "key.pem"), "-out", os.path.join(work, "cert.pem"), "-days", "30",
                    "-subj", "/CN=localhost"], check=True, capture_output=True)
    return root


class Backends:
    """An nginx HTTP/1.1 origin (for the proxy workload) and a php-fpm pool,
    shared by both servers under test."""

    def __init__(self, work: str, root: str):
        self.work = work
        self.origin_port = free_port()
        conf = os.path.join(work, "origin.conf")
        with open(conf, "w") as f:
            f.write(f"""worker_processes {max(2, WORKERS)};
pid {work}/origin.pid;
error_log {work}/origin-error.log warn;
events {{ worker_connections 4096; }}
http {{
  access_log off;
  sendfile on;
  keepalive_requests 1000000;
  server {{
    listen 127.0.0.1:{self.origin_port} reuseport backlog=4096;
    location /api/ {{ alias {root}/; }}
  }}
}}
""")
        self.origin = subprocess.Popen(["taskset", "-c", BACKEND_CPUS, NGINX, "-c", conf, "-p", work,
                                        "-g", "daemon off;"], stderr=subprocess.DEVNULL)
        wait_port(self.origin_port)
        self.fpm = None
        self.fpm_ports = {}
        self.fpms = []
        if PHP_FPM:
            # One identical pool per server under test: a kept-alive FastCGI
            # connection holds its php-fpm worker, so a shared pool would let
            # whichever server ran first starve the other.
            for name in ("cpp-apache", "nginx"):
                port = free_port()
                fpm_conf = os.path.join(work, f"php-fpm-{name}.conf")
                with open(fpm_conf, "w") as f:
                    f.write(f"""[global]
pid = {work}/php-fpm-{name}.pid
error_log = {work}/php-fpm-{name}.log
daemonize = no
[bench]
listen = 127.0.0.1:{port}
listen.backlog = 4096
pm = static
pm.max_children = {4 * WORKERS}
pm.max_requests = 0
user = {os.environ.get('USER', 'root')}
""")
                p = subprocess.Popen(["taskset", "-c", BACKEND_CPUS, PHP_FPM, "-y", fpm_conf, "-F", "-R"],
                                     stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                wait_port(port)
                self.fpm_ports[name] = port
                self.fpms.append(p)
            self.fpm = True

    def close(self):
        for p in (self.origin, *self.fpms):
            if p and p.poll() is None:
                p.terminate()
                p.wait()


class CppApache:
    def __init__(self, work, root, backends, binary=None, name="cpp-apache"):
        self.name = name
        self.binary = binary or CPP_APACHE
        self.port = free_port()
        args = [self.binary, f"--root={root}", "--address=127.0.0.1", f"--port={self.port}", "--http3",
                f"--tls-cert={work}/cert.pem", f"--tls-key={work}/key.pem", "--no-access-log", f"--workers={WORKERS}",
                f"--proxy=/api=http://127.0.0.1:{backends.origin_port}"]
        if backends.fpm:
            args += [f"--php-fpm=127.0.0.1:{backends.fpm_ports['cpp-apache']}", "--fastcgi-pool=4"]
        self.log = open(os.path.join(work, f"{name}.log"), "a")
        self.proc = subprocess.Popen(["taskset", "-c", SERVER_CPU, *args], stdout=self.log, stderr=self.log)
        wait_port(self.port)

    def pids(self):
        return [self.proc.pid]

    def version(self):
        if self.name != "cpp-apache":
            return f"{self.name} {self.binary}"
        return "cpp-apache " + subprocess.run(["git", "-C", os.path.dirname(os.path.abspath(__file__)), "rev-parse",
                                               "--short", "HEAD"], capture_output=True, text=True).stdout.strip()

    def close(self):
        self.proc.send_signal(signal.SIGINT)
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()


class Nginx:
    name = "nginx"

    def __init__(self, work, root, backends):
        self.port = free_port()
        self.work = work
        conf = os.path.join(work, "nginx.conf")
        php = ""
        if backends.fpm:
            php = f"""
    location ~ \\.php$ {{
      fastcgi_pass php;
      fastcgi_keep_conn on;
      include {BENCH}/nginx/conf/fastcgi_params;
      fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    }}"""
        reuse = " reuseport" if WORKERS > 1 else ""
        # The closest nginx has: descriptors and metadata (not contents),
        # re-checked after the same 1 s as cpp-apache's static cache.
        cache = ("open_file_cache max=10000 inactive=60s; open_file_cache_valid 1s; "
                 "open_file_cache_errors on;") if CACHE else ""
        with open(conf, "w") as f:
            f.write(f"""worker_processes {WORKERS};
pid {work}/nginx.pid;
error_log {work}/nginx-error.log warn;
events {{ worker_connections 8192; }}
http {{
  access_log off;
  sendfile on;
  tcp_nopush on;
  keepalive_requests 1000000;
  types {{ application/octet-stream bin; }}
  {cache}
  upstream origin {{ server 127.0.0.1:{backends.origin_port}; keepalive 32; }}
  upstream php {{ server 127.0.0.1:{backends.fpm_ports.get('nginx', 1)}; keepalive 4; }}
  server {{
    listen 127.0.0.1:{self.port} quic reuseport;
    listen 127.0.0.1:{self.port} ssl{reuse};
    ssl_certificate {work}/cert.pem;
    ssl_certificate_key {work}/key.pem;
    ssl_protocols TLSv1.3;
    http3_max_concurrent_streams 128;
    root {root};
    location /api/ {{
      proxy_pass http://origin;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
    }}{php}
  }}
}}
""")
        self.proc = subprocess.Popen(["taskset", "-c", SERVER_CPU, NGINX, "-c", conf, "-p", work, "-g", "daemon off;"],
                                     stderr=subprocess.DEVNULL)
        wait_port(self.port)
        # The master listens before it forks the workers; CPU time is read
        # from the worker processes, so wait for them.
        end = time.monotonic() + 10
        while len(children(self.proc.pid)) < WORKERS and time.monotonic() < end:
            time.sleep(0.05)

    def pids(self):
        return [self.proc.pid, *children(self.proc.pid)]

    def version(self):
        return subprocess.run([NGINX, "-v"], capture_output=True, text=True).stderr.strip()

    def close(self):
        self.proc.send_signal(signal.SIGQUIT)
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


UNITS = {"us": 1e-6, "ms": 1e-3, "s": 1.0}


def parse_h2load(out: str) -> dict:
    r = {}
    m = re.search(r"finished in [\d.]+\w+, ([\d.]+) req/s, ([\d.]+)(\w+)/s", out)
    if m:
        r["req_per_s"] = float(m.group(1))
        scale = {"B": 1, "KB": 1e3, "MB": 1e6, "GB": 1e9}.get(m.group(3), 1)
        r["bytes_per_s"] = float(m.group(2)) * scale
    m = re.search(r"requests: (\d+) total, (\d+) started, (\d+) done, (\d+) succeeded, (\d+) failed, "
                  r"(\d+) errored, (\d+) timeout", out)
    if m:
        r.update(total=int(m.group(1)), succeeded=int(m.group(4)), failed=int(m.group(5)),
                 errored=int(m.group(6)), timeout=int(m.group(7)))
    m = re.search(r"Application protocol: (\S+)", out)
    r["alpn"] = m.group(1) if m else None
    # "request : min max median p95 p99 mean sd" (or "time for request:").
    header = re.search(r"^\s+min\s+max\s+(.*)$", out, re.M)
    row = re.search(r"^(?:time for )?request\s*:\s*(.*)$", out, re.M)
    if header and row:
        cols = ["min", "max"] + header.group(1).split()
        vals = re.findall(r"([\d.]+)(us|ms|s)", row.group(1))
        for c, (v, u) in zip(cols, vals):
            r[f"latency_{c.replace('+/-', 'pm')}_s"] = float(v) * UNITS[u]
    return r


def run_h2load(server, workload, duration, warmup):
    proto, path, extra = WORKLOADS[workload]
    url = f"https://127.0.0.1:{server.port}{path}"
    args = ["taskset", "-c", CLIENT_CPUS, H2LOAD, "-t", str(CLIENT_THREADS), "-D", str(duration), f"--warm-up-time={warmup}", *extra]
    args += ["--alpn-list=h3"] if proto == "h3" else ["--h1"]
    p = subprocess.Popen([*args, url], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(warmup)
    pids = server.pids()
    cpu0, t0 = cpu_seconds(pids), time.monotonic()
    out, _ = p.communicate(timeout=duration + warmup + 60)
    cpu1, t1 = cpu_seconds(pids), time.monotonic()
    r = parse_h2load(out)
    r["server_cpu_s"] = cpu1 - cpu0
    r["wall_s"] = t1 - t0
    if r.get("succeeded") and r["server_cpu_s"] > 0:
        # Successful requests per CPU-second of the server, over the
        # measured interval (h2load's own rate is per wall second).
        r["req_per_cpu_s"] = r["req_per_s"] * r["wall_s"] / r["server_cpu_s"] if r.get("req_per_s") else None
    if r.get("alpn") != ("h3" if proto == "h3" else "http/1.1"):
        r["error"] = f"negotiated {r.get('alpn')}"
    m = re.search(r"status codes: (\d+) 2xx, (\d+) 3xx, (\d+) 4xx, (\d+) 5xx", out)
    if m:
        r["non_2xx"] = int(m.group(2)) + int(m.group(3)) + int(m.group(4))
    if r.get("total") and (r.get("failed", 0) + r.get("errored", 0) + r.get("timeout", 0)) > r["total"] * 0.0001:
        # Doc 23 section 3: more than 0.01% failures invalidates the run.
        r["error"] = f"{r.get('failed')} failed, {r.get('errored')} errored, {r.get('timeout')} timed out"
    if "req_per_s" not in r:
        r["error"] = "h2load output not understood: " + out[-500:]
    return r


def summarize(results, workloads):
    present = {r["server"] for r in results}
    names = [n for n in ("cpp-apache", "baseline", "nginx") if n in present]
    lines = ["| Workload | Server | req/s (median) | range | req/s per server core | p50 | p99 | failures |",
             "|---|---|---|---|---|---|---|---|"]
    pairs = [(a, b) for a, b in (("cpp-apache", "nginx"), ("baseline", "nginx"), ("cpp-apache", "baseline"))
             if a in present and b in present]
    ratio_lines = []
    for w in workloads:
        med = {}
        for name in names:
            rs = [r for r in results if r["workload"] == w and r["server"] == name and "error" not in r]
            if not rs:
                lines.append(f"| {w} | {name} | (no result) | | | | | |")
                continue
            rps = [r["req_per_s"] for r in rs]
            core = [r["req_per_cpu_s"] for r in rs if r.get("req_per_cpu_s")]
            p50 = statistics.median(r.get("latency_median_s", 0) for r in rs) * 1e3
            p99 = statistics.median(r.get("latency_p99_s", 0) for r in rs) * 1e3
            fails = sum(r.get("failed", 0) + r.get("errored", 0) + r.get("timeout", 0) for r in rs)
            med[name] = (statistics.median(rps), statistics.median(core) if core else 0)
            lines.append(f"| {w} | {name} | {med[name][0]:,.0f} | {min(rps):,.0f}-{max(rps):,.0f} | "
                         f"{med[name][1]:,.0f} | {p50:.2f} ms | {p99:.2f} ms | {fails} |")
        for a, b in pairs:
            if a not in med or b not in med or not med[b][0]:
                continue
            # Servers in one trial run back to back, so a per-trial ratio is
            # less exposed to a host whose speed drifts between trials.
            by_trial = {}
            for r in results:
                if r["workload"] == w and r["server"] in (a, b) and "error" not in r:
                    by_trial.setdefault(r["trial"], {})[r["server"]] = r["req_per_s"]
            paired = [t[a] / t[b] for t in by_trial.values() if a in t and b in t and t[b]]
            pm = f"{statistics.median(paired):.2f}x ({min(paired):.2f}-{max(paired):.2f})" if paired else "-"
            core = f"{med[a][1] / med[b][1]:.2f}x" if med[b][1] else "-"
            ratio_lines.append(f"| {w} | {a} / {b} | {pm} | {med[a][0] / med[b][0]:.2f}x | {core} |")
    lines += ["", "| Workload | Ratio | Median per-trial ratio (range) | Ratio of medians | Per core |",
              "|---|---|---|---|---|", *ratio_lines]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workloads", default=",".join(WORKLOADS))
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--duration", type=int, default=60)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--out", default=os.path.join(BENCH, "results"))
    ap.add_argument("--mtu", type=int, default=1500,
                    help="loopback MTU during the run (an Ethernet path; 0 leaves it alone)")
    ap.add_argument("--cache", action="store_true",
                    help="cpp-apache --static-cache against nginx open_file_cache (1 s validity)")
    ap.add_argument("--workers", type=int, default=1,
                    help="workers per server (cpp-apache --workers, nginx worker_processes)")
    ap.add_argument("--baseline", metavar="BIN",
                    help="also run this cpp-apache binary (e.g. a build of the previous commit) in every trial")
    args = ap.parse_args()
    place(args.workers)
    global CACHE
    CACHE = args.cache
    workloads = [w for w in args.workloads.split(",") if w]
    for w in workloads:
        if w not in WORKLOADS:
            print(f"unknown workload {w}; known: {', '.join(WORKLOADS)}")
            return 2
    if "h3-php" in workloads and not PHP_FPM:
        print("php-fpm not found: skipping h3-php")
        workloads.remove("h3-php")
    # Loopback's 64 KiB MTU lets a server with path-MTU discovery (nginx)
    # send datagrams no Ethernet path carries; benchmark at a real MTU.
    old_mtu = None
    if args.mtu:
        old_mtu = int(open("/sys/class/net/lo/mtu").read())
        subprocess.run(["ip", "link", "set", "lo", "mtu", str(args.mtu)], check=True)
    work = tempfile.mkdtemp(prefix="ca-bench-")
    # nginx workers drop to an unprivileged user: the site must be readable.
    os.chmod(work, 0o755)
    root = make_site(work)
    for name in os.listdir(root):
        os.chmod(os.path.join(root, name), 0o644)
    backends = Backends(work, root)
    results = []
    meta = {}
    try:
        meta = {"date": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "h2load": subprocess.run([H2LOAD, "--version"], capture_output=True, text=True).stdout.strip(),
                "kernel": os.uname().release, "cpus": os.cpu_count(),
                "placement": {"server": SERVER_CPU, "client": CLIENT_CPUS, "backends": BACKEND_CPUS,
                              "client_threads": CLIENT_THREADS},
                "workers": WORKERS, "cache": CACHE,
                "trials": args.trials, "duration_s": args.duration, "warmup_s": args.warmup}
        for w in workloads:
            # Fresh servers per workload, so one workload cannot affect the next.
            servers = [CppApache(work, root, backends), Nginx(work, root, backends)]
            if args.baseline:
                servers.append(CppApache(work, root, backends, binary=args.baseline, name="baseline"))
            meta.setdefault("servers", {s.name: s.version() for s in servers})
            for trial in range(args.trials):
                order = servers[:]
                random.shuffle(order)
                for s in order:
                    r = run_h2load(s, w, args.duration, args.warmup)
                    if s.proc.poll() is not None:
                        r["error"] = f"server exited with {s.proc.returncode}"
                    r.update(workload=w, server=s.name, trial=trial)
                    results.append(r)
                    print(f"{w:16} trial {trial} {s.name:10} {r.get('req_per_s', 0):>12,.0f} req/s "
                          f"{r.get('req_per_cpu_s') or 0:>12,.0f} req/cpu-s  failed {r.get('failed')}"
                          f"{'  ERROR ' + r['error'] if 'error' in r else ''}", flush=True)
            for s in servers:
                s.close()
    finally:
        backends.close()
        if old_mtu:
            subprocess.run(["ip", "link", "set", "lo", "mtu", str(old_mtu)])
    meta["loopback_mtu"] = args.mtu or old_mtu
    os.makedirs(args.out, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    with open(os.path.join(args.out, f"bench-{stamp}.json"), "w") as f:
        json.dump({"meta": meta, "results": results}, f, indent=1)
    summary = summarize(results, workloads)
    with open(os.path.join(args.out, f"bench-{stamp}.md"), "w") as f:
        f.write(f"# cpp-apache vs nginx ({meta.get('date', '')})\n\n```\n{json.dumps(meta, indent=1)}\n```\n\n")
        f.write(summary + "\n")
    print()
    print(summary)
    print(f"\nresults: {args.out}/bench-{stamp}.json")
    shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
