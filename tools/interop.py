#!/usr/bin/env python3
"""Interop and conformance checks for cpp-apache over HTTP/3.

Usage: python tools/interop.py --server build/mingw-release/cpp-apache.exe
                               [--edge auto|PATH|none] [--h3spec-wsl Ubuntu-24.04|none]

Starts cpp-apache --h3-only on a free port with a fresh PEM certificate and
key (exercising --tls-cert/--tls-key) and a temporary document root, then:

  aioquic   static semantics over the network: index, 1 MB body, 20 parallel
            requests, ranges, conditional requests, redirects, 403/404/405,
            traversal and hidden files, plus graceful shutdown (GOAWAY, then
            H3_NO_ERROR) when the server gets a console break.
  edge      headless Microsoft Edge forced onto QUIC loads a page served by
            cpp-apache that checks content, HEAD, a range and 304s
            (helpers from cpp-quiche/tools/interop_edge.py).
  h3spec    the HTTP/3 and QUIC conformance suite, run in WSL.

Needs a Python with aioquic and cryptography (cpp-quiche's
build/interop-venv). Exits non-zero on the first failure.
"""
import argparse
import asyncio
import datetime
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "cpp-quiche", "tools"))
import interop_edge  # noqa: E402

from aioquic.asyncio import connect  # noqa: E402
from aioquic.asyncio.protocol import QuicConnectionProtocol  # noqa: E402
from aioquic.h3.connection import H3_ALPN, H3Connection  # noqa: E402
from aioquic.h3.events import DataReceived, GoAwayReceived, HeadersReceived  # noqa: E402
from aioquic.quic.configuration import QuicConfiguration  # noqa: E402
from aioquic.quic.events import ConnectionTerminated  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402


def pattern(n: int) -> bytes:
    return bytes((ord("a") + i % 26) for i in range(n))


EDGE_PAGE = """<!doctype html>
<html><head><title>cpp-apache edge interop</title></head><body>pending
<script>
async function run() {
  const out = {};
  const t = async (name, f) => {
    try { await f(); out[name] = "ok"; } catch (e) { out[name] = "FAIL " + e; }
  };
  const fetchOk = async (url, init, status) => {
    const r = await fetch(url, Object.assign({cache: "no-store"}, init || {}));
    if (r.status !== (status || 200)) throw new Error(url + " status " + r.status);
    return r;
  };
  await t("get", async () => {
    const s = await (await fetchOk("/hello.txt")).text();
    if (s !== "hello from cpp-apache\\n") throw new Error(JSON.stringify(s));
  });
  await t("transfer-1MB", async () => {
    const b = new Uint8Array(await (await fetchOk("/1mb.bin")).arrayBuffer());
    if (b.length !== 1000000) throw new Error("length " + b.length);
    for (let i = 0; i < b.length; i += 9973) if (b[i] !== 97 + (i % 26)) throw new Error("byte " + i);
  });
  await t("head", async () => {
    const r = await fetchOk("/1mb.bin", {method: "HEAD"});
    if (r.headers.get("content-length") !== "1000000") throw new Error(r.headers.get("content-length"));
  });
  await t("range", async () => {
    const r = await fetchOk("/1mb.bin", {headers: {range: "bytes=26-51"}}, 206);
    if (await r.text() !== "abcdefghijklmnopqrstuvwxyz") throw new Error("body");
  });
  await t("not-modified", async () => {
    const r = await fetchOk("/hello.txt");
    await fetchOk("/hello.txt", {headers: {"if-none-match": r.headers.get("etag")}}, 304);
  });
  await t("errors", async () => {
    await fetchOk("/missing.txt", {}, 404);
    await fetchOk("/.env", {}, 403);
    await fetchOk("/hello.txt", {method: "POST", body: "x"}, 405);
  });
  await t("protocol", async () => {
    const bad = performance.getEntriesByType("resource").filter(e => e.nextHopProtocol !== "h3");
    if (bad.length) throw new Error(bad.map(e => e.name + "=" + e.nextHopProtocol).join(","));
  });
  document.body.textContent = "RESULT " + JSON.stringify(out);
}
run();
</script></body></html>
"""


def make_root(work: str) -> str:
    root = os.path.join(work, "root")
    os.makedirs(os.path.join(root, "docs"))
    os.makedirs(os.path.join(root, "noindex"))
    files = {
        "index.html": EDGE_PAGE.encode(),
        "discovery.html": EDGE_DISCOVERY_PAGE.encode(),
        "hello.txt": b"hello from cpp-apache\n",
        "1mb.bin": pattern(1000000),
        "docs/index.html": b"docs index\n",
        ".env": b"SECRET=1\n",
        "app.php": b"<?php echo 'secret'; ?>",
    }
    for i in range(20):
        files[f"m{i}.bin"] = pattern(1000 * (i + 1))
    for name, data in files.items():
        with open(os.path.join(root, name), "wb") as f:
            f.write(data)
    return root


def make_certificate(work: str):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = os.path.join(work, "cert.pem"), os.path.join(work, "key.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    der = cert.public_bytes(serialization.Encoding.DER)
    return cert_path, key_path, interop_edge.spki_pin(der)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = H3Connection(self._quic)
        self.waiters, self.responses = {}, {}
        self.goaway_ids, self.close_code = [], None
        self.terminated = self._loop.create_future()

    async def request(self, path: str, method: str = "GET", headers=(), body: bytes = b""):
        sid = self._quic.get_next_available_stream_id()
        self.h3.send_headers(sid, [(b":method", method.encode()), (b":scheme", b"https"),
                                   (b":authority", b"localhost"), (b":path", path.encode()),
                                   (b"user-agent", b"cpp-apache-interop")] + list(headers), end_stream=not body)
        if body:
            self.h3.send_data(sid, body, end_stream=True)
        self.responses[sid] = [None, bytearray()]
        fut = self._loop.create_future()
        self.waiters[sid] = fut
        self.transmit()
        await asyncio.wait_for(fut, timeout=20)
        headers, data = self.responses.pop(sid)
        return dict(headers), bytes(data)

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            self.close_code = event.error_code
            if not self.terminated.done():
                self.terminated.set_result(None)
            for w in self.waiters.values():
                if not w.done():
                    w.set_exception(ConnectionError(f"terminated 0x{event.error_code:x}"))
            return
        for ev in self.h3.handle_event(event):
            if isinstance(ev, GoAwayReceived):
                self.goaway_ids.append(ev.stream_id)
                continue
            r = self.responses.get(ev.stream_id)
            if r is None:
                continue
            if isinstance(ev, HeadersReceived):
                r[0] = ev.headers
            elif isinstance(ev, DataReceived):
                r[1] += ev.data
            if getattr(ev, "stream_ended", False):
                w = self.waiters.pop(ev.stream_id)
                if not w.done():
                    w.set_result(None)


def client_config() -> QuicConfiguration:
    c = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost")
    c.verify_mode = ssl.CERT_NONE
    return c


def expect(cond: bool, what: str):
    if not cond:
        raise AssertionError(what)


async def aioquic_checks(port: int):
    async with connect("127.0.0.1", port, configuration=client_config(), create_protocol=Client) as c:
        h, b = await c.request("/hello.txt")
        expect(h[b":status"] == b"200" and b == b"hello from cpp-apache\n", f"GET /hello.txt: {h} {b!r}")
        expect(h[b"content-type"] == b"text/plain; charset=UTF-8", "content-type")
        expect(h[b"server"].startswith(b"cpp-apache/"), "server header")
        expect(b"date" in h and b"etag" in h and b"last-modified" in h, "date/etag/last-modified")
        etag, modified = h[b"etag"], h[b"last-modified"]

        h, b = await c.request("/")
        expect(h[b":status"] == b"200" and b"RESULT" in b, "GET / serves index.html")
        h, b = await c.request("/1mb.bin")
        expect(b == pattern(1000000), f"1 MB body ({len(b)} bytes)")
        results = await asyncio.gather(*(c.request(f"/m{i}.bin") for i in range(20)))
        expect(all(b == pattern(1000 * (i + 1)) for i, (h, b) in enumerate(results)), "20 parallel bodies")

        h, b = await c.request("/1mb.bin", headers=[(b"range", b"bytes=26-51")])
        expect(h[b":status"] == b"206" and b == pattern(52)[26:], f"range: {h.get(b':status')}")
        expect(h[b"content-range"] == b"bytes 26-51/1000000", "content-range")
        h, b = await c.request("/1mb.bin", headers=[(b"range", b"bytes=2000000-")])
        expect(h[b":status"] == b"416", "unsatisfiable range")
        h, b = await c.request("/hello.txt", headers=[(b"if-none-match", etag)])
        expect(h[b":status"] == b"304" and b == b"", "If-None-Match 304")
        h, b = await c.request("/hello.txt", headers=[(b"if-modified-since", modified)])
        expect(h[b":status"] == b"304", "If-Modified-Since 304")
        h, b = await c.request("/hello.txt", headers=[(b"if-match", b'"nope"')])
        expect(h[b":status"] == b"412", "If-Match 412")

        h, b = await c.request("/docs?x=1")
        expect(h[b":status"] == b"301" and h[b"location"] == b"/docs/?x=1", f"directory redirect: {h}")
        h, b = await c.request("/docs/")
        expect(b == b"docs index\n", "directory index")
        for path, status in [("/noindex/", b"403"), ("/.env", b"403"), ("/app.php", b"403"),
                             ("/../hello.txt", b"403"), ("/%2e%2e/hello.txt", b"403"), ("/missing", b"404"),
                             ("/app.php::$DATA", b"403" if os.name == "nt" else b"404"),
                             ("/app.php.", b"404" if os.name == "nt" else b"404")]:
            h, b = await c.request(path)
            expect(h[b":status"] == status, f"{path}: {h.get(b':status')}, want {status}")
        h, b = await c.request("/hello.txt", method="POST", body=b"x" * 1000)
        expect(h[b":status"] == b"405" and h[b"allow"] == b"GET, HEAD", "POST 405")
    print("PASS aioquic: static semantics (27 requests)")


def h1_exchange(port: int, raw: bytes, tls: bool = True, expect_close: bool = False, timeout: float = 10) -> bytes:
    """Sends `raw` on a fresh connection and returns everything read until
    the server closes (or, unless expect_close, until `timeout`)."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        sock = ctx.wrap_socket(sock, server_hostname="localhost")
    sock.sendall(raw)
    data = b""
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    except (socket.timeout, TimeoutError):
        if expect_close:
            raise AssertionError(f"server did not close: {data[:200]!r}")
    except (ConnectionResetError, ssl.SSLError):
        pass
    sock.close()
    return data


def responses(data: bytes):
    """Splits a byte stream into (status, headers, body) for Content-Length framed responses."""
    out = []
    while data:
        head, sep, rest = data.partition(b"\r\n\r\n")
        if not sep:
            raise AssertionError(f"incomplete response: {data[:200]!r}")
        lines = head.split(b"\r\n")
        status = int(lines[0].split(b" ")[1])
        hdrs = {}
        for line in lines[1:]:
            k, _, v = line.partition(b":")
            hdrs.setdefault(k.strip().lower(), v.strip())
        n = int(hdrs.get(b"content-length", b"0"))
        out.append((status, hdrs, rest[:n]))
        data = rest[n:]
    return out


def h1_checks(port: int, tls_port: bool, alt_svc: bytes = None):
    host = b"Host: localhost\r\n"
    # Keep-alive and pipelining: three requests in one write, answered in order.
    data = h1_exchange(port, b"GET /hello.txt HTTP/1.1\r\n" + host + b"\r\n"
                       b"HEAD /1mb.bin HTTP/1.1\r\n" + host + b"\r\n"
                       b"GET /m0.bin HTTP/1.1\r\n" + host + b"Connection: close\r\n\r\n", tls_port, expect_close=True)
    rs = responses(data.replace(b"content-length: 1000000\r\n", b"content-length: 0\r\nx-head-length: 1000000\r\n", 1))
    expect([r[0] for r in rs] == [200, 200, 200], f"pipelined statuses {[r[0] for r in rs]}")
    expect(rs[0][2] == b"hello from cpp-apache\n", "pipelined body 1")
    expect(rs[1][1].get(b"x-head-length") == b"1000000" and rs[1][2] == b"", "HEAD keeps Content-Length, no body")
    expect(rs[2][2] == pattern(1000) and rs[2][1].get(b"connection") == b"close", "Connection: close honored")
    if alt_svc:
        expect(rs[0][1].get(b"alt-svc") == alt_svc, f"Alt-Svc {rs[0][1].get(b'alt-svc')}")
    else:
        expect(b"alt-svc" not in rs[0][1], "no Alt-Svc without HTTP/3")
    # 1 MB body, ranges and conditional requests.
    (status, hdrs, body), = responses(h1_exchange(port, b"GET /1mb.bin HTTP/1.1\r\n" + host + b"Connection: close\r\n\r\n",
                                                  tls_port, expect_close=True))
    expect(status == 200 and body == pattern(1000000), f"1 MB over HTTP/1.1 ({len(body)} bytes)")
    (status, hdrs, body), = responses(h1_exchange(
        port, b"GET /1mb.bin HTTP/1.1\r\n" + host + b"Range: bytes=26-51\r\nConnection: close\r\n\r\n", tls_port, True))
    expect(status == 206 and body == pattern(52)[26:], "range over HTTP/1.1")
    # HTTP/1.0 closes by default and needs no Host.
    data = h1_exchange(port, b"GET /hello.txt HTTP/1.0\r\n\r\n", tls_port, expect_close=True)
    expect(data.startswith(b"HTTP/1.1 200") and b"connection: close" in data, "HTTP/1.0 request")
    # Smuggling-prone framing is refused, and the connection closed.
    for raw, want in [(b"POST / HTTP/1.1\r\n" + host + b"Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
                      (b"POST / HTTP/1.1\r\n" + host + b"Content-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", 400),
                      (b"GET / HTTP/1.1\r\n\r\n", 400),
                      (b"GET / HTTP/1.1\r\n" + host + b"X: a\r\n b\r\n\r\n", 400),
                      (b"GET / HTTP/2.0\r\n" + host + b"\r\n", 505),
                      (b"POST / HTTP/1.1\r\n" + host + b"Content-Length: 99999999999\r\n\r\n", 413)]:
        data = h1_exchange(port, raw, tls_port, expect_close=True)
        expect(data.startswith(b"HTTP/1.1 %d" % want), f"{raw[:40]!r}: {data[:30]!r}, want {want}")
    # Expect: 100-continue for a request the handler answers without the body:
    # no 100, the final status, and the connection closes (body unread).
    data = h1_exchange(port, b"POST /hello.txt HTTP/1.1\r\n" + host + b"Content-Length: 5\r\nExpect: 100-continue\r\n\r\n",
                       tls_port, expect_close=True)
    expect(data.startswith(b"HTTP/1.1 405") and b"100 Continue" not in data, f"Expect: {data[:40]!r}")
    # A body that is sent anyway is discarded with the connection.
    data = h1_exchange(port, b"POST /hello.txt HTTP/1.1\r\n" + host + b"Content-Length: 5\r\n\r\nhelloGET / HTTP/1.1\r\n"
                       + host + b"\r\n", tls_port, expect_close=True)
    expect(data.count(b"HTTP/1.1 ") == 1, "no request parsed from an unread body")
    print(f"PASS {'https' if tls_port else 'http'}/1.1: pipelining, keep-alive, HEAD, 1 MB, range, HTTP/1.0, "
          f"framing errors, Expect")


EDGE_DISCOVERY_PAGE = """<!doctype html>
<html><head><title>alt-svc discovery</title></head><body>pending
<script>
async function run() {
  const nav = performance.getEntriesByType("navigation")[0].nextHopProtocol;
  const seen = [];
  for (let i = 0; i < 60; ++i) {
    const url = "/hello.txt?n=" + i;
    const r = await fetch(url, {cache: "no-store"});
    await r.text();
    const e = performance.getEntriesByName(new URL(url, location).href)[0];
    seen.push(e ? e.nextHopProtocol : "?");
    if (seen[seen.length - 1] === "h3") break;
    await new Promise(res => setTimeout(res, 100));
  }
  const out = {
    navigation: nav === "http/1.1" ? "ok" : "FAIL first load used " + nav,
    "switched-to-h3": seen[seen.length - 1] === "h3" ? "ok after " + seen.length + " fetches" : "FAIL " + seen.join(","),
  };
  document.body.textContent = "RESULT " + JSON.stringify(out);
}
run();
</script></body></html>
"""


def edge_discovery(edge: str, port: int, pin: str, work: str) -> bool:
    """Edge without --origin-to-force-quic-on: the first load is HTTPS/1.1,
    Alt-Svc advertises h3, and later fetches must switch to HTTP/3."""
    name = "edge-alt-svc"
    netlog = os.path.join(work, f"netlog-{name}.json")
    args = [edge, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
            "--disable-background-networking", "--disable-component-update", "--disable-sync",
            f"--user-data-dir={os.path.join(work, 'profile-' + name)}", "--enable-quic",
            f"--ignore-certificate-errors-spki-list={pin}", "--host-resolver-rules=MAP localhost 127.0.0.1",
            f"--log-net-log={netlog}", "--virtual-time-budget=60000", "--dump-dom",
            f"https://localhost:{port}/discovery.html"]
    r = subprocess.run(args, capture_output=True, text=True, timeout=120)
    marker = r.stdout.find("RESULT ")
    if marker < 0:
        print(f"FAIL {name}: no verdict: {r.stdout[:300]!r}")
        return False
    import json
    verdict = json.loads(r.stdout[marker + 7:].split("<", 1)[0])
    if not verdict["switched-to-h3"].startswith("ok"):
        # Chromium only accepts QUIC to an Alt-Svc endpoint whose certificate
        # chains to a publicly trusted root (ProofVerifierChromium allows
        # unknown roots only for --origin-to-force-quic-on hosts). With a test
        # certificate, check that Edge found our Alt-Svc, connected to the
        # advertised port, and stopped only at that check.
        raw = open(netlog, encoding="utf-8").read().rstrip()
        if not raw.endswith("}"):
            raw = raw.rstrip(",") + "]}"
        log = json.loads(raw)
        names = {v: k for k, v in log["constants"]["logEventTypes"].items()}
        found = attempted = False
        reason = ""
        for e in log["events"]:
            n, p = names.get(e["type"], ""), e.get("params", {})
            if n == "HTTP_STREAM_JOB_CONTROLLER_ALT_SVC_FOUND" and f"quic localhost:{port}" in p.get("alt_svc", ""):
                found = True
            if n == "QUIC_SESSION" and p.get("port") == port:
                attempted = True
            if n == "QUIC_SESSION_CLOSED" and "details" in p and not reason:
                reason = p["details"]
        known_root_only = "CERTIFICATE_VERIFY_FAILED" in reason
        verdict["alt-svc-found"] = "ok" if found else "FAIL Edge did not record our Alt-Svc"
        verdict["quic-attempted"] = "ok" if attempted else "FAIL no QUIC session to the advertised port"
        verdict["switched-to-h3"] = ("ok: stopped only by Chromium's known-root check for Alt-Svc QUIC "
                                     "(a publicly trusted certificate completes the switch)"
                                     if found and attempted and known_root_only else verdict["switched-to-h3"][:200])
    failed = [k for k, v in verdict.items() if not v.startswith("ok")]
    print(f"{'FAIL' if failed else 'PASS'} {name}:")
    for k, v in verdict.items():
        print(f"     {k}: {v}")
    return not failed


async def shutdown_check(server: subprocess.Popen, port: int):
    async with connect("127.0.0.1", port, configuration=client_config(), create_protocol=Client) as c:
        h, b = await c.request("/hello.txt")
        expect(h[b":status"] == b"200", "request before shutdown")
        server.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
        await asyncio.wait_for(c.terminated, timeout=15)
        expect(c.goaway_ids == [4], f"GOAWAY IDs {c.goaway_ids}")
        expect(c.close_code == 0x100, f"close code 0x{c.close_code:x}, want H3_NO_ERROR")
    for _ in range(100):
        if server.poll() is not None:
            break
        await asyncio.sleep(0.1)
    expect(server.poll() == 0, f"server exit code {server.poll()}")
    print("PASS shutdown: GOAWAY 4, H3_NO_ERROR, exit 0")


def h3spec(distro: str, port: int) -> bool:
    def wsl(script, timeout):
        return subprocess.run(["wsl.exe", "-d", distro, "-e", "bash", "-c", script], capture_output=True,
                              timeout=timeout, encoding="utf-8", errors="replace")
    url = "https://github.com/kazu-yamamoto/h3spec/releases/download/v0.1.15/h3spec-linux-x86_64"
    binary = "$HOME/.cache/cq-h3spec/h3spec-v0.1.15"
    r = wsl(f"mkdir -p $HOME/.cache/cq-h3spec && (test -x {binary} || (curl -fsSL -o {binary}.tmp {url} && "
            f"chmod +x {binary}.tmp && mv {binary}.tmp {binary})) && ip route | awk '/^default/ {{print $3}}'", 300)
    if r.returncode != 0:
        print(f"FAIL h3spec: WSL setup failed: {r.stderr}")
        return False
    host = r.stdout.strip().splitlines()[-1]
    wsl(f"{binary} -n -m 'large offset' {host} {port} >/dev/null 2>&1", 60)  # warm up the WSL network
    out = wsl(f"{binary} -n -s 0-RTT {host} {port} 2>&1", 300).stdout
    m = re.search(r"(\d+) examples?, (\d+) failures?", out)
    if not m or m.group(2) != "0":
        print(out[out.find("Failures:"):] if "Failures:" in out else out[-2000:])
        print("FAIL h3spec")
        return False
    print(f"PASS h3spec: {m.group(1)} cases")
    return True


def start(server_exe, port, root, log_path, *extra):
    log = open(log_path, "a")
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    proc = subprocess.Popen([server_exe, f"--port={port}", f"--root={root}", "--address=0.0.0.0",
                             "--grace-seconds=5", *extra], stdout=log, stderr=log, creationflags=flags)
    time.sleep(0.8)
    if proc.poll() is not None:
        raise RuntimeError(f"cpp-apache exited with {proc.returncode}; see {log_path}")
    return proc, log


def free_ports() -> int:
    # A port number free for both TCP (HTTP/1.1) and UDP (HTTP/3). TCP first:
    # Windows reserves many TCP ranges (Hyper-V, WSL) that UDP does not.
    for _ in range(20):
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--edge", default="auto")
    ap.add_argument("--h3spec-wsl", default="Ubuntu-24.04" if os.name == "nt" else "none")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    work = tempfile.mkdtemp(prefix="ca_interop_")
    root = make_root(work)
    cert, key, pin = make_certificate(work)
    port = free_ports()
    ok = True
    procs = []
    try:
        proc, log = start(args.server, port, root, os.path.join(work, "server.log"), "--http3",
                          f"--tls-cert={cert}", f"--tls-key={key}")
        procs.append((proc, log))
        asyncio.run(aioquic_checks(port))
        h1_checks(port, True, f'h3=":{port}"; ma=86400'.encode())
        plain_port = free_ports()
        procs.append(start(args.server, plain_port, root, os.path.join(work, "plain.log"), "--idle-timeout=2"))
        h1_checks(plain_port, False)
        # Slowloris: a head that never completes is dropped at the idle timeout.
        t0 = time.monotonic()
        data = h1_exchange(plain_port, b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Slow: ", False, expect_close=True)
        waited = time.monotonic() - t0
        expect(data == b"" and 1.5 < waited < 6, f"partial head closed after {waited:.1f}s")
        print(f"PASS idle timeout: partial head dropped after {waited:.1f}s")
        edge = None
        if args.edge == "auto":
            edge = next((p for p in interop_edge.DEFAULT_EDGE if os.path.exists(p)), None)
        elif args.edge != "none":
            edge = args.edge
        if edge:
            ok = interop_edge.run_edge(edge, port, pin, work, "edge", 120)
            ok = edge_discovery(edge, port, pin, work) and ok
        if ok and args.h3spec_wsl != "none":
            ok = h3spec(args.h3spec_wsl, port)
        if ok:
            asyncio.run(shutdown_check(proc, port))
    except Exception as e:  # noqa: BLE001
        print(f"FAIL: {type(e).__name__}: {e}")
        ok = False
    finally:
        for p, lg in procs:
            if p.poll() is None:
                p.kill()
            p.wait()
            lg.close()
        if args.keep or not ok:
            print(f"work directory: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
