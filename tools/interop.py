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
  proxy     a Python HTTP/1.1 upstream behind --proxy, over HTTP/3, HTTPS/1.1
            and HTTP/1.1: forwarded and dropped fields, cookie crumbs, a 3 MB
            upload, chunked uploads, a 5 MB chunked download, a slow stream,
            parallel requests, upstream connection reuse, segment-bounded
            prefixes, dot segments, a dead upstream (502) and a client that
            leaves mid-response.
  h3spec    the HTTP/3 and QUIC conformance suite, run in WSL.
  scripts   with php-cgi on PATH: PHP through CGI (php-cgi) and FastCGI
            (php-cgi -b, --fastcgi-pool=1), and a Python CGI script, over
            HTTP/3 and HTTPS/1.1: environment, httpoxy, forms, cookies,
            1 MB uploads (also chunked), redirects, statuses, the front
            controller, stderr logging, and killing a cancelled script.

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
import traceback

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


PHP_APP = r"""<?php
setcookie('a', '1');
setcookie('b', '2');
$files = [];
foreach ($_FILES as $k => $f) {
    $files[$k] = ['name' => $f['name'], 'size' => $f['size'], 'md5' => $f['error'] ? null : md5_file($f['tmp_name'])];
}
header('Content-Type: application/json');
echo json_encode([
    'method' => $_SERVER['REQUEST_METHOD'], 'uri' => $_SERVER['REQUEST_URI'], 'script' => $_SERVER['SCRIPT_NAME'],
    'path_info' => $_SERVER['PATH_INFO'] ?? null, 'query' => $_GET, 'post' => $_POST, 'files' => $files,
    'https' => $_SERVER['HTTPS'] ?? null, 'host' => $_SERVER['HTTP_HOST'] ?? null,
    'proxy' => getenv('HTTP_PROXY') ?: null, 'protocol' => $_SERVER['SERVER_PROTOCOL'], 'cookie' => $_COOKIE,
    'sapi' => PHP_SAPI, 'input' => strlen(file_get_contents('php://input')),
]);
"""

PY_CGI = """import os, sys
n = int(os.environ.get("CONTENT_LENGTH") or 0)
body = sys.stdin.buffer.read(n)
sys.stdout.write("Content-Type: text/plain\\nX-Lang: python\\n\\n")
sys.stdout.flush()
sys.stdout.buffer.write(b"python %s %s %d\\n" % (os.environ["REQUEST_METHOD"].encode(),
                                                os.environ.get("PATH_INFO", "").encode(), len(body)))
"""


def make_php_root(work: str) -> str:
    root = os.path.join(work, "php")
    os.makedirs(os.path.join(root, "cgi-bin"))
    files = {
        "app.php": PHP_APP,
        "redir.php": "<?php header('Location: /app.php?from=redir');",
        "status.php": "<?php http_response_code(418); echo 'teapot';",
        "stderr.php": "<?php error_log('cpp-apache-stderr-check'); echo 'ok';",
        "front.php": "<?php echo 'front ', $_SERVER['REQUEST_URI'];",
        "slow.php": "<?php echo str_repeat('x', 100000); flush(); sleep(3); "
                    "file_put_contents(__DIR__ . '/../marker-' . basename($_GET['id']), 'ran');",
        "cgi-bin/hello.py": PY_CGI,
    }
    for name, data in files.items():
        with open(os.path.join(root, name), "w", newline="\n") as f:
            f.write(data)
    return root


def multipart(fields: dict, files: dict):
    boundary = "----cpp-apache-" + os.urandom(8).hex()
    parts = []
    for k, v in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    for k, (name, data) in files.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"; filename="{name}"\r\n'
                     f'Content-Type: application/octet-stream\r\n\r\n'.encode() + data + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}".encode()


async def script_h3_checks(port: int, mode: str):
    import hashlib
    import json
    async with connect("127.0.0.1", port, configuration=client_config(), create_protocol=Client) as c:
        h, b = await c.request("/app.php/extra?x=1", headers=[(b"proxy", b"http://evil:1")])
        expect(h[b":status"] == b"200", f"{mode} GET: {h} {b[:200]!r}")
        j = json.loads(b)
        expect(j["path_info"] == "/extra" and j["query"] == {"x": "1"} and j["script"] == "/app.php", f"{j}")
        expect(j["https"] == "on" and j["host"] == "localhost" and j["protocol"] == "HTTP/3", f"{j}")
        expect(j["proxy"] is None, "httpoxy: no HTTP_PROXY")
        expect(j["sapi"] == "cgi-fcgi", f"sapi {j['sapi']}")

        h, b = await c.request("/app.php", method="POST", body=b"a=1&b=two",
                               headers=[(b"content-type", b"application/x-www-form-urlencoded"),
                                        (b"content-length", b"9"), (b"cookie", b"c=3"), (b"cookie", b"d=4")])
        j = json.loads(b)
        expect(j["post"] == {"a": "1", "b": "two"} and j["cookie"] == {"c": "3", "d": "4"}, f"form post: {j}")
        blob = os.urandom(1000 * 1000)
        body, ctype = multipart({"title": "upload"}, {"file": ("blob.bin", blob)})
        h, b = await c.request("/app.php", method="POST", body=body,
                               headers=[(b"content-type", ctype), (b"content-length", str(len(body)).encode())])
        j = json.loads(b)
        f = j["files"].get("file", {})
        expect(f.get("size") == len(blob) and f.get("md5") == hashlib.md5(blob).hexdigest(), f"1 MB upload: {f}")
        # Without Content-Length (the length is learned by reading the body first).
        h, b = await c.request("/app.php", method="POST", body=b"z=26",
                               headers=[(b"content-type", b"application/x-www-form-urlencoded")])
        expect(json.loads(b)["post"] == {"z": "26"}, "POST without Content-Length")

        h, b = await c.request("/redir.php")
        expect(h[b":status"] == b"302" and h[b"location"] == b"/app.php?from=redir", f"redirect {h}")
        h, b = await c.request("/status.php")
        expect(h[b":status"] == b"418" and b == b"teapot", "custom status")
        h, b = await c.request("/no/such/page?q=1")
        expect(h[b":status"] == b"200" and b == b"front /no/such/page?q=1", f"front controller: {b!r}")
        h, b = await c.request("/stderr.php")
        expect(b == b"ok", "stderr script")
        results = await asyncio.gather(*(c.request(f"/app.php?n={i}") for i in range(10)))
        expect(all(json.loads(b)["query"] == {"n": str(i)} for i, (h, b) in enumerate(results)), "10 parallel")
        if mode == "cgi":
            h, b = await c.request("/cgi-bin/hello.py/pi", method="POST", body=b"abc")
            expect(h[b":status"] == b"200" and b == b"python POST /pi 3\n", f"python CGI: {b!r}")
    print(f"PASS {mode} over HTTP/3: environment, httpoxy, form post, cookies, 1 MB upload, unknown length, "
          f"redirect, status, front controller, parallel{', python CGI' if mode == 'cgi' else ''}")


def script_h1_checks(port: int, mode: str, work: str):
    import hashlib
    import json
    host = b"Host: localhost\r\n"
    data = h1_exchange(port, b"GET /app.php?k=v HTTP/1.1\r\n" + host + b"Connection: close\r\n\r\n", True,
                       expect_close=True)
    head, _, body = data.partition(b"\r\n\r\n")
    expect(head.lower().count(b"\r\nset-cookie: ") == 2, f"two Set-Cookie fields: {head!r}")
    blob = os.urandom(1000 * 1000)
    mp, ctype = multipart({}, {"file": ("blob.bin", blob)})
    chunked = b"".join(b"%x\r\n" % len(mp[i:i + 50000]) + mp[i:i + 50000] + b"\r\n"
                       for i in range(0, len(mp), 50000)) + b"0\r\n\r\n"
    data = h1_exchange(port, b"POST /app.php HTTP/1.1\r\n" + host + b"Content-Type: " + ctype +
                       b"\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + chunked, True,
                       expect_close=True)
    head, _, body = data.partition(b"\r\n\r\n")
    if b"transfer-encoding: chunked" in head.lower():
        decoded, rest = b"", body
        while True:
            line, _, rest = rest.partition(b"\r\n")
            n = int(line, 16)
            decoded += rest[:n]
            rest = rest[n + 2:]
            if n == 0:
                break
        body = decoded
    f = json.loads(body)["files"].get("file", {})
    expect(f.get("md5") == hashlib.md5(blob).hexdigest(), f"chunked 1 MB upload: {f}")
    if mode == "cgi":
        # A client that leaves mid-response: the script is killed, so its
        # last line never runs.
        sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(sock, server_hostname="localhost")
        sock.sendall(b"GET /slow.php?id=cancel HTTP/1.1\r\n" + host + b"\r\n")
        got = 0
        while got < 1000:
            got += len(sock.recv(65536))
        sock.close()
        time.sleep(4.5)
        expect(not os.path.exists(os.path.join(work, "marker-cancel")), "cancelled CGI script was killed")
    print(f"PASS {mode} over HTTPS/1.1: Set-Cookie, chunked 1 MB upload{', cancellation kills' if mode == 'cgi' else ''}")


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


async def multicore_h3_checks(port: int):
    """Connections spread over the workers, and a client whose address
    changes (NAT rebinding) still reaches the worker that owns its
    connection: on Linux the kernel picks a socket by 4-tuple, so the
    receiving worker must forward by connection ID; on Windows the
    dispatcher routes by it."""
    async def one(i):
        async with connect("127.0.0.1", port, configuration=client_config(), create_protocol=Client) as c:
            for _ in range(3):
                h, b = await c.request("/hello.txt")
                expect(h[b":status"] == b"200" and b == b"hello from cpp-apache\n", f"connection {i}: {h}")
    await asyncio.gather(*(one(i) for i in range(32)))

    loop = asyncio.get_running_loop()
    rebound = []
    try:
        async with connect("127.0.0.1", port, configuration=client_config(), create_protocol=Client) as c:
            for i in range(12):
                path, want = ("/1mb.bin", pattern(1000000)) if i % 4 == 0 else ("/hello.txt", None)
                h, b = await c.request(path)
                expect(h[b":status"] == b"200" and (want is None or b == want),
                       f"request {i} after {i} address changes: {h.get(b':status')}, {len(b)} bytes")
                # A new local port, as a NAT rebinding would give; the
                # protocol sends on the newest transport.
                s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                s.bind(("::", 0))
                t, _ = await loop.create_datagram_endpoint(lambda: c, sock=s)
                rebound.append(t)
    finally:
        for t in rebound:
            t.close()
    print("PASS multicore: 32 concurrent connections, 12 client address changes on one connection")


async def static_cache_checks(port: int, root: str):
    """--static-cache: the same static semantics, and a changed file is
    served new once the one-second validity has passed."""
    await aioquic_checks(port)
    path = os.path.join(root, "fresh.txt")
    with open(path, "wb") as f:
        f.write(b"version 1\n")
    async with connect("127.0.0.1", port, configuration=client_config(), create_protocol=Client) as c:
        for _ in range(3):
            h, b = await c.request("/fresh.txt")
            expect(b == b"version 1\n", f"cached body {b!r}")
        with open(path, "wb") as f:
            f.write(b"version 2, longer\n")
        await asyncio.sleep(1.3)
        h, b = await c.request("/fresh.txt")
        expect(b == b"version 2, longer\n", f"changed file after the validity: {b!r}")
        expect(h[b"content-length"] == b"18", "content-length of the new version")
        os.remove(path)
        await asyncio.sleep(1.3)
        h, b = await c.request("/fresh.txt")
        expect(h[b":status"] == b"404", f"deleted file after the validity: {h.get(b':status')}")
    print("PASS static cache: static semantics from memory, changed and deleted files noticed after 1 s")


def trigger_reload(server_exe: str, proc: subprocess.Popen):
    if os.name == "nt":
        subprocess.run([server_exe, f"--reload={proc.pid}"], check=True, timeout=10)
    else:
        proc.send_signal(signal.SIGHUP)


def peer_certificate(port: int) -> bytes:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        with ctx.wrap_socket(s, server_hostname="localhost") as t:
            return t.getpeercert(binary_form=True)


async def reload_checks(server_exe: str, proc: subprocess.Popen, port: int, rot: str, log_path: str):
    """A reload keeps the connections it drains (dart-apache A14): requests in
    flight on 8 connections over 4 workers finish, each connection gets
    GOAWAY, and new connections reach the new generation, with the
    certificate read again and the access log reopened."""
    import contextlib
    before = peer_certificate(port)
    async with contextlib.AsyncExitStack() as stack:
        clients = [await stack.enter_async_context(
            connect("127.0.0.1", port, configuration=client_config(), create_protocol=Client)) for _ in range(8)]
        for c in clients:
            h, _ = await c.request("/hello.txt")
            expect(h[b":status"] == b"200", "request before the reload")
        inflight = [asyncio.ensure_future(c.request("/api/slow")) for c in clients]
        await asyncio.sleep(0.4)
        # A renewed certificate and (POSIX: Windows cannot rename a log the
        # server has open) a rotated access log, then the reload.
        make_certificate(rot)
        if os.name != "nt":
            os.replace(log_path, log_path + ".1")
        trigger_reload(server_exe, proc)
        results = await asyncio.gather(*inflight, return_exceptions=True)
        done = sum(1 for r in results if not isinstance(r, BaseException) and r[1] == pattern(30000))
        expect(done == 8, f"{done}/8 requests in flight survived the reload: {results!r:.300}")
        for _ in range(50):
            if all(c.goaway_ids for c in clients):
                break
            await asyncio.sleep(0.1)
        expect(all(c.goaway_ids for c in clients), "GOAWAY on every drained connection")
    async with connect("127.0.0.1", port, configuration=client_config(), create_protocol=Client) as c:
        h, b = await c.request("/hello.txt")
        expect(h[b":status"] == b"200", "new connection after the reload")
    expect(peer_certificate(port) != before, "the new generation serves the renewed certificate")
    for _ in range(50):
        if os.path.exists(log_path) and "/hello.txt" in open(log_path, errors="replace").read():
            break
        await asyncio.sleep(0.1)
    expect(os.path.exists(log_path) and "/hello.txt" in open(log_path, errors="replace").read(),
           "requests after the reload go to the reopened access log")
    print("PASS reload: 8 in-flight requests on 4 workers finish with GOAWAY, renewed certificate, "
          "reopened access log")


def multicore_log_checks(log_path: str):
    with open(log_path, errors="replace") as f:
        stats = [tuple(map(int, m)) for m in
                 re.findall(r"worker (\d+): HTTP/3: (\d+) connections, (\d+) datagrams forwarded", f.read())]
    busy = [w for w, conns, _ in stats if conns > 0]
    forwarded = sum(fw for _, _, fw in stats)
    expect(len(busy) >= 2, f"connections on {len(busy)} worker(s): {stats}")
    if sys.platform.startswith("linux"):
        expect(forwarded > 0, f"no datagram was forwarded to its owner: {stats}")
    print(f"PASS multicore log: connections on {len(busy)} of {len(stats)} workers, {forwarded} datagrams forwarded")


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


class Upstream:
    """A threaded HTTP/1.1 keep-alive upstream for the proxy checks."""

    BIG = 5 * 1000 * 1000
    ENDLESS = 1 << 30

    def __init__(self):
        import hashlib
        import http.server
        import json
        import threading
        outer = self
        self.peers = []          # client (proxy) port of every request
        self.broken = 0          # responses the proxy stopped reading
        self.lock = threading.Lock()

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def body(self) -> bytes:
                if self.headers.get("transfer-encoding", "").lower() == "chunked":
                    out = b""
                    while True:
                        n = int(self.rfile.readline().split(b";")[0], 16)
                        out += self.rfile.read(n)
                        self.rfile.readline()
                        if n == 0:
                            return out
                return self.rfile.read(int(self.headers.get("content-length", "0")))

            def send(self, status, data: bytes, ctype="application/octet-stream", extra=()):
                self.send_response(status)
                self.send_header("content-type", ctype)
                self.send_header("content-length", str(len(data)))
                self.send_header("connection", "x-hop")
                self.send_header("x-hop", "must not be forwarded")
                for k, v in extra:
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def handle_one(self):
                with outer.lock:
                    outer.peers.append(self.client_address[1])
                body = self.body()
                if self.path.startswith("/api/echo"):
                    info = {"method": self.command, "path": self.path,
                            "headers": [[k.lower(), v] for k, v in self.headers.items()], "body": len(body)}
                    self.send(200, json.dumps(info).encode(), "application/json",
                              [("set-cookie", "a=1"), ("set-cookie", "b=2")])
                elif self.path == "/api/gzip":
                    import gzip
                    self.send(200, gzip.compress(b"compressed body\n" * 4), "text/plain",
                              [("content-encoding", "gzip")])
                elif self.path == "/api/upload":
                    self.send(200, f"{len(body)} {hashlib.sha256(body).hexdigest()}".encode(), "text/plain")
                elif self.path == "/api/endless":
                    # Never finishes on its own, so only a proxy that stops
                    # reading (and closes) can end it; 5 MB would fit in the
                    # loopback socket buffers and finish before a cancel.
                    self.send_response(200)
                    self.send_header("transfer-encoding", "chunked")
                    self.end_headers()
                    part = pattern(65536)
                    try:
                        for _ in range(Upstream.ENDLESS // len(part)):
                            self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
                        self.wfile.write(b"0\r\n\r\n")
                    except OSError:
                        with outer.lock:
                            outer.broken += 1
                    self.close_connection = True
                elif self.path in ("/api/big", "/api/slow"):
                    self.send_response(200)
                    self.send_header("transfer-encoding", "chunked")
                    self.end_headers()
                    data = pattern(Upstream.BIG if self.path == "/api/big" else 30000)
                    step = 65536 if self.path == "/api/big" else 10000
                    try:
                        for i in range(0, len(data), step):
                            part = data[i:i + step]
                            self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
                            if self.path == "/api/slow":
                                self.wfile.flush()
                                time.sleep(0.5)
                        self.wfile.write(b"0\r\n\r\n")
                    except OSError:
                        with outer.lock:
                            outer.broken += 1
                        self.close_connection = True
                else:
                    self.send(404, b"no such upstream path\n", "text/plain")

            do_GET = do_POST = do_PUT = do_HEAD = handle_one

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):
                pass  # clients (the proxy) going away mid-response is expected here

        self.server = Server(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def closed_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t:
        t.bind(("127.0.0.1", 0))
        return t.getsockname()[1]


def echo_headers(body: bytes) -> dict:
    import json
    info = json.loads(body)
    out = {}
    for k, v in info["headers"]:
        out.setdefault(k, []).append(v)
    return info, out


async def proxy_h3_checks(port: int, up: Upstream):
    import hashlib
    async with connect("127.0.0.1", port, configuration=client_config(), create_protocol=Client) as c:
        h, b = await c.request("/api/echo?q=1", headers=[(b"cookie", b"a=1"), (b"cookie", b"b=2"),
                                                          (b"x-forwarded-for", b"198.51.100.9")])
        expect(h[b":status"] == b"200", f"proxied GET: {h}")
        info, eh = echo_headers(b)
        expect(info["path"] == "/api/echo?q=1", f"forwarded target {info['path']}")
        expect(eh["host"] == [f"127.0.0.1:{up.port}"], f"host {eh.get('host')}")
        expect(eh["x-forwarded-for"] == ["198.51.100.9, 127.0.0.1"], f"x-forwarded-for {eh.get('x-forwarded-for')}")
        expect(eh["x-forwarded-proto"] == ["https"] and eh["x-forwarded-host"] == ["localhost"], "x-forwarded-*")
        expect(eh["cookie"] == ["a=1; b=2"], f"cookie crumbs joined: {eh.get('cookie')}")
        expect(b"x-hop" not in h and b"connection" not in h, "hop-by-hop response fields dropped")
        expect(h[b"server"].startswith(b"BaseHTTP"), "upstream Server kept")
        h, b = await c.request("/api/gzip", headers=[(b"accept-encoding", b"gzip")])
        import gzip
        expect(h[b"content-encoding"] == b"gzip" and gzip.decompress(b) == b"compressed body\n" * 4,
               "encoded bodies pass through unchanged (dart-apache A7)")
        expect("accept-encoding" not in eh, "no Accept-Encoding the client did not send")

        blob = os.urandom(3 * 1000 * 1000)
        h, b = await c.request("/api/upload", method="POST", body=blob)
        expect(b == f"{len(blob)} {hashlib.sha256(blob).hexdigest()}".encode(), f"3 MB upload: {b[:80]!r}")
        # Back to back: the body's end is often read inside the handler, and
        # was once noticed only when another packet came (a 20 s stall).
        for i in range(10):
            blob = os.urandom(1000 * 1000)
            h, b = await c.request("/api/upload", method="POST", body=blob)
            expect(b == f"{len(blob)} {hashlib.sha256(blob).hexdigest()}".encode(), f"upload {i} of 10")
        h, b = await c.request("/api/big")
        expect(h[b":status"] == b"200" and b == pattern(Upstream.BIG), f"5 MB chunked download ({len(b)} bytes)")
        t0 = time.monotonic()
        h, b = await c.request("/api/slow")
        expect(b == pattern(30000) and time.monotonic() - t0 > 1.0, "slow streamed body")
        results = await asyncio.gather(*(c.request(f"/api/echo/{i}") for i in range(10)))
        expect(all(json_path(b) == f"/api/echo/{i}" for i, (h, b) in enumerate(results)), "10 parallel requests")
        h, b = await c.request("/apix")
        expect(h[b":status"] == b"404" and b"no such upstream" not in b, "/apix is not proxied")
        h, b = await c.request("/api/../hello.txt")
        expect(h[b":status"] == b"400", f"dot segments refused: {h.get(b':status')}")
        h, b = await c.request("/down/x")
        expect(h[b":status"] == b"502", f"dead upstream: {h.get(b':status')}")

        # Cancellation: STOP_SENDING mid-download stops the upstream too.
        broken = up.broken
        sid = c._quic.get_next_available_stream_id()
        c.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
                                (b":path", b"/api/endless")], end_stream=True)
        c.responses[sid] = [None, bytearray()]
        c.waiters[sid] = c._loop.create_future()
        c.transmit()
        for _ in range(200):
            if len(c.responses[sid][1]) > 200000:
                break
            await asyncio.sleep(0.05)
        got = len(c.responses[sid][1])
        c._quic.stop_stream(sid, 0x10c)  # H3_REQUEST_CANCELLED
        c.waiters.pop(sid, None)
        c.transmit()
        for _ in range(100):
            if up.broken > broken:
                break
            await asyncio.sleep(0.1)
        expect(up.broken > broken, "upstream response stopped after STOP_SENDING "
               f"({got} bytes received before the cancel)")
    print("PASS proxy over HTTP/3: headers, 3 MB upload, 5 MB download, slow stream, parallel, 400/404/502, "
          "cancellation")


def json_path(body: bytes) -> str:
    import json
    return json.loads(body)["path"]


def proxy_h1_checks(port: int, tls: bool, up: Upstream):
    import hashlib
    host = b"Host: localhost\r\n"
    before = len(up.peers)
    data = h1_exchange(port, b"GET /api/echo HTTP/1.1\r\n" + host + b"Connection: keep-alive, x-private\r\n"
                       b"X-Private: 1\r\nTE: trailers\r\n\r\n"
                       b"GET /api/echo/2 HTTP/1.1\r\n" + host + b"Connection: close\r\n\r\n", tls, expect_close=True)
    rs = responses(data)
    expect([r[0] for r in rs] == [200, 200], f"proxied pipelined statuses {[r[0] for r in rs]}")
    info, eh = echo_headers(rs[0][2])
    expect("x-private" not in eh and "te" not in eh, f"Connection-listed fields dropped: {sorted(eh)}")
    expect(eh["x-forwarded-proto"] == ["https" if tls else "http"], "x-forwarded-proto")
    expect(b"x-hop" not in rs[0][1], "hop-by-hop response fields dropped")
    expect(len(set(up.peers[before:])) == 1, f"upstream connection reused: ports {up.peers[before:]}")

    blob = os.urandom(1000 * 1000)
    chunked = b"".join(b"%x\r\n" % len(blob[i:i + 70000]) + blob[i:i + 70000] + b"\r\n"
                       for i in range(0, len(blob), 70000)) + b"0\r\n\r\n"
    data = h1_exchange(port, b"POST /api/upload HTTP/1.1\r\n" + host + b"Transfer-Encoding: chunked\r\n"
                       b"Connection: close\r\n\r\n" + chunked, tls, expect_close=True)
    rs = responses(data)
    expect(rs[0][2] == f"{len(blob)} {hashlib.sha256(blob).hexdigest()}".encode(), "chunked 1 MB upload")
    data = h1_exchange(port, b"GET /api/big HTTP/1.1\r\n" + host + b"Connection: close\r\n\r\n", tls,
                       expect_close=True)
    head, _, body = data.partition(b"\r\n\r\n")
    expect(b"transfer-encoding: chunked" in head.lower(), "chunked to the client")
    decoded, rest = b"", body
    while True:
        line, _, rest = rest.partition(b"\r\n")
        n = int(line, 16)
        decoded += rest[:n]
        rest = rest[n + 2:]
        if n == 0:
            break
    expect(decoded == pattern(Upstream.BIG), f"5 MB download ({len(decoded)} bytes)")
    data = h1_exchange(port, b"GET /down/ HTTP/1.1\r\n" + host + b"Connection: close\r\n\r\n", tls, expect_close=True)
    expect(responses(data)[0][0] == 502, "dead upstream 502")

    # Cancellation: the client goes away mid-body; the upstream sees it.
    broken = up.broken
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(sock, server_hostname="localhost")
    sock.sendall(b"GET /api/endless HTTP/1.1\r\n" + host + b"\r\n")
    got = 0
    while got < 200000:
        got += len(sock.recv(65536))
    sock.close()
    for _ in range(100):
        if up.broken > broken:
            break
        time.sleep(0.1)
    expect(up.broken > broken, "upstream response stopped after the client left")
    print(f"PASS proxy over {'HTTPS' if tls else 'HTTP'}/1.1: header policy, reuse, chunked upload, "
          "5 MB download, 502, cancellation")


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
    # Ephemeral ports first, then random ones below that range.
    import random
    for attempt in range(400):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t:
            try:
                t.bind(("127.0.0.1", 0 if attempt < 100 else random.randint(20000, 45000)))
            except OSError:
                continue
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
    up = Upstream()
    proxy_args = [f"--proxy=/api=http://127.0.0.1:{up.port}", f"--proxy=/down=http://127.0.0.1:{closed_tcp_port()}"]
    try:
        proc, log = start(args.server, port, root, os.path.join(work, "server.log"), "--http3", "--workers=4",
                          f"--tls-cert={cert}", f"--tls-key={key}", *proxy_args)
        procs.append((proc, log))
        asyncio.run(aioquic_checks(port))
        asyncio.run(multicore_h3_checks(port))
        asyncio.run(proxy_h3_checks(port, up))
        h1_checks(port, True, f'h3=":{port}"; ma=86400'.encode())
        proxy_h1_checks(port, True, up)
        rot = os.path.join(work, "rot")
        os.makedirs(rot)
        rcert, rkey, _ = make_certificate(rot)
        reload_port = free_ports()
        reload_log = os.path.join(work, "reload-access.log")
        reload_proc = start(args.server, reload_port, root, os.path.join(work, "reload.log"), "--http3",
                            "--workers=4", f"--tls-cert={rcert}", f"--tls-key={rkey}", f"--access-log={reload_log}",
                            "--static-cache", *proxy_args)
        procs.append(reload_proc)
        asyncio.run(static_cache_checks(reload_port, root))
        asyncio.run(reload_checks(args.server, reload_proc[0], reload_port, rot, reload_log))
        plain_port = free_ports()
        procs.append(start(args.server, plain_port, root, os.path.join(work, "plain.log"), "--idle-timeout=2",
                           *proxy_args))
        h1_checks(plain_port, False)
        proxy_h1_checks(plain_port, False, up)
        php_cgi = shutil.which("php-cgi")
        if php_cgi:
            php_root = make_php_root(work)
            php_args = [f"--tls-cert={cert}", f"--tls-key={key}", "--http3", "--front-controller=/front.php"]
            cgi_port = free_ports()
            procs.append(start(args.server, cgi_port, php_root, os.path.join(work, "cgi.log"), *php_args,
                               "--php-cgi=php-cgi", f"--cgi=.py={sys.executable}", "--cgi-dir=/cgi-bin"))
            asyncio.run(script_h3_checks(cgi_port, "cgi"))
            script_h1_checks(cgi_port, "cgi", work)
            fcgi_port, backend_port = free_ports(), closed_tcp_port()
            fpm_env = dict(os.environ, PHP_FCGI_MAX_REQUESTS="0")
            fpm = subprocess.Popen([php_cgi, "-b", f"127.0.0.1:{backend_port}"], env=fpm_env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append((fpm, open(os.devnull, "w")))
            # php-cgi -b is one process serving one connection at a time, and
            # each worker keeps its own pooled connection: pool x workers must
            # not exceed the backend's children.
            procs.append(start(args.server, fcgi_port, php_root, os.path.join(work, "fastcgi.log"), *php_args,
                               f"--php-fpm=127.0.0.1:{backend_port}", "--fastcgi-pool=1", "--workers=1"))
            asyncio.run(script_h3_checks(fcgi_port, "fastcgi"))
            script_h1_checks(fcgi_port, "fastcgi", work)
            for name in ("cgi.log", "fastcgi.log"):
                with open(os.path.join(work, name), errors="replace") as f:
                    expect("cpp-apache-stderr-check" in f.read(), f"script stderr in {name}")
            print("PASS script stderr reaches the error log (CGI and FastCGI)")
        else:
            print("SKIP php-cgi not found: CGI and FastCGI checks")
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
            log.flush()
            multicore_log_checks(os.path.join(work, "server.log"))
    except Exception as e:  # noqa: BLE001
        print(f"FAIL: {type(e).__name__}: {e}")
        traceback.print_exc()
        ok = False
    finally:
        up.close()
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
