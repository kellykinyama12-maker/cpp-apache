"""End-to-end checks of multi-worker HTTP/3 behaviour (dart-apache A13/A14).

  python repro_h3_workers.py SERVER_CMD... (the server must take --port=)

Starts the server with --workers=4 on a free port, then:
  rebinding: 8 connections; each changes its source port 3 times and sends a
             request after each change (a NAT rebinding).
  reload:    8 connections each downloading /big.bin; SIGHUP 0.3 s in; counts
             the downloads that complete (control: the same without SIGHUP).
"""
import asyncio
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated

BIG = int(os.environ.get("BIG", 8 * 1000 * 1000))


class Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.h3 = H3Connection(self._quic)
        self.waiters, self.bodies = {}, {}

    async def get(self, path, timeout):
        sid = self._quic.get_next_available_stream_id()
        self.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
                                   (b":path", path.encode())], end_stream=True)
        self.bodies[sid] = bytearray()
        fut = self._loop.create_future()
        self.waiters[sid] = fut
        self.transmit()
        await asyncio.wait_for(fut, timeout)
        return bytes(self.bodies.pop(sid))

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            for w in self.waiters.values():
                if not w.done():
                    w.set_exception(ConnectionError(f"closed 0x{event.error_code:x}"))
            return
        for ev in self.h3.handle_event(event):
            if isinstance(ev, DataReceived) and ev.stream_id in self.bodies:
                self.bodies[ev.stream_id] += ev.data
            if isinstance(ev, (DataReceived, HeadersReceived)) and ev.stream_ended:
                w = self.waiters.pop(ev.stream_id, None)
                if w and not w.done():
                    w.set_result(None)


def config():
    c = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost")
    c.verify_mode = ssl.CERT_NONE
    return c


async def rebinding(port):
    loop = asyncio.get_running_loop()
    ok = 0
    socks = []

    async def one():
        nonlocal ok
        try:
            async with connect("127.0.0.1", port, configuration=config(), create_protocol=Client) as c:
                await c.get("/hello.txt", 5)
                for _ in range(3):
                    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                    s.bind(("::", 0))
                    t, _ = await loop.create_datagram_endpoint(lambda: c, sock=s)
                    socks.append(t)
                    await c.get("/hello.txt", 5)
                ok += 1
        except Exception:  # noqa: BLE001
            pass
    await asyncio.gather(*(one() for _ in range(8)))
    for t in socks:
        t.close()
    return ok


async def downloads(port, proc, hup):
    ok = 0

    async def one():
        nonlocal ok
        try:
            async with connect("127.0.0.1", port, configuration=config(), create_protocol=Client) as c:
                b = await c.get("/big.bin", 60)
                ok += len(b) == BIG
        except Exception:  # noqa: BLE001
            pass
    tasks = [asyncio.ensure_future(one()) for _ in range(8)]
    await asyncio.sleep(0.3)
    if hup:
        proc.send_signal(signal.SIGHUP)
    await asyncio.gather(*tasks)
    return ok


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    root = tempfile.mkdtemp(prefix="h3w-")
    with open(os.path.join(root, "hello.txt"), "w") as f:
        f.write("hello\n")
    with open(os.path.join(root, "big.bin"), "wb") as f:
        f.write(os.urandom(BIG))
    port = free_port()
    cmd = [*sys.argv[1:], f"--root={root}", f"--port={port}", "--workers=4"]
    log = open(os.path.join(root, "server.log"), "w")
    proc = subprocess.Popen(cmd, stdout=log, stderr=log)
    time.sleep(3)
    try:
        print(f"rebinding: {asyncio.run(rebinding(port))}/8 connections survive 3 source-port changes")
        print(f"control:   {asyncio.run(downloads(port, proc, False))}/8 downloads of {BIG} bytes complete")
        print(f"reload:    {asyncio.run(downloads(port, proc, True))}/8 downloads complete across SIGHUP")
    finally:
        proc.terminate()
        proc.wait(10)
        log.close()
        print(f"server log: {root}/server.log")


if __name__ == "__main__":
    main()
