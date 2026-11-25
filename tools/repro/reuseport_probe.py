"""What Linux SO_REUSEPORT does to established UDP flows (dart-apache's
HTTP/3 workers rely on it, with per-isolate session tables):

1. NAT rebinding: a client whose source port changes is hashed to another
   socket most of the time.
2. Reload: dart-apache binds a new generation of workers to the same port
   while the old one drains; the new sockets join the group and existing
   flows are rehashed, many onto new-generation sockets.
"""
import select
import socket

WORKERS, CLIENTS = 4, 200


def group(port=0, n=WORKERS):
    out = []
    for _ in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind(("127.0.0.1", port))
        port = s.getsockname()[1]
        s.setblocking(False)
        out.append(s)
    return out, port


def deliver(servers, clients, port):
    """Index of the server socket that receives each client's datagram."""
    owner = {}
    for i, c in enumerate(clients):
        c.sendto(bytes([i & 0xff]) + i.to_bytes(4, "big"), ("127.0.0.1", port))
    got = 0
    while got < len(clients):
        ready, _, _ = select.select(servers, [], [], 1)
        if not ready:
            break
        for s in ready:
            while True:
                try:
                    d, _ = s.recvfrom(64)
                except BlockingIOError:
                    break
                owner[int.from_bytes(d[1:5], "big")] = servers.index(s)
                got += 1
    return owner


def clients(n):
    out = []
    for _ in range(n):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.bind(("127.0.0.1", 0))
        out.append(c)
    return out


old, port = group()
first = clients(CLIENTS)
before = deliver(old, first, port)
again = deliver(old, first, port)
print(f"{WORKERS} SO_REUSEPORT sockets on UDP {port}; {CLIENTS} clients")
print(f"same source port again: {sum(before[i] == again[i] for i in before)}/{CLIENTS} reach the same socket")
rebound = clients(CLIENTS)
after = deliver(old, rebound, port)
moved = sum(before[i] != after[i] for i in before)
print(f"NAT rebinding (new source port): {moved}/{CLIENTS} reach a different socket")
new, _ = group(port)
both = old + new
during = deliver(both, first, port)
on_new = sum(during[i] >= WORKERS for i in during)
print(f"reload (a second generation of {WORKERS} sockets joins): {on_new}/{CLIENTS} established flows "
      f"now reach a new-generation socket")
