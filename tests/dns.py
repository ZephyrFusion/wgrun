"""Socket round trips in the isolated network namespace set up by netns.sh."""
import socket
import sys
from itertools import product

mode = sys.argv[1]
mark = 0 if mode == 'unmarked' else 123
# (requested address, expected listener when redirection is enabled)
cases = [
    ('127.0.0.1', None), ('127.0.0.53', None), ('127.0.0.255', None),
    ('::1', None), ('127.0.1.1', '9.9.9.9'),
    ('192.0.2.53', '9.9.9.9'), ('2001:db8::53', '2620:fe::fe'),
]


def check(host, target, port, kind):
    family = socket.AF_INET6 if ':' in host else socket.AF_INET
    dest = (host, port)
    listener = target if mode == 'redirect' and port == 53 and target else host
    with socket.socket(family, kind) as server, socket.socket(family, kind) as client:
        assert client.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == mark
        server.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((listener, port))
        server.settimeout(1)
        client.settimeout(1)
        if kind == socket.SOCK_DGRAM:
            client.sendto(b'?', dest)
            query, peer = server.recvfrom(16)
            assert query == b'?'
            server.sendto(b'!', peer)
            reply, source = client.recvfrom(16)
            assert reply == b'!' and source[:2] == dest
        else:
            server.listen()
            client.connect(dest)
            assert client.getpeername()[:2] == dest
            client.sendall(b'?')
            conn, _ = server.accept()
            with conn:
                conn.settimeout(1)
                assert conn.recv(1) == b'?'
                conn.sendall(b'!')
                assert client.recv(1) == b'!'


for (host, target), port, kind in product(cases, (53, 5353), (socket.SOCK_DGRAM, socket.SOCK_STREAM)):
    try:
        check(host, target, port, kind)
    except Exception as exc:
        raise RuntimeError((mode, host, port, kind)) from exc
print(f'{mode}: {len(cases) * 4} socket round trips passed')
