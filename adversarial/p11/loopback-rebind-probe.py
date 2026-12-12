#!/usr/bin/env python3
"""Minimal model of a reverse proxy forwarding a bearer token after port rebind."""

import socket
import threading


def receive(listener, result):
    connection, _ = listener.accept()
    with connection:
        result.append(connection.recv(4096).decode("ascii"))


listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(1)
port = listener.getsockname()[1]
captured = []
thread = threading.Thread(target=receive, args=(listener, captured))
thread.start()

# This connection represents the configured reverse proxy. The listening
# socket represents an unrelated process that claimed the backend's port while
# the actual backend was down.
with socket.create_connection(("127.0.0.1", port)) as proxy:
    proxy.sendall(
        b"POST /v1/rpc/accounts/list HTTP/1.1\r\n"
        b"Host: 127.0.0.1\r\n"
        b"Authorization: Bearer P11_STOLEN_DEVICE_CREDENTIAL\r\n"
        b"Content-Length: 4\r\n\r\nnull"
    )

thread.join()
listener.close()
authorization = next(
    line for line in captured[0].split("\r\n") if line.lower().startswith("authorization:")
)
print(authorization)
