#!/usr/bin/env python3
"""Exercise the same private startup pipe used by the packaged frontend."""

import argparse
import base64
from http.client import HTTPConnection
import json
from pathlib import Path
from queue import Queue
import secrets
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread


def startup_line(pipe):
    # Pipes cannot be passed to select() on Windows.
    lines = Queue(1)
    Thread(target=lambda: lines.put(pipe.readline()), daemon=True).start()
    return lines.get(timeout=30).decode().strip()


def accounts(port, token=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        connection.request("POST", "/v1/rpc/accounts/list", "null", headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def check_local(executable, profile):
    command = [executable, "--backend-local", profile]
    result = subprocess.run(command, input=b"", capture_output=True, timeout=15)
    if result.returncode == 0 or result.stdout or (Path(profile) / "mail.db").exists():
        raise RuntimeError("The packaged backend started without a private token")

    token = secrets.token_bytes(32)
    encoded = base64.urlsafe_b64encode(token).decode().rstrip("=")
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
        try:
            server.stdin.write(token)
            server.stdin.close()
            port = int(startup_line(server.stdout))
            if accounts(port)[0] != 401 or accounts(port, "AAAAAA")[0] != 401:
                raise RuntimeError("The packaged backend accepted an invalid credential")
            status, body = accounts(port, encoded)
            if status != 200 or json.loads(body) != []:
                raise RuntimeError("The packaged frontend could not authenticate over HTTP")
        finally:
            server.kill()


def check_remote(executable, profile):
    # Production remote deployments reserve the loopback listener through a
    # service manager so another local process cannot capture device tokens
    # during backend downtime. This isolated smoke test deliberately binds an
    # ephemeral, unreserved port and must opt out of that production invariant.
    command = [
        executable,
        "--backend",
        "--profile",
        profile,
        "--port",
        "0",
        "--allow-unreserved-loopback",
    ]
    with subprocess.Popen(command, stderr=subprocess.PIPE) as server:
        try:
            address = startup_line(server.stderr).removeprefix("Lizard Mail server listening on ")
            host, port = address.rsplit(":", 1)
            if host != "127.0.0.1" or accounts(int(port))[0] != 401:
                raise RuntimeError("A fresh standalone backend must require pairing on loopback")
        finally:
            server.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    executable = parser.parse_args().executable.resolve(strict=True)
    with TemporaryDirectory(prefix="lizard-backend-probe-") as profile:
        check_local(executable, profile)
    with TemporaryDirectory(prefix="lizard-backend-probe-") as profile:
        check_remote(executable, profile)
    print("Packaged local and remote authentication startup passed")


if __name__ == "__main__":
    main()
