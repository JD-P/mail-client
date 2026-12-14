#!/usr/bin/env python3
"""Run Lizard's JMAP tests against disposable Stalwart and Cyrus servers."""

import argparse
import base64
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid


ROOT = Path(__file__).resolve().parents[1]
STALWART = "stalwartlabs/stalwart@sha256:df7bab393cf4cf35c66358cec777d8329049b523ec0a3846f79741f9136b4518"
DEBIAN = "debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
CYRUS_VERSION = "3.10.2-1+deb13u2"
CORE = "urn:ietf:params:jmap:core"
MAIL = "urn:ietf:params:jmap:mail"


def command(*args, **kwargs):
    return subprocess.run(args, check=True, cwd=ROOT, **kwargs)


def output(*args):
    return subprocess.check_output(args, text=True, cwd=ROOT).strip()


@contextlib.contextmanager
def container(image, *args):
    name = f"lizard-jmap-{uuid.uuid4().hex[:12]}"
    command("docker", "run", "--detach", "--init", "--name", name,
            "--publish", "127.0.0.1::8080", image, *args, stdout=subprocess.DEVNULL)
    try:
        yield name
    finally:
        command("docker", "rm", "--force", name, stdout=subprocess.DEVNULL)


def published_port(name):
    return int(output("docker", "port", name, "8080/tcp").rsplit(":", 1)[1])


def authorization(username, password):
    return "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()


def request(port, path, credentials=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=6)
    try:
        headers = {"Content-Type": "application/json"}
        if credentials:
            headers["Authorization"] = authorization(*credentials)
        conn.request("POST" if body else "GET", path, body=body, headers=headers)
        reply = conn.getresponse()
        return reply.status, reply.read()
    finally:
        conn.close()


def wait_for(fn, error):
    deadline = time.monotonic() + 80
    while time.monotonic() < deadline:
        try:
            result = fn()
            if result:
                return result
        except (OSError, http.client.HTTPException, subprocess.CalledProcessError):
            pass
        time.sleep(0.3)
    raise RuntimeError(error)


def setup_stalwart(name):
    port = published_port(name)

    def bootstrap_password():
        logs = subprocess.run(
            ["docker", "logs", name], capture_output=True, text=True, check=True,
        )
        match = re.search(r"^\s*password:\s*(\S+)", logs.stdout + logs.stderr, re.MULTILINE)
        return match and match[1]

    password = wait_for(bootstrap_password, "Stalwart did not enter bootstrap mode")
    wait_for(lambda: request(port, "/jmap/session", ("admin", password))[0] == 200,
             "Stalwart bootstrap listener did not become ready")
    args = {
        "using": [CORE, "urn:stalwart:jmap"],
        "methodCalls": [["x:Bootstrap/set", {"update": {"singleton": {
            "defaultHostname": "mail.example.test",
            "defaultDomain": "example.test",
            "requestTlsCertificate": False,
            "generateDkimKeys": False,
        }}}, "setup"]],
    }
    status, payload = request(port, "/jmap/", ("admin", password), json.dumps(args))
    if status != 200:
        raise RuntimeError(f"Stalwart setup returned HTTP {status}")
    method, reply, _ = json.loads(payload)["methodResponses"][0]
    if method != "x:Bootstrap/set" or "singleton" not in reply.get("updated", {}):
        raise RuntimeError("Stalwart rejected the bootstrap configuration")
    user = reply["updated"]["singleton"]
    command("docker", "restart", name, stdout=subprocess.DEVNULL)
    return published_port(name), user["username"], user["secret"]


CYRUS_CONF = """
START {
  recover cmd="ctl_cyrusdb -r"
}
SERVICES {
  imap cmd="imapd" listen="127.0.0.1:143"
  http cmd="httpd" listen="0.0.0.0:8080"
}
"""

CYRUS_IMAPD = """
configdirectory: /var/lib/cyrus
partition-default: /var/spool/cyrus/mail
servername: cyrus.example.test
allowplaintext: yes
sasl_pwcheck_method: auxprop
sasl_auxprop_plugin: sasldb
sasl_mech_list: PLAIN LOGIN
sasl_sasldb_path: /etc/sasldb2
httpmodules: jmap
conversations: yes
conversations_db: twoskip
unixhierarchysep: yes
virtdomains: userid
defaultdomain: cyrus.example.test
sendmail: /usr/local/bin/lizard-fixture-smtp
autocreate_quota: 0
autocreate_inbox_folders: Drafts | Sent | Trash
xlist-drafts: Drafts
xlist-sent: Sent
xlist-trash: Trash
"""

# Cyrus invokes its configured sendmail in SMTP mode. Keep submissions inside
# the fixture while exercising Cyrus's real JMAP submission and SMTP handoff.
CYRUS_SMTP = r"""#!/usr/bin/python3
import sys

def reply(text):
    sys.stdout.buffer.write(text + b"\r\n")
    sys.stdout.buffer.flush()

reply(b"220 lizard-fixture ESMTP")
body = False
for line in sys.stdin.buffer:
    if body:
        if line == b".\r\n":
            body = False
            reply(b"250 accepted")
        continue
    verb = line.split(maxsplit=1)[0].upper()
    if verb == b"DATA":
        body = True
        reply(b"354 end with dot")
    elif verb == b"QUIT":
        reply(b"221 closing")
        break
    elif verb in {b"EHLO", b"HELO", b"MAIL", b"RCPT", b"RSET", b"NOOP"}:
        reply(b"250 lizard-fixture")
    else:
        reply(b"502 unsupported")
"""

CYRUS_START = """
import imaplib
import pathlib
import subprocess
import time

pathlib.Path("/etc/cyrus.conf").write_text(CYRUS_CONF)
pathlib.Path("/etc/imapd.conf").write_text(CYRUS_IMAPD)
smtp = pathlib.Path("/usr/local/bin/lizard-fixture-smtp")
smtp.write_text(CYRUS_SMTP)
smtp.chmod(0o755)
subprocess.run(["saslpasswd2", "-pc", "-u", "example.test", "tester"],
               input="fixture-cyrus-user\\n", text=True, check=True)
subprocess.run(["chgrp", "mail", "/etc/sasldb2"], check=True)
pathlib.Path("/etc/sasldb2").chmod(0o640)
pathlib.Path("/run/cyrus").mkdir(exist_ok=True)
subprocess.run(["chown", "cyrus:mail", "/run/cyrus"], check=True)
subprocess.run(["busybox", "syslogd", "-O", "/dev/stdout"], check=True)
with subprocess.Popen(["/usr/lib/cyrus/bin/master", "-C", "/etc/imapd.conf",
                       "-M", "/etc/cyrus.conf", "-p", "/run/cyrus/master.pid"]) as master:
    try:
        for _ in range(60):
            try:
                with imaplib.IMAP4("127.0.0.1", timeout=2) as client:
                    client.login("tester@example.test", "fixture-cyrus-user")
                    status, _ = client.select("INBOX")
                    if status != "OK":
                        raise RuntimeError("Cyrus refused to provision the test inbox")
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("Cyrus IMAP listener was unavailable")
        subprocess.run(["runuser", "-u", "cyrus", "--", "/usr/lib/cyrus/bin/ctl_conversationsdb", "-b", "tester@example.test"],
                       check=True)
        print("Cyrus JMAP fixture configured", flush=True)
        raise SystemExit(master.wait())
    finally:
        master.terminate()
"""


def build_cyrus(directory):
    image = f"lizard-test-cyrus:{CYRUS_VERSION.replace('+', '-')}"
    dockerfile = (
        f"FROM {DEBIAN}\n"
        "RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive "
        "apt-get install -y --no-install-recommends "
        f"cyrus-imapd={CYRUS_VERSION} cyrus-caldav={CYRUS_VERSION} "
        "sasl2-bin python3 busybox && "
        "/usr/lib/cyrus/bin/cyr_buildinfo | grep '\"jmap\": true' && "
        "rm -rf /var/lib/apt/lists/*\n"
    )
    (directory / "Dockerfile").write_text(dockerfile)
    command("docker", "build", "--tag", image, str(directory))
    return image


@contextlib.contextmanager
def https_proxy(directory, upstream):
    # The upstream listens on loopback HTTP. Terminate TLS with a private CA,
    # and translate advertised origins as a reverse proxy would. Method
    # requests, responses, headers, and message blobs pass through unchanged.
    certificate = directory / "certificate.pem"
    key = directory / "key.pem"
    ca = directory / "ca.pem"
    ca_key = directory / "ca-key.pem"
    csr = directory / "request.pem"
    extensions = directory / "extensions.cnf"
    extensions.write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=Lizard JMAP Test CA", "-keyout", str(ca_key), "-out", str(ca)],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1",
         "-keyout", str(key), "-out", str(csr)], check=True, capture_output=True,
    )
    subprocess.run([
        "openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
        "-CAcreateserial", "-days", "1", "-extfile", str(extensions), "-out", str(certificate),
    ], check=True, capture_output=True)
    der = directory / "certificate.der"
    command("openssl", "x509", "-in", str(ca), "-outform", "der", "-out", str(der))

    class Proxy(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.forward()

        def do_POST(self):
            self.forward()

        def forward(self):
            data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            headers = {key: self.headers[key] for key in ("Authorization", "Content-Type", "Accept")
                       if key in self.headers}
            conn = http.client.HTTPConnection("127.0.0.1", upstream, timeout=20)
            try:
                conn.request(self.command, self.path, body=data, headers=headers)
                reply = conn.getresponse()
                body = reply.read()
                origin = f"https://127.0.0.1:{self.server.server_port}"

                def local_url(value):
                    parts = urllib.parse.urlsplit(value)
                    if not parts.netloc:
                        return value
                    return origin + parts.path + (f"?{parts.query}" if parts.query else "")

                if self.command == "GET" and self.path in ("/.well-known/jmap", "/jmap", "/jmap/", "/jmap/session") and reply.status == 200:
                    session = json.loads(body)
                    for key in ("apiUrl", "downloadUrl", "uploadUrl", "eventSourceUrl"):
                        if session.get(key):
                            session[key] = local_url(session[key])
                    body = json.dumps(session).encode()
                self.send_response(reply.status)
                if reply.getheader("Content-Type"):
                    self.send_header("Content-Type", reply.getheader("Content-Type"))
                if reply.getheader("Location"):
                    self.send_header("Location", local_url(reply.getheader("Location")))
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            finally:
                conn.close()

        def log_message(self, *args):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy) as server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}/.well-known/jmap", der
        finally:
            server.shutdown()
            thread.join()


def test_server(name, directory, port, username, password):
    with https_proxy(directory, port) as (url, der):
        print(f"Testing JMAP against {name}", flush=True)
        command("cargo", "test", "--locked", "-p", "lizard-mail-backend", "--test", "jmap_servers",
                "--", "--ignored", "--nocapture",
                env=os.environ | {
                    "LIZARD_JMAP_FIXTURE": name, "LIZARD_JMAP_SESSION_URL": url,
                    "LIZARD_JMAP_CA": str(der), "LIZARD_JMAP_USER": username,
                    "LIZARD_JMAP_PASSWORD": password,
                })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", choices=("stalwart", "cyrus", "both"), default="both")
    server = parser.parse_args().server
    with tempfile.TemporaryDirectory(prefix="lizard-jmap-tests-") as temp:
        directory = Path(temp)
        if server in ("stalwart", "both"):
            with container(STALWART) as name:
                port, username, password = setup_stalwart(name)
                wait_for(lambda: request(port, "/jmap/session", (username, password))[0] == 200,
                         "Stalwart mail listener did not become ready")
                test_server("Stalwart Community", directory, port, username, password)
        if server in ("cyrus", "both"):
            image = build_cyrus(directory)
            script = (
                f"CYRUS_CONF = {CYRUS_CONF!r}\nCYRUS_IMAPD = {CYRUS_IMAPD!r}\n"
                f"CYRUS_SMTP = {CYRUS_SMTP!r}\n" + CYRUS_START
            )
            with container(image, "python3", "-c", script) as name:
                wait_for(lambda: "Cyrus JMAP fixture configured" in output("docker", "logs", name),
                         "Cyrus did not provision its test mailbox")
                test_server("Cyrus", directory, published_port(name), "tester@example.test", "fixture-cyrus-user")


if __name__ == "__main__":
    main()
