# Remote backend deployment

Parr Mail's backend always accepts connections on IPv4 loopback. Local mode binds
its own ephemeral listener and receives a fresh 256-bit startup token over a
private process pipe. Production remote mode inherits a loopback listener
reserved by the service manager. It has no implicit credential: it returns
`401 Unauthorized` until a device redeems a short-lived, single-use invitation
and receives its independent 256-bit bearer credential.

A remote deployment therefore has two separate security boundaries:

1. the public HTTPS reverse proxy terminates TLS, rejects malformed or abusive
   network traffic, and forwards canonical HTTP to loopback; and
2. Parr Mail independently authenticates and authorizes every RPC, bounds request
   and response resources, and owns all mail-specific permissions.

The proxy is defense in depth. It does not replace Parr Mail authentication, and
Parr Mail does not trust a proxy-supplied identity header.

The loopback service independently admits at most 256 sockets awaiting a
complete header and 128 established connections. Ordinary authenticated work
has 64 request permits, 16 body readers and a 128 MiB resident-body budget,
with additional per-device limits of eight requests, four readers and 64 MiB.
Device administration reserves a separate four-request/four-reader/4 KiB pool
and caps each Admin device at two such requests, so another paired device
cannot crowd revocation out. Unauthenticated pairing redemption likewise has
a separate eight-request/eight-reader/8 KiB admission pool. Before Hyper sees
a request, Parr Mail's verified
HTTP/1 kernel validates the exact raw request head and rejects ambiguous or
noncanonical framing, duplicate routing/hop headers, bare-LF lines, and other
parser-differential forms. Accepted backend connections serve exactly one
request so every subsequent request must cross that raw-head preflight.

Request bodies have a 128 MiB process-wide resident budget in addition to
their per-operation limits; encoded responses are capped at 128 MiB each and
share a 256 MiB resident budget. Headers have a 10-second deadline and 32 KiB
limit, while bodies have a 30-second deadline. Capacity exhaustion fails with
`503 Service Unavailable` and closes the connection instead of growing an
unbounded queue. At most four IMAP, CalDAV or corpus-wide analysis operations
may run concurrently, leaving ordinary mail capacity while the reserved
administration pool remains independent. A second explicit mailbox
synchronization request also fails immediately instead of waiting behind the
active synchronization while holding a request slot.

## Start the backend

Choose a profile owned by a dedicated service account. On Linux, reserve the
backend's loopback port with systemd socket activation. Keeping the listener in
the service manager across backend crashes and restarts is a security boundary:
without it, another local account could bind the predictable port, receive
requests from the trusted reverse proxy and steal a device's bearer credential.

`/etc/systemd/system/lizard-mail-backend.socket`:

```systemd
[Unit]
Description=Parr Mail backend listener

[Socket]
ListenStream=127.0.0.1:7391
Accept=no

[Install]
WantedBy=sockets.target
```

`/etc/systemd/system/lizard-mail-backend.service`:

```systemd
[Unit]
Description=Parr Mail remote backend
Requires=lizard-mail-backend.socket
After=lizard-mail-backend.socket

[Service]
User=lizard-mail
Group=lizard-mail
ExecStart=/usr/bin/lizard-mail-server --remote --profile /var/lib/lizard-mail --port 7391
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/lizard-mail
Restart=on-failure
```

After reviewing the paths and service account for your installation:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now lizard-mail-backend.socket
```

Parr Mail accepts exactly one systemd-activated listener, verifies that it is a
TCP loopback socket on the configured port, marks it close-on-exec before any
worker can be spawned, and rejects inherited public or non-TCP listeners. The
explicit `--port` is validated against the activated listener.

On a platform without socket activation, remote mode fails closed unless the
operator explicitly accepts an unreserved loopback listener. Run both the
backend and reverse proxy under the same dedicated OS account, exclude
unrelated interactive workloads from that account, and treat the interval
between backend exit and restart as credential-exposure risk:

```sh
lizard-mail-server --remote --profile /var/lib/lizard-mail --port 7391 \
  --allow-unreserved-loopback
```

The listener refuses non-loopback bind addresses. Do not publish port 7391 with
a container port mapping, SSH gateway, or firewall redirect; only the local
reverse proxy should reach it.

## Tested httpd-rs configuration

[`httpd-rs`](https://github.com/JD-P/httpd-rs) is a tested reverse-proxy choice
for Linux remote servers. Parr Mail's integration job pins the reviewed httpd-rs
revision `3a61f6e7907ad0bfd58f0b7624fd8e2785328e78`, builds it independently,
and exercises unauthenticated rejection, pairing redemption, bearer forwarding,
and an authenticated RPC through the proxy.

The essential virtual host is:

```apache
<VirtualHost *:443>
    ServerName mail.example.net

    SSLEngine On
    SSLCertificateFile /etc/letsencrypt/live/mail.example.net/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/mail.example.net/privkey.pem

    ProxyPass / http://127.0.0.1:7391/
    ProxyPassReverse / http://127.0.0.1:7391/
</VirtualHost>
```

Retain httpd-rs's bounded worker, request-read-timeout, TLS-handshake, and
per-source admission defaults unless a measured deployment requires a change.
Do not configure response caching for this host. Parr Mail emits
`Cache-Control: no-store`, but omitting a cache is a clearer boundary for a
private mail API.

The public URL must use HTTPS and end in `/`, for example:

```text
https://mail.example.net/
```

Parr Mail clients reject a remote HTTP URL, embedded URL credentials, query
parameters, fragments, and a base URL without its trailing slash.

## Pair the first device

On the server, create a one-use invitation:

```sh
lizard-mail-server --profile /var/lib/lizard-mail add-device --admin \
  --qr https://mail.example.net/
```

The invitation expires after 15 minutes and is consumed transactionally. The
paired device receives a separate 256-bit credential whose hash is stored in
the profile database. Additional devices should receive their own credentials
so they can be listed and revoked independently.

Administrative commands include:

```sh
lizard-mail-server --profile /var/lib/lizard-mail list-devices
lizard-mail-server --profile /var/lib/lizard-mail revoke-device DEVICE_ID
```

## Reproduce the proxy integration

Build the pinned httpd-rs revision and point the ignored integration test at
its binary:

```sh
LIZARD_HTTPD_RS_BIN=/path/to/httpd-rs \
  cargo test --locked -p lizard-mail-backend \
  --test httpd_rs_proxy -- --ignored --nocapture
```

The durable CI definition is
`.github/workflows/httpd-rs-proxy.yml`. Passing this test establishes the
documented Parr Mail/httpd-rs transport and authentication path; it is not a claim
that either complete application is formally verified.
