# Remote backend deployment

Lizard's backend always listens on IPv4 loopback. Local mode receives a fresh
256-bit startup token over a private process pipe. Remote mode has no implicit
credential: it returns `401 Unauthorized` until a device redeems a short-lived,
single-use invitation and receives its independent 256-bit bearer credential.

A remote deployment therefore has two separate security boundaries:

1. the public HTTPS reverse proxy terminates TLS, rejects malformed or abusive
   network traffic, and forwards canonical HTTP to loopback; and
2. Lizard independently authenticates and authorizes every RPC, bounds request
   and response resources, and owns all mail-specific permissions.

The proxy is defense in depth. It does not replace Lizard authentication, and
Lizard does not trust a proxy-supplied identity header.

The loopback service independently admits at most 256 sockets awaiting a
complete header, 128 established connections, 64 in-flight requests, and 16
simultaneous body readers. Before Hyper sees a request, Lizard's verified
HTTP/1 kernel validates the exact raw request head and rejects ambiguous or
noncanonical framing, duplicate routing/hop headers, bare-LF lines, and other
parser-differential forms. Accepted backend connections serve exactly one
request so every subsequent request must cross that raw-head preflight.

Request bodies have a 128 MiB process-wide resident budget in addition to
their per-operation limits; encoded responses are capped at 128 MiB each and
share a 256 MiB resident budget. Headers have a 10-second deadline and 32 KiB
limit, while bodies have a 30-second deadline. Capacity exhaustion fails with
`503 Service Unavailable` and closes the connection instead of growing an
unbounded queue.

## Start the backend

Choose a profile owned by the service account and start remote mode. Remote is
the default; spelling it explicitly makes the deployment intent visible:

```sh
lizard-mail-server --remote --profile /var/lib/lizard-mail --port 7391
```

The listener refuses non-loopback bind addresses. Do not publish port 7391 with
a container port mapping, SSH gateway, or firewall redirect; only the local
reverse proxy should reach it.

## Tested httpd-rs configuration

[`httpd-rs`](https://github.com/JD-P/httpd-rs) is a tested reverse-proxy choice
for Linux remote servers. Lizard's integration job pins the reviewed httpd-rs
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
Do not configure response caching for this host. Lizard emits
`Cache-Control: no-store`, but omitting a cache is a clearer boundary for a
private mail API.

The public URL must use HTTPS and end in `/`, for example:

```text
https://mail.example.net/
```

Lizard clients reject a remote HTTP URL, embedded URL credentials, query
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
documented Lizard/httpd-rs transport and authentication path; it is not a claim
that either complete application is formally verified.
