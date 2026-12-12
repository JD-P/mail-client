# Pass 11 — remote-backend deployment boundary

- **Date:** 2026-12-12.
- **Subject:** clean `main` commit
  `0773402fb97139296b34269d99bcee9b6a335f01` before Pass-11 changes.
  Exact baseline hashes are retained in `adversarial/p11/reviewed-state.txt`.
- **Focus:** a remotely deployed Lizard backend: public reverse-proxy traffic,
  pairing and persistent device credentials, local proxy-to-backend transport,
  credential classes, revocation, request/resource admission, remote OAuth,
  worker inheritance, client credential storage and deployment defaults.
- **Method:** end-to-end source tracing from the HTTPS client through the
  reverse proxy boundary and strict HTTP server to every RPC dispatcher;
  adversarial concurrency/accounting analysis; a retained loopback rebind
  probe; systemd socket-activation smoke testing; focused server tests and the
  complete live HTTP integration target.
- **Disposition:** **P11-A, P11-B and P11-C were confirmed at the reviewed
  commit and remediated in this worktree.**

## 1. Executive summary

| # | Finding | Disposition | Class |
|---|---|---|---|
| **P11-A** | During backend downtime, another local process can claim the predictable proxy upstream port and receive forwarded device bearer credentials. | **Confirmed and remediated.** | **medium information disclosure** |
| **P11-B** | Serialized sync and other long operations can retain every global request permit, including the permit an Admin needs to revoke the offending device. | **Confirmed and remediated.** | **high denial of service** |
| **P11-C** | Unauthenticated pairing bodies share the authenticated API's 16 body-reader permits, allowing a public client to crowd all authenticated RPC bodies out. | **Confirmed and remediated.** | **high denial of service** |

The remote-origin, TLS, token, permission and OAuth checks otherwise held in
the reviewed paths. In particular, clients require HTTPS and disable
redirects; the server binds loopback, authenticates every ordinary RPC and
revalidates the device after body receipt; pairing codes are single-use and
transactional; and no password, OAuth refresh token or private key is
serialized by a remote read operation.

## 2. P11-A — a released loopback upstream can disclose bearer credentials

### 2.1 Root cause and proof

Remote mode bound `127.0.0.1:7391` directly. Binding loopback prevents an
external connection to Lizard, but it does not bind a TCP port to an executable
or OS identity. When the backend stopped or crashed, the socket disappeared.
An unrelated local account or process could then bind that unprivileged,
predictable port before Lizard restarted.

The configured reverse proxy forwards the public request's
`Authorization: Bearer ...` header to whatever process accepts that loopback
connection. It has no transport-level way to distinguish the replacement
listener from Lizard. The retained probe in
`adversarial/p11/loopback-rebind-probe.py` models the exact hop and captures:

```text
Authorization: Bearer P11_STOLEN_DEVICE_CREDENTIAL
```

This is not a claim that `User-Agent` or another HTTP header should
authenticate the backend. The missing invariant is continuity of ownership of
the proxy's destination socket across backend downtime.

### 2.2 Impact and score

- **Primary family:** `information_disclosure`.
- **Secondary family:** `authority_bypass`.
- **Impact:** **medium**. The actor needs code execution or a separate
  untrusted account on the remote host, a backend downtime window and an
  authenticated request arriving while the replacement listener owns the
  port. A captured device token is a persistent bearer credential, but on the
  expected dedicated single-purpose host the prerequisite local authority
  will commonly already permit direct access to Lizard's stored credentials
  or service account. The finding adds a meaningful credential boundary on a
  multi-user or partially trusted host without independently creating a
  typical remote compromise path.
- **Unintended behaviors:** one: the reverse proxy's security-sensitive
  upstream identity is represented only by a released, reusable port number.

### 2.3 Remediation

Production remote mode now fails closed unless Linux supplies exactly one
systemd-activated listener. Lizard validates that descriptor as a listening
TCP loopback socket on the configured port and immediately applies
`FD_CLOEXEC` before a worker can be spawned. The service manager retains the
socket across backend restarts, so another local account cannot claim the
proxy destination.

Platforms or deployments without listener reservation must opt into the
explicit `--allow-unreserved-loopback` mode. Its help text and deployment
guide name the residual takeover risk. Local GUI/TUI mode remains unchanged:
it uses an ephemeral port plus a per-process startup secret and proves
possession before reusing a discovered backend.

The retained smoke test launched the real server through
`systemd-socket-activate`, observed the inherited listener, and received the
expected `401` from an unauthenticated RPC. Unit coverage verifies the single
descriptor/PID contract, TCP listener type, loopback/port match and
close-on-exec flag.

## 3. P11-B — queued long operations can deny the revocation control plane

### 3.1 Root cause

The server admitted at most 64 in-flight requests. Explicit
`imap/sync_once` and `imap/initial_import` calls acquired one of those permits
and then awaited `sync_gate.lock()`. The first synchronization can run until
the isolated worker's two-hour wall-clock deadline; another 63 authenticated
calls could wait behind it while retaining the other 63 request permits.

At that point every new request failed with `503`, including
`devices/revoke`. A compromised ReadWrite device therefore had an inexpensive
way to prevent an Admin device from using the HTTP control plane to revoke it.
Repeated submissions could maintain the condition as queued calls completed.

The same global-pool issue was broader than the mutex: IMAP content fetches,
CalDAV network operations and corpus-wide filter/heuristic/similarity scans
could legitimately run for much longer than ordinary database requests and
had no reserved concurrency class. A compromised paired device could also use
slow ordinary bodies to fill the shared authenticated reader pool. There was
no per-device fairness or separately reserved device-administration pool. The
exact source accounting and timeout values are retained in
`adversarial/p11/request-admission-results.txt`.

### 3.2 Impact and score

- **Primary family:** `denial_of_service`.
- **Impact:** **high**. Exploitation requires a valid ReadWrite credential,
  but it can deny all remote mail access and, unusually, deny the documented
  mechanism for removing that credential. The two-hour worker timeout makes
  recovery materially worse than a transient request spike. It does not grant
  new data authority or survive server/operator intervention.
- **Unintended behaviors:** one: unbounded waiting/long work consumes the same
  finite admission permits as short control-plane operations.

### 3.3 Remediation

Duplicate explicit synchronizations now use `try_lock` and immediately return
`503` instead of forming a queue. IMAP mutations that start workers, every
CalDAV operation, and corpus-wide filter/heuristic/similarity/storage work now
share a separate four-permit fail-fast budget. Thus at most four global request
permits are retained by this work class. Ordinary remote devices are further
limited to eight in-flight requests, four body readers and 64 MiB of resident
request bodies. Device administration has a distinct four-request,
four-reader, 4 KiB pool, with no Admin credential allowed more than two slots;
one compromised device therefore cannot crowd a second Admin's revocation out.
Cheap `imap/state`,
`imap/mailbox_states`, event polling and `devices/revoke` are deliberately
outside that class.

## 4. P11-C — public pairing bodies consume authenticated body admission

### 4.1 Root cause

`POST /v1/pairing/redeem` is intentionally unauthenticated. Before Pass 11 it
also entered the same 16-reader and 128 MiB body-admission pools used after a
device credential had been authenticated. Sixteen public requests with valid
pairing headers and incomplete bodies could hold all reader permits for the
30-second body deadline. Every authenticated RPC body—including Admin device
revocation—then failed with `503`. Renewing the small request set maintained
the denial without possessing or guessing a pairing code.

The 1 KiB per-pairing size cap bounded memory but did not protect availability
of the authenticated class. Reverse-proxy buffering can reduce exploitability
for a particular configuration, but Lizard's own authorization boundary
cannot depend on that optional behavior.

### 4.2 Impact and score

- **Primary family:** `denial_of_service`.
- **Impact:** **high**. The route is reachable before authentication and only
  16 slow bodies deny the complete authenticated API, including revocation.
  Header/body deadlines and the reverse proxy bound each attempt, so it is not
  a permanent failure and does not disclose mail or credentials.
- **Unintended behaviors:** one: the public pairing admission class shares all
  authenticated body-reader capacity.

### 4.3 Remediation

Pairing redemption now has an independent eight-request, eight-reader, 8 KiB
resident body pool and no longer consumes the 64 authenticated request
permits, 16 authenticated body readers or 128 MiB authenticated body budget.
Saturating pairing therefore fails further pairing attempts without crowding
out a paired device. Connection/header admission remains globally bounded and
is expected to be protected by the documented public reverse proxy before the
route is known.

## 5. Negative and bounded observations

- Remote clients reject plaintext HTTP, URL credentials, query strings,
  fragments and redirects. Normal RPCs use the native TLS verifier and keep
  the 256-bit token in the OS credential store.
- The server does not trust `Forwarded`, `X-Forwarded-*`, client-certificate or
  proxy identity headers. Every ordinary route is authorized from the Lizard
  bearer token and the complete five-class RPC matrix remains green.
- Pairing invitations contain 64 random bits, expire after 15 minutes and are
  consumed in an immediate database transaction. The persistent credential is
  generated independently with 256 random bits and only its hash is stored.
- Remote browser OAuth is Admin-only, binds an attempt to the initiating
  device token, uses PKCE/state, permits only built-in provider endpoints, and
  completes through an exact local callback host/path/state check.
- Remote image retrieval happens on the frontend under the existing public-IP
  and consent policy; the remote backend is not an attacker-selected HTTP
  request deputy for message images.
- P10-A (an Admin redirecting a stored mail credential by editing an account
  endpoint) remains a previously indexed finding, not new Pass-11 yield.
- The ordinary HTTP client has a connect timeout but no blanket total RPC
  timeout. That is retained as an availability tradeoff rather than a finding:
  isolated synchronization is explicitly allowed to run much longer than
  ordinary UI operations, and a malicious authenticated backend already owns
  the returned mailbox state. Per-operation cancellation/deadlines would still
  improve client recovery ergonomics.

## 6. Validation

The remediation was checked with:

- `cargo check --locked -p lizard-mail-backend --tests`;
- the focused server suite: **12 passed, 0 failed**;
- the complete live HTTP integration target: **9 passed, 0 failed**;
- a real `systemd-socket-activate` launch and unauthenticated `401` response;
- the retained loopback rebind probe; and
- `git diff --check` plus the independent yield-index validator.

The build used the repository's pinned Rust 1.100 toolchain in a clean
container because the host workspace did not provide Cargo directly.
