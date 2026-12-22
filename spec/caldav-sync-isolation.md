# CalDAV and CardDAV synchronization isolation

The managed engine requires Linux with Landlock and seccomp, macOS with
Seatbelt, or Windows with LPAC and shared WAL support. If the worker cannot
establish isolation, the operation fails closed. Only embedders can select
the explicit in-process adapter.

## Current boundary

The CalDAV engine accepts only absolute HTTPS account endpoints. Redirects,
discovered principals, calendar homes, collection hrefs, event hrefs, and
`Location` headers must remain on the configured origin before a credential is
attached. XML, individual iCalendar resources, aggregate event data, resource
counts, XML nodes, request time, and error bodies all have independent hard
ceilings. Public trust roots remain enabled by default; private deployments
can add DER trust anchors or explicitly use only those anchors. There is no
"accept invalid certificate" mode.

The GUI and TUI integration suites drive discovery and full synchronization
through a real certificate-validating HTTPS server and an OAuth bearer-token
mock. With a packaged worker on a supported system those operations cross
the disposable worker. On Linux without the required Landlock ABI, the tests
check that the worker fails closed. The GUI's feature-gated harness then
uses the explicit in-process adapter to exercise the interface. One fixture
checks that the client rejects an oversized XML response before calendar
state reaches the GUI.

## Disposable-worker boundary

The managed CalDAV and [CardDAV](carddav.md) APIs launch one fresh `lizard-mail-caldav-worker` for
each discovery, sync, create, update, or delete operation. Its supervisor must
retain the credential store, frontend event stream, Tantivy writer, retry
policy, and process lifecycle. The worker uses a versioned, length-prefixed
protocol with bounded frames, time and memory limits, a minimal environment,
suppressed production stderr, and zeroized credential copies.

CardDAV has its own account and credential references. The supervisor
resolves the account by operation type. CardDAV discovery, collection sync,
and conditional vCard writes use the same origin checks and pinned HTTPS
transport as calendars. A CardDAV job can discover and update multiple books
on one account. An accepted write is followed by a refresh of that book.

Before launch the parent resolves the configured hostname. It passes the
resolved addresses and the configured TLS server name to the worker. The
HTTP client uses only those addresses on the configured HTTPS port. The
worker checks redirects and hrefs against the configured origin.

### macOS and Windows

On macOS the child installs a deny-by-default Seatbelt policy before
opening the database or a network connection. It can access metadata on
the profile path, read and write the database and its WAL files, and make
outbound TCP connections on the configured HTTPS port. It shares the IMAP
worker's resource limits. It has no mail blob or download permissions.

Windows starts the worker in a capability-free Less Privileged AppContainer
with a separate calendar identity for each profile. The supervisor grants
profile traversal and listing, access to the executable, and read/write
access to the database and its WAL files. The worker checks its restrictions
before reading the request and verifies the profile identity before opening
the database. A single-process Job Object enforces CPU and memory limits.
Windows has no equivalent of the Unix per-file size limit.

The Windows worker has no direct network capability. A supervisor relay
connects only to the resolved account addresses and port. It accepts no DNS
routes. TLS, HTTP and calendar parsing run in the worker on both platforms.
The desktop worker uses WebPKI roots by default. Private installations must
supply additional DER trust anchors explicitly.

### Linux

The Linux sandbox reuses the IMAP worker's fail-closed guarantees.

- Landlock ABI 6 filesystem, TCP-connect, signal, and abstract-Unix-socket
  restrictions;
- `no_new_privs`, `PR_SET_DUMPABLE=0`, resource limits, and the x86-64 seccomp
  filter including its x32 guard;
- read/write access only to the shared Turso database files, with no
  credential-tree, mail-blob, download-cache, or search-index access;
- IPv4/IPv6 stream sockets only, with no UDP, listener, raw, packet, Unix, or
  socket-pair authority; and
- fail-closed behavior on unsupported kernels, with an explicit in-process
  escape hatch only for embedders making that security decision themselves.

### Limits of isolation

Landlock and Seatbelt restrict TCP destination ports here. The destination
address check on those systems runs in the worker. A compromised worker
could therefore connect to another address on that port. On all platforms
the filesystem policy grants access to the shared Turso database as a whole.
It cannot restrict access to individual tables.

After the worker exits, the parent publishes durable changes through its
existing change cursor and validates the response against database state.
Crashes, malformed worker output, limit violations and timeouts must leave
cached mail and calendars usable. The client reports a failure and never
silently retries in process.

## Isolation tests

The automated suite covers the following behavior across supported systems.

- credential files, unrelated profile paths, outside paths, execution, UDP,
  and unlisted ports are denied while bounded calendar database writes work;
- the x86-64 seccomp filter kills x32 syscall numbers, denies forked
  descendants while preserving ordinary worker threads, and applies its
  native denylist, while crashes, malformed frames, and wall-clock overruns
  remain ordinary bounded parent errors;
- certificate-validated HTTPS discovery, synchronization, event creation,
  conditional updates and deletion use a credential supplied only in the
  bounded stdin frame;
- redirects and absolute hrefs cannot escape the configured origin, while
  DNS is resolved in the supervisor and pinned in the child; and
- the GUI and TUI use the managed worker API rather than separate network
  implementations.

The native desktop jobs run a sandbox probe on the packaged executable.
Manual, scheduled and release jobs additionally exercise that executable
against a private TLS server. The desktop HTTP transport can also be tested
directly on Unix without requiring a native sandbox.

Mutation infrastructure failures are deliberately reported as an unknown
outcome and direct the caller to synchronize before retrying. A create request
receives a stable UID in the supervisor so a possibly committed event can be
identified after recovery. Further parser fuzzing remains useful defense in
depth, but it is no longer the process-compromise boundary.
