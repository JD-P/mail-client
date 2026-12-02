# CalDAV synchronization isolation

Status: protocol hardening, disposable Linux worker, backend isolation tests,
and GUI/TUI end-to-end coverage implemented. Unsupported kernels and
non-Linux platforms fail closed; embedders must explicitly select the named
in-process escape hatch if they accept a weaker boundary.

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
mock. On a capable Linux kernel those operations cross the disposable worker.
On a kernel without the required Landlock ABI, the suites first prove that the
worker failed closed; only the GUI's feature-gated harness then uses the
explicit in-process adapter to retain protocol-UI coverage. A hostile fixture
advertises an over-budget XML response and proves that it is rejected before
calendar state reaches the GUI.

## Disposable-worker boundary

The managed CalDAV API launches one fresh `lizard-mail-caldav-worker` for
each discovery, sync, create, update, or delete operation. Its supervisor must
retain the credential store, frontend event stream, Tantivy writer, retry
policy, and process lifecycle. As with IMAP, the request and response need a
versioned, length-prefixed protocol, fixed wall/CPU/address-space/file limits,
cleared environment, bounded stderr, and zeroized credential copies.

Before launch the parent resolves the configured hostname, binds every
server-controlled URL to the configured origin, and passes only the resolved
addresses and the configured TLS server name. The worker's HTTP client uses
only those addresses on the configured HTTPS port; redirects and hrefs are
revalidated in the child. This prevents DNS rebinding during ordinary
execution without pretending that Landlock's port rule is an IP allowlist.

The Linux sandbox reuses the IMAP worker's fail-closed guarantees:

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

The worker must publish durable change events through the parent's existing
change cursor after exit. Crashes, malformed worker output, limit violations,
and timeouts must leave already-cached mail and calendars usable and report a
retryable account error without silently falling back in process.

Landlock can restrict TCP destination ports but not destination addresses.
Fully compromised worker code would therefore retain outbound TCP authority
to other addresses on that one CalDAV port even though the ordinary HTTP stack
is address-pinned. Filesystem policy likewise cannot grant table-level rights
inside the shared Turso files. The boundary contains arbitrary filesystem,
execution, signal, IPC, socket-family, and cross-port authority; database
state returned by the child is bounded and checked, but remains recoverable
state rather than a trusted security oracle.

## Isolation tests

The automated suite proves:

- credential files, unrelated profile paths, outside paths, execution, UDP,
  and unlisted ports are denied while bounded calendar database writes work;
- the x86-64 seccomp filter kills x32 syscall numbers, denies forked
  descendants while preserving ordinary worker threads, and applies its
  native denylist, while crashes, malformed frames, and wall-clock overruns
  remain ordinary bounded parent errors;
- certificate-validated HTTPS discovery and synchronization work with the
  credential supplied only in the bounded stdin frame;
- redirects and absolute hrefs cannot escape the configured origin, while
  DNS is resolved in the supervisor and pinned in the child; and
- the GUI and TUI use the managed worker API rather than separate network
  implementations.

Mutation infrastructure failures are deliberately reported as an unknown
outcome and direct the caller to synchronize before retrying. A create request
receives a stable UID in the supervisor so a possibly committed event can be
identified after recovery. Further parser fuzzing remains useful defense in
depth, but it is no longer the process-compromise boundary.
