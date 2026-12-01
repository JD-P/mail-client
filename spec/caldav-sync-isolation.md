# CalDAV synchronization isolation

Status: protocol hardening and end-to-end GUI coverage implemented; disposable
Linux worker pending. Until that worker exists, CalDAV is not described as
having the same compromise boundary as managed IMAP.

## Current boundary

The CalDAV engine accepts only absolute HTTPS account endpoints. Redirects,
discovered principals, calendar homes, collection hrefs, event hrefs, and
`Location` headers must remain on the configured origin before a credential is
attached. XML, individual iCalendar resources, aggregate event data, resource
counts, XML nodes, request time, and error bodies all have independent hard
ceilings. Public trust roots remain enabled by default; private deployments
can add DER trust anchors or explicitly use only those anchors. There is no
"accept invalid certificate" mode.

The GUI integration suite drives discovery and full synchronization through a
real certificate-validating HTTPS server and an OAuth bearer-token mock. A
hostile fixture advertises an over-budget XML response and proves that it is
rejected before calendar state reaches the GUI. These tests characterize the
protocol boundary, but resource bounds are defense in depth rather than
process isolation.

## Disposable-worker target

The managed CalDAV API should launch one fresh `lizard-mail-caldav-worker` for
each discovery, sync, create, update, or delete operation. Its supervisor must
retain the credential store, frontend event stream, Tantivy writer, retry
policy, and process lifecycle. As with IMAP, the request and response need a
versioned, length-prefixed protocol, fixed wall/CPU/address-space/file limits,
cleared environment, bounded stderr, and zeroized credential copies.

Before launch the parent must resolve the configured hostname, bind every
server-controlled URL to the configured origin, and pass only the resolved
addresses and the configured TLS server name. The worker may connect only to
those addresses on the configured HTTPS port; redirects and hrefs must still
be revalidated in the child. This matters because a port-only Landlock rule is
not an address allowlist and DNS rebinding must not widen worker authority.

The Linux sandbox should reuse the IMAP worker's fail-closed guarantees:

- Landlock ABI 6 filesystem, TCP-connect, signal, and abstract-Unix-socket
  restrictions;
- `no_new_privs`, `PR_SET_DUMPABLE=0`, resource limits, and the x86-64 seccomp
  filter including its x32 guard;
- read/write access only to the Turso database and calendar-related durable
  state, with no credential-tree or search-index access;
- IPv4/IPv6 stream sockets only, with no UDP, listener, raw, packet, Unix, or
  socket-pair authority; and
- fail-closed behavior on unsupported kernels, with an explicit in-process
  escape hatch only for embedders making that security decision themselves.

The worker must publish durable change events through the parent's existing
change cursor after exit. Crashes, malformed worker output, limit violations,
and timeouts must leave already-cached mail and calendars usable and report a
retryable account error without silently falling back in process.

## Required isolation tests

The worker implementation is not complete until tests prove:

- credential files, unrelated profile paths, outside paths, execution, UDP,
  and unlisted ports are denied while bounded calendar database writes work;
- hostile XML/iCalendar that panics, exhausts a limit, hangs, or kills the
  child cannot terminate or wedge the GUI/backend parent;
- redirects, absolute hrefs, DNS changes, and `Location` responses cannot
  escape the account origin or resolved-address set;
- credentials never appear in arguments, environment, logs, or error text;
- cancellation before and after a remote mutation has explicit recovery
  semantics; and
- the existing HTTPS/OAuth GUI workflows pass through the worker rather than
  a test-only in-process transport.
