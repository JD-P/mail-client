# Terminal-client integration tests

`dovecot_pty.rs` starts the official digest-pinned Dovecot CE image and appends
exact RFC 5322 messages through IMAP. The backend imports and hydrates those
messages from the real server before the compiled `lizard-mail-tui` binary is
launched inside a fixed-size pseudo-terminal.

The test sends literal terminal bytes through the PTY rather than calling
`MailApp::dispatch`. It parses the alternate screen with a VT100 state machine
and exercises:

- opening an unsigned Warm message through the restricted-reader interstitial;
- marking a Warm conversation Done;
- switching to Cold and executing a Gmail-shaped search;
- promoting a Cold sender through the contact editor with `Ctrl-S`;
- observing that promoted conversation in Warm Action;
- opening the Spam evidence screen; and
- quitting through the real Crossterm event loop.

After the process exits, the test reopens the profile and verifies the contact
and conversation state durably. It also compares every hydrated raw message
with the exact bytes appended to Dovecot.

The second PTY workflow characterizes the complete built-in security policy at
the user-visible boundary. It searches for and opens every message through
literal terminal keys, checks the ordinary reader/interstitial, opens the
Security Evidence screen, pages through it, and proves that the corresponding
finding codes are (or are not) visible. Its catalog guard requires every one
of the 39 built-in warning codes to have both a triggering fixture and a
negative control, so adding a warning without extending this matrix fails the
test. The fixtures cover four deliberately distinct classes:

- true positives that must produce an intrusive or precisely targeted warning;
- potential false positives, such as legitimate third-party SSO and SaaS
  tenant migration, whose current warnings must remain visible;
- negatives such as same-domain actions, ordinary article links, and literal
  CDN ancestry that must not acquire phishing warnings; and
- potential false negatives whose euphemistic or generic-link social
  engineering currently evades deterministic link heuristics.

The potential-error cases are characterization tests, not declarations that a
message is benign or malicious. If policy improves, update the category and
expectation deliberately. Backend finding-code checks are secondary guards;
the primary assertions are the warnings, interstitials, attachment targeting,
evidence, and ordinary message bodies rendered to the terminal user.

Raw MIME—including malformed headers, forms, deceptive links, attachments,
and ZIP files—always travels through Dovecot. DKIM and OpenPGP cases whose
cryptographic outcomes cannot be produced deterministically without live DNS
or key services seed the structured verifier result, never a heuristic
finding, and then run the production built-in evaluator. ZIP metadata is still
inspected in the disposable archive worker. On a runner without enforceable
Landlock, the archive cases assert the production fail-closed
`uninspectable_archive` result; a Landlock-capable runner additionally requires
the `executable_in_archive` positive and ordinary-archive negative.

The test is ignored by ordinary unit runs because it requires Docker and may
need to pull the pinned server image. Run it locally with:

```sh
cargo test --locked -p lizard-mail-tui --test dovecot_pty -- \
  --ignored --nocapture --test-threads=1
```

Do not replace state-based waits with fixed sleeps. The harness waits for
meaningful rendered text and reports the complete last terminal screen if a
transition times out or the process exits unexpectedly.

`caldav_worker.rs` drives the TUI calendar commands against the same private-CA
HTTPS/OAuth fixture as the desktop client. On a Landlock-capable Linux kernel
it requires discovery and synchronization to cross the disposable CalDAV
worker and renders the synchronized event. On an unsupported kernel it proves
that the worker fails closed, that the TUI reports the failure, and that no
request reaches the server; the TUI has no automatic in-process fallback.
