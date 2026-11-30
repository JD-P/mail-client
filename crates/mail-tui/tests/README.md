# Terminal-client integration tests

`dovecot_pty.rs` starts the official digest-pinned Dovecot CE image and appends
three exact RFC 5322 messages through IMAP. The backend imports and hydrates
those messages from the real server before the compiled `lizard-mail-tui`
binary is launched inside a fixed-size pseudo-terminal.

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

The test is ignored by ordinary unit runs because it requires Docker and may
need to pull the pinned server image. Run it locally with:

```sh
cargo test --locked -p lizard-mail-tui --test dovecot_pty -- \
  --ignored --nocapture --test-threads=1
```

Do not replace state-based waits with fixed sleeps. The harness waits for
meaningful rendered text and reports the complete last terminal screen if a
transition times out or the process exits unexpectedly.
