# Desktop-client integration tests

`gui_workflows.rs` drives the real Iced `App` and `update` loop without a
display server. The feature-gated harness executes every asynchronous
`iced::Task`, feeds outputs back into the application, and injects genuine
Iced keyboard events. It ignores only native window, clipboard, font, and
widget-focus effects. It is therefore a state/event-loop end-to-end harness,
not a screenshot or accessibility-tree test.

`native_selection.rs` closes that deliberate gap on Linux. Under a disposable
X11 server it launches the actual GUI executable, navigates with synthetic OS
key events, drags across the rendered message with native pointer events, and
reads the result back from the X11 standard clipboard. Its assertion therefore
covers window scaling, Iced layout and scrolling, Lizard's logical text/geometry
metadata, pointer hit testing, and the platform clipboard as one system. A
second fixture exceeds the renderer's DOM depth limit and verifies drag
selection and Ctrl+C in the read-only plain text fallback. Both cases also
verify that right-clicking selected text and choosing Copy writes it to the
system clipboard.

The ordinary test run exercises:

- queue switching and row navigation through literal keyboard events;
- ordinary HTML body text through the disposable renderer worker and the
  production pointer hit-test/copy path (separately from link controls);
- the security interstitial for an interactive credential form and the
  explicit restricted-reader transition;
- multi-message selection plus a durable bulk Done action;
- new-message composition, review, durable outbox enqueueing, SMTP STARTTLS,
  XOAUTH2 wire encoding, and the Sent view;
- CalDAV discovery and full synchronization through the disposable worker over
  certificate-validated HTTPS;
  and
- OAuth bearer-token presentation to the CalDAV fixture.

The ignored Linux test starts the official digest-pinned Dovecot image, appends
an exact hostile RFC 5322 message over IMAP, synchronizes it through the
fail-closed disposable IMAP worker, and verifies its full offline copy. It then
destroys the server and proves the GUI can still open the cached message and
enforce its security interstitial. On a kernel without the required Landlock
ABI, the test first verifies the worker failed closed for exactly that reason,
then retains Dovecot/offline coverage through the explicit test-only in-process
adapter. This deliberately tests recovery with the network endpoint gone, not
merely an application-level "offline" flag; production never falls back.

Run the display-server-free suite with:

```sh
cargo build --locked -p lizard-mail-backend --bin lizard-mail-caldav-worker
cargo test --locked -p lizard-mail-gui --features test-harness \
  --test gui_workflows -- --nocapture --test-threads=1
```

Run the Docker/Dovecot recovery case with:

```sh
cargo build --locked -p lizard-mail-backend --bin lizard-mail-sync-worker
cargo test --locked -p lizard-mail-gui --features test-harness \
  --test gui_workflows -- --ignored --nocapture --test-threads=1
```

Run the native selection and clipboard cases with:

```sh
xvfb-run -a -s "-screen 0 1920x1080x24" \
  cargo test --locked -p lizard-mail-gui --features test-harness \
  --test native_selection -- --ignored --nocapture --test-threads=1
```

The harness is not compiled into release packages unless the explicit
`test-harness` feature is selected. On a kernel without Landlock ABI 6, it
first proves that the production worker failed closed and then uses its
explicit in-process adapter to retain protocol/UI coverage. Test CA
certificates remain trust anchors: the production CalDAV transport never
disables hostname or certificate verification.
