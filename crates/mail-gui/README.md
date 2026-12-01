# Lizard Mail GUI

The Iced desktop client opens the same local profile as `lizard-mail-tui` and
uses the backend's Action, FYI, Cold, and Spam projections directly. Sender
HTML is rendered by a one-message disposable Lizard worker with no network,
filesystem, or display authority.

Run it with the platform-default profile:

```sh
cargo run -p lizard-mail-gui
```

For development against an isolated profile:

```sh
cargo run -p lizard-mail-gui -- --profile /path/to/profile
```

The desktop client includes workflow and folder navigation, Gmail-like search,
exact-sender People views, mail tasks, persistent reader tabs, security
interstitials, and Action/FYI/Done/Waiting/Snooze state changes.

Accounts can be created and edited in the GUI with mandatory TLS, password or
OAuth-token authentication, trusted delivery-authentication services, optional
SMTP submission, managed credential storage, isolated IMAP synchronization,
and visible verification progress. Existing accounts synchronize on startup
and every five minutes; manual synchronization is available from Accounts.

New messages, replies, reply-all, forwards, attachments, autosaved drafts,
pre-send review, the durable outbox, retry/cancel controls, and Sent submission
history all use the same backend pipeline as the TUI. SMTP delivery runs in the
background and retains explicit failed or ambiguous delivery states.
