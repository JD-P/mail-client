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

The initial desktop slice includes workflow and folder navigation, Gmail-like
search, exact-sender People views, mail tasks, persistent reader tabs, security
interstitials, reply-draft creation, and Action/FYI/Done/Waiting/Snooze state
changes.
