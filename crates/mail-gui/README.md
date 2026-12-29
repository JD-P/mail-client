# Parr Mail GUI

Application-owned email addresses use bundled Atkinson Hyperlegible Mono.
The Add sender to Contacts review shows up to five closest saved contact
addresses and five distinct addresses currently in the Blue inbox. It uses
character edit distance, preserves local-part case and ignores domain case.
Exact matches are omitted. Matches are blue, and differences are amber,
semibold and underlined. A middle dot marks a gap in the aligned comparison.
Invisible and direction-changing characters are shown as Unicode escapes.

The shared backend also warns when an unfamiliar From address is one or
two character edits from a saved address. Insertion, deletion and substitution
each cost one edit. Transposition costs two. These findings do not grant
trust or automatically classify mail as spam.

The Iced desktop client opens the same local profile as `lizard-mail-tui` and
uses the backend's Action, FYI, Cold, and Spam projections directly. Sender
HTML is rendered by a one-message disposable Parr Mail worker with no network,
filesystem, or display authority.

The macOS GUI reader uses the
[signed desktop bundle](../../packaging/README.md#macos-gui-bundle). The
bundle supplies the XPC launcher and the reader's fonts.
The [Windows GUI build](../../packaging/README.md#windows-gui) packages a
separate AppContainer renderer with its own embedded fonts.

Run it with the platform-default profile:

```sh
cargo run -p lizard-mail-gui
```

For development against an isolated profile:

```sh
cargo run -p lizard-mail-gui -- --profile /path/to/profile
```

To diagnose reader clicks or copy failures, enable the reader trace and capture
standard error:

```sh
LIZARD_MAIL_READER_TRACE=1 cargo run -p lizard-mail-gui 2>reader-trace.log
```

Open the message, click or drag over the body text, then press Ctrl+C (Cmd+C on
macOS). Filter the log with `grep -F '[lizard-reader]' reader-trace.log`. The
`startup` line distinguishes the highlighted keyboard row from the open tab.
On Linux, `window-opened` reports whether the app is using X11 or Wayland.
The window and body events show whether the reader received the click, mapped
it to a text range, and requested a clipboard write. A `render-failed` line
includes the failure stage when available. Select text and right-click **Copy**
or use Ctrl+C (Cmd+C on macOS) in either reader view. If the required DejaVu
fonts are missing, the startup alert shows the missing files and installation
instructions for your distribution. Select **Check again** after installing
the fonts. The trace omits message text, link destinations, and clipboard
contents.

The desktop client includes Action, FYI, Cold, Spam, Waiting, and Done queues,
Gmail-like search, exact-sender People views, mail tasks, and persistent
reader tabs. **Waiting** can return a conversation on a reply, at a local date
and time, or whichever comes first. Click the time field to pick a time on the
day slider or enter it as HH:MM. You can pin the conversation on return and
optionally keep it visible until then. Existing snoozes appear in the Waiting
queue.

The Blue inbox starts with sender review. **Trust Once** moves the current
conversation to Action without adding a contact. **Add Contact** opens a
review form with the From address and defaults future mail to FYI. If you see
a security warning, choose **Read restricted copy** before opening the contact
form. **Move to Done** files the conversation in Done, where you can choose
**Restore to Blue**. The **Addresses** tab groups the full Blue queue by
exact From address. Select an address to see its messages. Reply and Forward
are below the message. Blue mail displays selectable plain text. Trust Once
enables the HTML reader for that conversation. Hover over signature badges and
warnings to see the security explanations shared with the terminal client.

The reader supports previous/next navigation, inert raw-message inspection,
lossless `.eml` export, bounded attachment export, local and remote moves,
durable Trash mutations, spam reporting and rescue, portable IMAP-backed
tags, and a detailed evidence view. Hover a rendered link to see its actual
destination and any findings. Right-click it to copy the address. A link
with a finding requires a separate review before it opens in the default
browser. Opening requires a verified DKIM signature and is disabled in the
Blue inbox and in restricted messages. Blue mail lists its links immediately
below the body with copy controls. The plain text fallback also lists links
so their destinations remain accessible when rendering fails.

Attachments appear below the message body, largest first. **Export** opens
the desktop save dialog. On Linux this uses the desktop portal or Zenity.
For a Blue sender, use **Trust Once** or **Add Contact** before exporting
an attachment.

For eligible messages, **Load images and send read receipt** appears below the
reader when the message refers to remote images. The image request can tell
the sender you opened the message. Parr Mail loads raster images and image
backgrounds. External stylesheets stay blocked. A manual approval is saved for
that message. After approvals on five of the latest 30 messages from an exact
From address, Parr Mail can offer to always load images when the address belongs
to a contact whose preference is Ask. The prompt can be dismissed permanently
for that contact. Contact preferences also include Always and Block. Blue
review, spam, and security-restricted messages keep remote images blocked.

Folder management covers local folders and server mailboxes: create, rename,
typed-name deletion, IMAP subscriptions, and the six `5` through `0` shortcut
slots. Shortcut-bound folders are promoted and labelled in the sidebar.

Contact management owns trusted display identity and default Action/FYI
routing. The GUI can edit relationships, inspect address history, manage
multiple OpenPGP certificates per address, merge contacts, import/export
vCards, manage overlapping contact groups and mailing-list contacts, and
review mailing-list suggestions that require at least three distinct known
sender addresses.

Accounts can be created and edited in the GUI with mandatory TLS, password or
OAuth-token authentication, trusted delivery-authentication services, optional
SMTP submission, managed credential storage, isolated IMAP synchronization,
and visible verification progress. Existing accounts synchronize on startup
and every five minutes; manual synchronization is available from Accounts.

New messages, replies, reply-all, forwards, attachments, autosaved drafts,
pre-send review, the durable outbox, retry/cancel controls, and Sent submission
history all use the same backend pipeline as the TUI. SMTP delivery runs in the
background and retains explicit failed or ambiguous delivery states.

Organization screens cover saved-search CRUD, portable account tags, finite
filter editing, rule creation from the current search, side-effect-free preview,
retroactive replay, per-message undo, and bounded Parr Mail Rules heuristic
editing. Filter and heuristic previews include exact decision traces without
copying message plaintext into a second cache. Mail tasks can be added, edited,
completed, or deleted without changing their source messages.

The calendar area manages CalDAV accounts, discovery, synchronization,
paginated event lists, and event creation/editing/deletion. A message can seed
an event proposal, but the event is never saved until the user confirms it.
The OpenPGP area controls encrypted-search persistence and software, GnuPG, or
YubiKey secret-key providers per account; composition exposes the resulting
encryption policy before submission.

Storage and recovery screens expose profile/account usage, quotas, offline
download and retention policies, quick or full integrity audits, lossless mail
import/export, and no-clobber profile backup/restore. Appearance, density, and
shell-free external-editor settings are durable. Keyboard navigation, searchable
help, 100-message pagination, multi-selection/bulk actions, and live backend
event refresh keep the GUI usable without requiring a restart or full-list
reload after every change.

The display-server-free integration harness and its Dovecot, SMTP/OAuth, and
CalDAV fixtures are documented in [tests/README.md](tests/README.md). Managed
CalDAV discovery, synchronization, and event mutations run in a fresh
fail-closed Linux worker in both frontends; its hostile-server boundary is
specified in
[../../spec/caldav-sync-isolation.md](../../spec/caldav-sync-isolation.md).
