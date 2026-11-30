# Lizard terminal client implementation status

This document tracks implementation of the product contract in
[`tui-workflows.md`](tui-workflows.md). A screen in the product specification is
not implemented merely because it is described there.

## Implemented

- Durable conversation work states: active, waiting, snoozed, and done.
- Action and FYI retain completed conversations beneath a visible Done divider.
  Active conversations sort first and newest-first; Done conversations form a
  second newest-first tier. Reader completion advances through active work and
  `u` reopens a selected completed conversation.
- Independent per-message read state and per-conversation work state.
- Relationship policy with Action/FYI routing and obligation permission.
- Warm — Action, Warm — FYI, Cold — Review, Spam — Quarantine, Waiting,
  Snoozed, and Done backend projections.
- Make Actionable Once for a Cold conversation without creating a contact. Its
  authorization is local-only and excluded from server metadata synchronization.
- New inbound mail reactivates Done and Waiting conversations.
- First-account contact suggestions, limited to twenty candidates from the
  previous six months of inbound and outbound correspondence, with durable
  accept/dismiss decisions.
- First-run IMAP account connection with TLS/STARTTLS, password/app-password or
  access-token credentials, masked and zeroized secret entry, secure credential
  storage, asynchronous isolated header-first synchronization, and default
  background hydration into a verified full local mirror.
- Automatic header synchronization for configured IMAP accounts at startup and
  every five minutes, serialized through a bounded queue of disposable isolated
  workers, with manual synchronization available from the Accounts screen.
- Full-copy hydration selects the newest eligible message first and exposes a
  durable completed/total counter in the footer while download, verification,
  parsing, and publication continue in the background.
- Account management for adding, editing, synchronizing on demand, diagnosing,
  and removing IMAP accounts. Removal has an intrusive confirmation and uses
  the backend's durable credential-cleanup path.
- A default platform profile directory, with explicit `--profile` and legacy
  positional overrides for portable and recovery profiles.
- Suggested-contact editing for contact-owned name, relationship kind, and
  Action/FYI placement.
- Existing contacts can be edited from the Contacts list: contact-owned name,
  multiple addresses, relationship kind, Action/FYI obligation permission,
  notifications, and remote-content policy are all persisted through the
  backend relationship model.
- Terminal queue navigation, conversation reader, Contacts list, contextual
  help, Done, Waiting, one-day Snooze, and Make Actionable Once.
- Local Gmail-style search with mixed-result identity cues: Warm rows remain
  red, Cold rows blue, and Spam rows amber instead of inheriting one search
  palette.
- Symmetric one-conversation Action/FYI correction, with manual choices taking
  precedence over learned routing.
- Exact-sender similar-mail FYI rules backed by the Tantivy lexical index. The
  terminal client presents a read-only ranked preview and affected counts,
  supports stricter/broader adjustment, and requires explicit confirmation
  before persisting and replaying the rule.
- Address-first unknown identity presentation using “claims to be”.
- Complete, hard-wrapped Cold sender addresses with no identity truncation;
  conversation rows use the newest actual From mailbox rather than an
  arbitrary To/Cc/Reply-To participant.
- Intrusive ambiguous-From, invisible-identity, confusable-domain, and embedded
  popular-domain evidence backed by the offline Tranco Top 10K snapshot.
- Passing, From-aligned DKIM selection; trusted delivery-time authentication
  and OpenPGP identity evidence remain visibly distinct.
- Intrusive security interruptions which replace the ordinary reader and allow
  only an explicit restricted-view override where the finding permits it;
  explanations remain visible after that override.
- Warm red, Cold blue, and Spam amber workflow palettes.
- Bounded terminal rendering of the supported HTML-mail subset. In the Linux
  x86-64 CLI this runs in a disposable Landlock/seccomp worker; worker or
  sandbox failure falls back to the stored plain-text part without parsing HTML
  in the client process.
- Trusted keyboard link navigation in the reader: Tab and Shift-Tab traverse
  parsed absolute HTTP(S) destinations, Enter delegates the selected canonical
  destination to the platform default browser, and interstitial/restricted
  message views expose no openable links.
- A hierarchical-ready folder browser with message-level folder results,
  reader-to-folder-to-folder-list Escape navigation, and six durable global
  folder shortcuts on 5, 6, 7, 8, 9, and 0. Binding is the reversible `b` then
  digit operation and replaces the old slot without confirmation.
- Local and remote folder creation, rename, and deletion from the terminal.
  Remote mutations run in the disposable isolated IMAP worker; deletion
  requires typing the exact folder name before it can reach the server.
- Cross-client IMAP keyword synchronization for Done, Waiting, Snooze, Mute,
  Priority, and manual known-sender Action/FYI overrides. State is imported
  before local defaults are published, changes use the durable conflict-aware
  mutation outbox, and new untagged replies reactivate completed threads.
  Accounts without permanent custom-keyword support quietly retain this state
  locally and show the neutral account detail “Organization: This device only.”
  Remote keywords cannot establish contact trust, Warm/Cold/Spam status, or
  Actionable Once permission.
- Message filing is available from queues, search/folder results, and the
  reader. Local destinations are applied immediately; remote destinations and
  Trash use the durable UIDVALIDITY-anchored IMAP mutation outbox and schedule
  the account's isolated synchronization worker. Workflow projections exclude
  messages already in, or pending a move to, the server's advertised
  `\Trash` mailbox so deleted mail cannot reappear while offline work drains.
- Cold triage can create a sender contact with an explicit relationship policy
  or report the selected message as malicious. Reporting and Spam rescue write
  explicit user classifications and train the local Bayesian model; Rescue
  returns known senders to Warm and unknown senders to Cold without allowing
  server metadata to establish trust.
- Spam exposes a scrollable explanation of the user's override, trusted
  provider evidence, local Bayesian verdict, model version, and influential
  terms. Messages can be rescued or moved to Trash without opening their body.
- Contacts can be created directly as well as accepted through onboarding.
- The reader exposes a bounded attachment inspector with declared/detected MIME
  types, decode state, targeted security findings, safe create-new export, and
  an executable-attachment export block. Exact RFC 5322 source can be inspected
  as terminal-inert, URL-defanged text and exported without alteration or
  overwrite; oversized source views are visibly truncated while export remains
  lossless.
- New-message, Reply, Reply All, and Forward composition are wired. New mail can
  choose its sending account, edit To/Cc/Bcc, manage durable bounded
  attachments, save explicitly or on exit, and must pass through an envelope
  recipient/attachment review before entering the SMTP outbox. Forwarding uses
  the backend's protected fresh-thread `message/rfc822` construction.
- CalDAV account add/edit/remove, credential storage, authenticated discovery,
  calendar browsing, non-blocking synchronization, and cached event browsing
  are wired. A reader message can become an explicitly edited event proposal;
  no event is published until the user supplies its times, chooses a writable
  calendar, and saves it. After creation, the client explicitly asks whether
  the source conversation should now be marked Done.

## Partially implemented

- Automatic onboarding currently begins only for the first configured account
  when the profile has no contacts. Per-new-account launch, Skip, rerun, and a
  final onboarding review remain to be wired into the terminal client.
- Suggested-contact editing exposes the highest-value relationship controls;
  notification and remote-content policy remain at defaults during onboarding
  but can be changed immediately from the ordinary Contacts editor.
- Snooze currently offers a one-day shortcut; a date/time picker is pending.
- The reader exposes the core work-state actions plus Reply, Reply All, Forward,
  attachment/source inspection, calendar-event proposal, physical folder
  movement, Trash, sender-contact creation, and malicious-mail reporting.
  Profile navigation remains backed elsewhere but is not wired into this
  terminal surface.
- Folder creation, rename, deletion, browsing, and shortcuts are wired. IMAP
  subscription management and a dedicated hierarchy picker remain pending.

## Not yet wired into the terminal client

- User-created tag synchronization through private IMAP keywords. Portable
  workflow fields are implemented; the general tag CRUD model and terminal
  tag-management screen remain pending.
- JMAP account transport. It is specified as deferred work and is not part of
  the current implementation phase.
- Sender grouping and priority variants of Warm — Action.
- Spam Empty Spam, irreversible delete-now, and retention display. Recoverable
  Trash, Rescue, malicious classification, and explanation are wired.
- Dedicated Drafts, Outbox, and Sent screens. Composition, explicit draft save,
  send review, SMTP queueing, retry status, and Sent reconciliation are wired.
- Existing-event detail/update/delete screens. Account management, discovery,
  collection sync, cached event lists, and mail-derived event creation are
  wired.
- Contact address history, OpenPGP key binding, contact import/export, and merge.
- Filter/heuristic editors and rules overview. Similar-mail rule creation and
  preview are wired; listing, disabling, and deleting those rules still need a
  management screen.
- Saved views and tags.
- Encryption/key, storage/offline, appearance, and keybinding screens.
