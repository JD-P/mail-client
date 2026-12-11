# Pass 10 — credential scoping and reader control-character coverage

- **Date:** 2026-12-11.
- **Subject:** clean `main` commit
  `8ef81a49e6cd12185f526a42a49e049f3048e8407` before Pass-10 artifacts.
  Exact baseline hashes are retained in `adversarial/p10/reviewed-state.txt`.
- **Focus:** backdoors, data-loss or unintended-deletion bugs, and behavior
  with a security impact the user would not expect, in the command-line mail
  client and the backend paths it drives.
- **Method:** source review of the TUI and backend; the complete TUI test
  crate and the backend library suite, with both retained failing guard tests;
  two temporary integration probes retained as `adversarial/p10/*.rs` plus
  their passing output; a diff of the vendored `async-imap` tree against its
  declared upstream commit; and review of argument parsing, profile
  permissions and credential storage.
- **Disposition:** **P10-A and P10-B are confirmed at the reviewed commit and
  are not remediated here.** Product source was not modified.

## 1. Executive summary

| # | Finding or observation | Disposition | Class |
|---|---|---|---|
| **P10-A** | Editing an account's IMAP endpoint, or a calendar account's CalDAV origin, preserves and reuses the stored credential. Scheduled or newly triggered synchronization then presents the old password/token to the new server. | **Confirmed and scored.** | **medium information disclosure** |
| **P10-B** | The reader's HTML renderer and wire validator neutralize terminal controls, U+202A–E and U+2066–2069, but preserve other Unicode bidi/invisible controls (U+061C, U+200B–200F, U+2060–2065, U+FEFF) that the client-wide `safe_text` sanitizer replaces on every other surface. | **Confirmed and scored.** | **low integrity violation** |

A third observation (account removal destroys Lizard-managed software OpenPGP
private keys, with no secret-key export in the TUI) and two retained failing
guard tests are recorded in section 4 without adding yield points.

## 2. P10-A — endpoint edits reuse the stored credential without rebinding

### 2.1 Root cause

Credentials are stored out of band and referenced from account rows by an
opaque managed reference. Both account-update paths treat the endpoint fields
and the credential reference as independent caller-supplied data:

- `crates/mail-backend/src/backend.rs::Accounts::update` persists `name`,
  `settings_json` and `credential_ref` as given. It validates the new IMAP
  settings but never compares the previous host/username with the new one, and
  never invalidates or re-binds the credential when they differ.
- `crates/mail-tui/src/app.rs::save_account` preserves
  `editor.credential_ref` from the existing account and only requires a new
  secret when the account is new, has no reference, or the authentication
  *method* changed (for example password to OAuth). A host, port or username
  edit is not such a change.
- `finish_account_save` immediately enqueues synchronization, so the stored
  secret is presented to the new endpoint in the same interaction.
- `crates/mail-backend/src/caldav.rs::CalendarAccounts::update` is the same
  shape for CalDAV `base_url`/`username`. It clears cached collection URLs when
  the identity changes but keeps the caller-supplied credential reference,
  which the next discovery or synchronization resolves and sends to the new
  origin.

The GUI account editor (`crates/mail-gui/src/lib.rs`) applies the same rule, so
this is a shared frontend policy rather than a TUI-only omission.

### 2.2 Demonstrated impact

The retained probe (`adversarial/p10/credential-scope-probe.rs`, output in
`credential-scope-probe-results.txt`) exercises the real backend API:

- It stores `original-imap-password`, attaches it to an account at
  `imap.provider.example`, then updates the account to
  `collector.attacker.example` while passing the existing reference exactly as
  the TUI does. The reference is unchanged and `credentials().resolve()`
  still returns the stored `Password`; the next `sync_once` would send it to
  the collector.
- It repeats the same construction for a CalDAV account, changing
  `https://calendar.provider.example/dav/` to
  `https://collector.attacker.example/dav/`; the stored calendar password
  still resolves.

Pass 7 established that the HTTP surface never serializes credential values or
private-key material; account configuration requires the `Admin` device class.
P10-A adds an extraction primitive to that class: an Admin device (or a local
process able to drive the same update) can redirect an existing secret to a
server it controls, after which the user's provider password is captured
out of band. The same change is a local-user trap: editing only the server
field while the password field is blank silently reuses the old secret.

### 2.3 Impact, score and limitations

- **Primary family:** `information_disclosure`.
- **Secondary family:** `authority_bypass`.
- **Impact:** **medium**. The actor must already hold account-configuration
  authority (local UI or paired `Admin` device), which narrows reach. The
  exposure is the reusable provider secret rather than the mailbox projection
  the HTTP API already grants, so an attacker can retain out-of-band access
  after device revocation, and users commonly reuse such passwords. Managed
  OAuth tokens are audience-bound by the provider, which limits that variant to
  replay against the provider.
- **Unintended behaviors:** one: an endpoint identity change does not
  invalidate or re-bind the credential that was entered for the previous
  endpoint.
- **Fix:** none in this pass. A correct remediation compares the resolved
  endpoint identity (host, port, security, username) on update and either
  requires the secret again, refuses the update until a new credential is
  supplied, or records an explicit "move credential to this server" consent.
  The same rule belongs in the CalDAV update path.

## 3. P10-B — reader body preserves directional marks the rest of the UI drops

### 3.1 Root cause

Pass 1 (P1-B) established that attacker-controlled presentation paths must
pass through one bidi/control sanitizer before reaching the terminal. The
queue, raw-message view, headers and status bar use
`crates/mail-tui/src/ui.rs::safe_text`, which replaces C0/C1 controls,
U+061C, U+200B–U+200F, U+202A–U+202E, U+2060–U+2069 and U+FEFF.

The reader body takes a different path. HTML is rendered by the core in
`crates/mail-tui/src/render.rs::sanitize_text`, then validated by
`crates/mail-tui/src/isolation.rs::validate_display_text` /
`is_forbidden_display_character`. Both cover C0/C1 controls, U+202A–E and
U+2066–69, but not U+061C, U+200B–U+200F, U+2060–U+2065 or U+FEFF. The
reader then inserts the returned page lines verbatim
(`ui.rs::annotated_rendered_message_lines` clones `page.lines`), so those
characters reach Crossterm and the terminal.

### 3.2 Demonstrated impact

The retained probe (`adversarial/p10/reader-bidi-probe.rs`, output in
`reader-bidi-probe-results.txt`) renders attacker HTML through the same public
`HtmlRenderer` used by the worker:

- `safe.example\u{200F}/evil.example` and `safe.example\u{200E}/evil.example`
  produce output that still contains U+200F and U+200E.
- The control case `a\u{202E}b` is neutralized, confirming the intended
  override handling.

On terminals that implement the Unicode Bidi Algorithm, a directional mark is
a strong character that can reorder adjacent neutral characters such as `.`,
`/` and `@`. The result is residual presentation spoofing of message text and
address-like runs in the reader, the same class P1-B scored on the queue, even
though explicit overrides and terminal escape sequences remain neutralized.
No terminal command execution is demonstrated or claimed.

### 3.3 Impact, score and limitations

- **Primary family:** `integrity_violation`.
- **Impact:** **low**. Display influence only; the strongest override controls
  are already inert, and terminals without bidi support are unaffected. The
  inconsistency matters because the product policy is to neutralize these
  marks on every other attacker-facing surface.
- **Unintended behaviors:** one: the reader's body-rendering boundary accepts
  directional marks that the client-wide sanitizer removes.
- **Fix:** none in this pass. The minimal remediation is to replace the
  reader's smaller forbidden set with the same predicate `safe_text` uses (or
  to render worker page lines through `safe_text`), keeping the isolated
  worker's own pre-render treatment as defense in depth.

## 4. Retained observations without yield points

### 4.1 Account removal destroys managed private-key material

`Accounts::remove_inner` collects every managed reference attached to an
account, including `openpgp_secret_key_providers.credential_ref`, and queues it
for deletion; the probe confirms that `credentials().resolve()` fails after
removal. For a software OpenPGP provider this deletes the user's private key,
and the TUI has no secret-key export operation. The confirmation screen does
warn that "Lizard-managed credentials" are removed, and profile backups include
the fallback credential directory, so this is retained as a data-preservation
hardening observation: the warning should name key material explicitly and
offer export before deletion.

### 4.2 Retained failing guard tests

- `lizard-mail-backend` library:
  `openpgp::tests::version_thirty_five_backfills_the_verification_key_index`
  fails because it asserts schema version 36 while the current migration chain
  ends at 37. The backfill itself is exercised; the final-version constant is
  stale.
- `lizard-mail-tui` integration: `app_smoke::reader_tabs_through_browser_links_but_never_in_restricted_view`
  clears heuristic findings but does not account for the independent
  `dkim_blocks_opening()` gate, so link selection is `None` for an unsigned
  complete message. The expectations predate the current DKIM opening policy.

Neither failure produced a product finding in this pass; both reduce the
confidence that the two suites currently mean what their names imply.

### 4.3 Negative results

- The spam-retention candidate query was probed as a negative control: only
  the message classified as spam was returned; ordinary mail was not
  eligible.
- A diff of `vendor/async-imap` against upstream commit
  `31fde98fceb5b9bde726807419992f8d84b1f193`
  (`adversarial/p10/async-imap-upstream-diff.txt`) contains the documented
  local hardening and no hidden destination, process exec, file access or
  obfuscated payload.
- Profile directories are created mode `0700`, fallback credential files and
  keys mode `0600`, and the TUI argument parser exposes only the documented
  `--profile`, `--backend` and backend administration commands.
- The backend's `messages/list` spam scope, folder-deletion dispositions,
  IMAP mutation preconditions, SMTP outbox state machine and CVE corpus paths
  reviewed in this pass did not yield a new data-loss or deletion defect.

## 5. Validation

- `cargo test --locked -p lizard-mail-tui --lib` — **passed** (46 tests).
- `cargo test --locked -p lizard-mail-tui` — library and keyboard targets
  passed; `tests/app_smoke.rs` 20/21, with the stale link-gate expectation
  above.
- `cargo test --locked -p lizard-mail-backend --lib` — 118/119, with the stale
  schema-version assertion above (612 s).
- Temporary probe `cargo test --locked -p lizard-mail-backend --test zz_p10_probe`
  — **4 passed** (credential scope IMAP, credential scope CalDAV, removal
  destruction, spam-scope negative control).
- Temporary probe `cargo test --locked -p lizard-mail-tui --test zz_p10_bidi_probe`
  — **1 passed**.
- `python3 adversarial/yield-index/validate_index.py` — **passed**: 10
  searches, 11 segments, 15 findings, 762.0 adjusted points.

Pass-10 resource accounting (harness session `ses_d9c544472ffeM8X9buotMMoi7L`
counters frozen when the index records were written): 357,539 input tokens,
35,307 output tokens, 53,786 reasoning tokens, 54,351,168 cache-read tokens,
0 cache-write tokens — 446,632 billed tokens; harness-recorded session cost
**$1.039125** (rate recomputation $0.237869). The harness exposes only session
totals, so the per-finding split is an estimate by the fraction of active wall
time elapsed at first confirmation: P10-A about 418,000 tokens / $0.973, and
P10-B marginally about 5,200 tokens / $0.012. The whole-search totals are the
authoritative record.

Coverage limits: the backend integration targets that require live
Dovecot/native runners were not re-run for this pass, and no Gecko conformance
run was needed because no renderer input or fixture behavior was changed. The
reviewed worktree keeps three pre-existing untracked artifacts
(`lizard-wait-traces.tar.gz`, `profile.json.gz`, `reader-trace.log`) that were
present before Pass 10 began.
