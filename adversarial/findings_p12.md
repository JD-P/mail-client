# Pass 12 — JMAP synchronization and submission

- **Date:** 2026-12-14.
- **Subject:** clean `main` commit
  `11864d500f3a863fc406aa205dda6aadb4703a23`. Exact baseline hashes are
  retained in `adversarial/p12/reviewed-state.txt`.
- **Focus:** JMAP discovery, origin and DNS binding, isolated HTTP workers,
  session/method/transfer budgets, mailbox and message projection, trust and
  spam composition, initial/incremental deletion, portable state, hydration,
  JMAP submission and protocol switching.
- **Method:** end-to-end source tracing from configured origin and stored
  credential through the parent transport, native worker boundary, bounded
  JMAP decoder and common message policy; source-contract/SQLite composition
  probe; existing backend unit suite.
- **Disposition:** **P12-A was confirmed and remediated after review.** One
  platform-specific containment observation is retained without yield points.

## 1. Executive summary

| # | Finding | Disposition | Class |
|---|---|---|---|
| **P12-A** | JMAP's standard `junk` mailbox role is stored but omitted from provider-spam evidence, so junk can be presented as Cold or Warm. | **Confirmed, remediated.** | **medium integrity violation** |

The JMAP path otherwise has a strong default boundary: it requires HTTPS,
rejects cross-origin session endpoints and redirects, pins DNS in the parent,
bounds every worker frame and response class, refuses portable keywords as a
source of local trust, and treats ambiguous submission as ambiguous rather
than retrying a possibly successful send.

## 2. P12-A — the standard JMAP Junk role is lost at the spam-policy bridge

### 2.1 Root cause and proof

`project_mailboxes` persists every JMAP mailbox's standard `role` in
`jmap_mailboxes`. `project_memberships` then calls the existing common
`refresh_provider_spam_evidence_in_transaction` function for each changed
placement.

That common function checks only:

- `imap_mailbox_state.attributes_json` for the IMAP `\Junk` special-use
  attribute;
- the message flags for `$Junk`; and
- the message flags for `$NotJunk`.

It never reads `jmap_mailboxes.role`. The JMAP protocol uses the mailbox role
as the standard representation of a Junk mailbox; `$junk` is an independent,
optional keyword and need not be present. Consequently, a message whose only
provider assertion is membership in `role: "junk"` receives no provider-spam
evidence.

The retained `adversarial/p12/jmap-policy-probe.py` reads the exact reviewed
commit with `git show`, checks those source contracts, and composes the same
database dimensions. It therefore remains a working reproducer after the live
tree is fixed. Its result is:

```text
stored JMAP mailbox role: junk
portable JMAP keywords: []
provider spam evidence rows: 0
result for a saved sender: warm
```

This is not merely a label mismatch. The common Spam predicate controls the
spam workflow and attachment/export restrictions. If the visible From address
is already a contact, the message can inherit Warm presentation despite the
configured provider having classified it as junk.

### 2.2 Impact and score

- **Primary family:** `integrity_violation`.
- **Impact:** **medium**. The defect suppresses authenticated provider spam
  evidence and can move a message across the Spam-to-Warm policy boundary,
  changing presentation and downstream interaction gates. It does not by
  itself forge a sender signature, execute content or bypass the user's
  explicit spam/not-spam override. The sender also needs either an existing
  saved address or a message convincing enough to matter once Cold.
- **Unintended behaviors:** one: the JMAP transport adapter fails to translate
  the standard Junk role into the common provider-evidence model.

### 2.3 Required remediation

Give JMAP Junk placement an explicit, schema-supported evidence source (for
example `jmap_junk_mailbox`) and teach the common evidence refresh to consult
the JMAP role when the placement has `uid_validity = 0`. The mailbox projection
must also refresh every affected message when a mailbox gains, loses or
changes the `junk` role; mailbox role changes do not necessarily appear in
`Email/changes`.

A regression should cover all of the following:

1. `role=junk` with no `$junk` keyword is Spam;
2. moving the same Email out of Junk removes that evidence;
3. changing only the mailbox role refreshes existing memberships;
4. `$notjunk` keeps the existing provider-evidence precedence; and
5. an explicit user classification continues to win.

### 2.4 Remediation

Schema version 38 adds the explicit `jmap_junk_mailbox` evidence source and
backfills evidence for already projected messages. New and changed JMAP mail
now evaluates every current mailbox placement rather than an arbitrarily
ordered first placement. Mailbox projection also reclassifies existing mail
when the standard role is added, removed, or disappears with a deleted
mailbox. `$NotJunk` retains the existing conflicting-evidence precedence and
an explicit user correction still wins.

## 3. Unscored observations

### 3.1 macOS JMAP egress is constrained by port, not resolved address

The parent resolves and validates the configured origin. Linux supplies a
parent-connected socket and Windows brokers connections only to the pinned
address set. The macOS Seatbelt profile instead permits outbound TCP to
`*:<configured-port>` and lets the worker connect. If the isolated HTTP worker
were compromised while holding a Basic or Bearer credential, it could connect
to an unrelated host using the same port—normally any TCP/443 host—and
exfiltrate that credential.

This is retained as hardening rather than scored yield: the pass did not
demonstrate a worker compromise, memory-safety failure or other primitive that
reaches this permission. The clean design is to give macOS a parent-connected
socket, like Linux, and deny new worker network connections entirely.

### 3.2 a lost `Email/import` response can leave an orphan draft before retry

Submission correctly refuses to retry an ambiguous `EmailSubmission/set`.
The preceding upload/import preparation is treated as safely retryable,
however. If a server commits `Email/import` and the response is lost, the
client has no Email ID to discard and retries preparation later, potentially
leaving an extra draft. This is a bounded interoperability/reliability issue,
not scored adversarial yield: no attacker gains authority, and a malicious
configured server can already create or retain arbitrary server-side mail.

## 4. Negative and bounded observations

- Discovery redirects must stay on the exact configured HTTPS origin. The
  authenticated Session resource may explicitly delegate API, upload and
  download work to other HTTPS origins (as Fastmail does); each destination is
  independently DNS-pinned and TLS-authenticated. URL credentials and
  fragments are rejected.
- The parent resolves and pins each accepted destination. Linux connects before
  sandboxing, Windows uses a pinned-address broker, and TLS still authenticates
  that destination hostname.
- Session JSON is capped at 256 KiB, method JSON at 8 MiB and raw message
  transfer at the backend message limit. Worker packets, identifiers, states,
  mailbox graphs, pagination and change loops all have explicit bounds.
- Header-only projection uses the backend's bounded header builder; hydration
  re-parses downloaded RFC 5322 bytes and recomputes the sender/security
  evidence from those bytes.
- A JMAP Email ID has a stable local placement key, account ID is checked on
  every method response, and full-scan deletion occurs only after a complete,
  stable query traversal.
- Remote portable keywords cannot establish contact trust, actionable-once,
  route overrides or local tags.
- Submission requires an exact enabled JMAP identity matching the protected
  From address. Uncertain post-submission outcomes become `Ambiguous`, so
  Lizard does not automatically send a possible duplicate.
- Switching IMAP/JMAP transport retains the account's local message/outbox
  identity and clears only transport-specific projection state.

## 5. Validation

- `python3 adversarial/p12/jmap-policy-probe.py` — **passed**; exact output is
  retained in `jmap-policy-probe-results.txt`.
- The two focused JMAP-role regressions and the schema-version-38 backfill
  regression passed after remediation.
- The backend library suite passed **132/132** tests after excluding one
  pre-existing, long-running OpenPGP encryption case from this local run.
- `git diff --check` and the yield-index validator are run after the Pass-12
  documentation/index is assembled.

The host did not provide Cargo directly. The current backend test binary was
built from this exact commit with the repository's pinned Rust 1.100 toolchain
in a container before execution. No live provider, account or credential was
used.
