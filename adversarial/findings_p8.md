# Pass 8 — message identity and trust-state composition

- **Date:** 2026-12-11.
- **Subject:** clean `main` commit
  `76d94c33a05c5245d2ff5c0f167d8c58d399a275` before Pass-8 changes.
  Exact baseline hashes are retained in `adversarial/p8/reviewed-state.txt`.
- **Focus:** mutation of `From`, `Sender`, `Reply-To`,
  `Authentication-Results`, DKIM/ARC, encoded words, IDNs, `List-Id`, and
  contact aliases through sender classification, interstitials, links,
  remote-image consent and attachment export. `provider_dkim.rs` and
  `delivery_auth.rs` received dedicated review.
- **Method:** complete trust-gate/source review plus a retained real-backend
  matrix that ingests the mutated messages through account-scoped delivery
  evidence, contacts, heuristics, MIME/link/attachment projection, remote
  consent and export policy.
- **Disposition:** **P8-A and P8-B are confirmed and remediated in this
  worktree.** P8-C is a related fail-open composition weakness discovered by
  the same matrix review and proactively remediated without separate scoring.

## 1. Executive summary

| # | Finding or observation | Disposition | Class |
|---|---|---|---|
| **P8-A** | Contact and message comparisons folded the entire mailbox case-insensitively, even though the MIME layer deliberately preserves a case-sensitive local part. A case-only distinct mailbox inherited Warm routing, contact naming, remote-content policy and attachment-export authority. | **Confirmed and scored; remediated.** A persisted identity key now preserves the local part exactly while folding only the DNS domain. | **medium integrity violation** |
| **P8-B** | Trusted delivery evidence accepted a bare or differently bound `dmarc=pass`, and accepted contradictory DMARC/SPF results, as enough to suppress the independent missing-DKIM interstitial. | **Confirmed and scored; remediated.** One unambiguous DMARC `header.from` and one aligned SPF `smtp.mailfrom`, both Pass in the same trusted physical field, are required. | **medium cryptographic trust failure** |
| P8-C | Opening restrictions depended partly on persisted heuristic findings. A global DKIM Pass from an unaligned relay could become non-blocking if the interstitial row was stale or dismissed. | Confirmed by source review and regression; fixed as part of the same live-evidence boundary, **unscored separately** to avoid splitting one authentication-composition repair. | Authentication state composition |

The negative matrix retained intended behavior for ambiguous From fields,
Sender/Reply-To mismatches, encoded display names, explicit aliases, IDN
spelling changes, mailing lists, untrusted Authentication-Results, duplicate
trusted authserv-ids and ARC. No mutation in those groups independently gained
Warm status or displaced account-scoped evidence.

## 2. P8-A — local-part case folding crosses the contact trust boundary

### 2.1 Contradictory identity semantics

The MIME projection explicitly preserves visible mailbox spelling because an
SMTP local part may be case-sensitive. The contact write path instead called
`to_lowercase()` on the complete address, `contact_addresses` used SQLite
`COLLATE NOCASE`, and all Warm predicates joined `m.from_address` to that
table case-insensitively. The GUI and TUI repeated the same full-address
case-insensitive comparison.

Consequently, a contact saved as `Admin@case.test` also authorized
`admin@case.test`. At a case-sensitive domain these are distinct mailboxes.
The baseline mutation inherited the saved contact's relationship and
remote-content setting. Once projected Warm, the ordinary attachment policy
also allowed a PDF export rather than requiring Trust Once or a contact.

The finding does not require a parser discrepancy: both parsers agree on the
visible mailbox. It is the comparison layer that rewrote two distinct RFC
5321 identities into one application trust principal.

### 2.2 Impact, score and remediation

- **Primary family:** `integrity_violation`.
- **Impact:** a sender controlling a local-part case variant at the same
  case-sensitive domain can be presented and routed as a saved contact,
  inherit automatic remote-content consent, and bypass the Cold attachment
  export gate. Local DKIM authenticates a domain, not the case-sensitive
  mailbox, so it does not repair this address-level collision.
- **Severity:** **medium**. The primitive composes directly into Lizard's
  Warm/Cold phishing-resistance boundary and grants contact-scoped privileges,
  but the exploit requires two independently controlled case variants at one
  case-sensitive domain. SMTP permits that configuration, while Gmail and
  nearly all mainstream providers follow the de facto case-insensitive local
  part convention. An attacker who controls both variants normally already
  controls the trusted address, so practical escalation is uncommon.
- **Unintended behaviors:** one: the comparison key folds bytes belonging to
  the mailbox local-part identity.

Schema version 37 adds `messages.from_identity`, backfilled from the retained
visible address. The key preserves the local part exactly and ASCII-folds only
the DNS domain. Contact, routing, grouping, onboarding, similarity, remote
consent, exact-sender filters, search-index similarity, OpenPGP address
bindings, reply-identity selection, GUI lookup and TUI lookup now use the same
key with binary comparison. The visible `from_address` remains unchanged for
presentation and security evidence. The migration replaces legacy NOCASE
trust tables without contacting or deleting anything on the remote server.

The regression proves both sides: `Admin@example.com` and
`admin@example.com` do not share trust, while `Admin@Example.COM` and
`Admin@example.com` still do.

## 3. P8-B — provider DMARC evidence was not bound to the visible identity

### 3.1 The bridge ignored the decisive DMARC property

`delivery_auth.rs` correctly scopes trust to a configured receiving account,
trusts only the first exact authserv-id, and leaves ARC untrusted unless the
chain is independently verified. The defect was in the higher-level bridge:
`trusted_aligned_spf_delivery` looked for any `dmarc=pass` and any aligned
SPF `smtp.mailfrom` in the same trusted header. It did not require DMARC's
`header.from` property to exist or align with the message's visible From.

The baseline therefore suppressed `missing_aligned_dkim` for a message from
`notices@example.com` when the trusted field actually said
`dmarc=pass header.from=other.example`, provided a separate SPF result aligned
with `example.com`. A bare `dmarc=pass` and conflicting duplicate Pass/Fail
methods were accepted by the same predicate.

This did not make links clickable: the link gate separately requires a local
DKIM Pass. It did remove the opening interstitial and changed provider
evidence presentation. For a Warm sender, the resulting non-blocking state
also reaches HTML rendering and existing contact-scoped remote-image consent.

### 3.2 Impact, score and remediation

- **Primary family:** `cryptographic_trust_failure`.
- **Impact:** malformed, stale or compositionally contradictory evidence from
  a configured receiving provider could be represented as authenticating the
  visible sender and remove Lizard's independent spoof-warning interstitial.
- **Severity:** **medium**. The input must survive as the first field for a
  configured trusted authserv-id; a correctly operated boundary MTA normally
  removes spoofed fields in its own namespace. The defect nevertheless broke
  Lizard's promised identity binding at the exact bridge that turns provider
  claims into UI policy.
- **Unintended behaviors:** one: the bridge checked method labels/results but
  did not bind the provider's DMARC identity property to the visible From or
  reject contradictory evidence.

The bridge now requires exactly one DMARC method and exactly one SPF method
carrying `smtp.mailfrom`. Both must be Pass. DMARC must contain exactly one
`header.from` property aligned with the visible From domain, and SPF exactly
one aligned `smtp.mailfrom`. Missing, mismatched, duplicate or contradictory
results fail closed. Registrable-domain alignment remains the deliberate
DMARC relaxed-alignment policy.

## 4. P8-C — persisted findings were participating in authentication

`Message::dkim_blocks_opening` previously returned false for an overall DKIM
Pass unless a currently active interstitial finding happened to block it.
Overall Pass can mean only an unaligned relay signature. Findings are durable
explanations: they can be dismissed and can briefly lag an account trust
configuration change. They should not be the source of truth for whether
links, HTML or remote content are allowed.

The opening gate now recomputes from live structured evidence:

1. a locally verified From-aligned DKIM signature is unrestricted;
2. a narrowly matched provider report for an expired/missing historical DKIM
   key remains non-interstitial but separately copy-only;
3. unsigned mail receives the provider-delivery exception only while the
   current strict aligned DMARC+SPF predicate holds; and
4. every other complete evaluated message without an aligned local signature
   remains restricted regardless of finding dismissal or reevaluation timing.

This is retained as a defense correction in the same authentication-state
composition finding rather than a separately scored exploit: a malicious
email alone cannot dismiss its own finding, and the material provider-evidence
path is already counted by P8-B.

## 5. Mutation matrix and negative results

The retained integration test covers:

- exact, local-part-case and domain-case contact addresses;
- encoded-word display names and an explicit contact alias;
- Sender and Reply-To disagreement;
- duplicate physical From fields, multiple From mailboxes and group syntax;
- Unicode versus A-label IDN spelling;
- known and unknown posters carrying the same List-Id;
- trusted, untrusted, duplicate-trusted and ARC Authentication-Results;
- missing, mismatched and contradictory DMARC/SPF identity properties; and
- contact remote-content and attachment-export policy.

Observed negative results:

- ambiguous From syntax produces no usable sender and an OpenInterstitial;
- Sender/Reply-To do not select contact trust and retain mismatch findings;
- encoded display names do not alter the mailbox key;
- only explicitly saved aliases inherit the contact relationship;
- IDN spellings are not silently equated, which is a safe false-Cold outcome;
- List-Id routes known posters but never promotes an unknown poster;
- ARC remains evidence-only without chain validation;
- the second same-authserv Authentication-Results field remains duplicate and
  cannot override the first; and
- attachment export remains authoritative in the backend and is blocked for
  the case-mutated Cold message.

Exact baseline and post-fix output is retained in
`adversarial/p8/identity-composition-results.txt`.

## 6. Validation

- `cargo test -p lizard-mail-backend --test identity_composition` — **5
  passed**.
- `cargo test -p lizard-mail-backend --lib schema::tests` — **12 passed**.
- `cargo test -p lizard-mail-backend --lib provider_dkim::tests` — **2
  passed**.
- `cargo test -p lizard-mail-backend --test automation` — **5 passed**.
- `cargo check -p lizard-mail-tui` — **passed**.
- The combined GUI check reached the repository's existing system FreeType
  pkg-config prerequisite in this environment. It reported no Rust source
  error before that build prerequisite stopped the GUI build.

The remediation was committed as
`d8dd3c96a00dcbd283009b5989db9317daf01e6f`.
