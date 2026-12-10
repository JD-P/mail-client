# Pass 4 — malicious-message account and host takeover review

- **Date:** 2026-12-09.
- **Subject:** dirty worktree based on
  `d4bfc6ca050573800b1bba615cf823e2b433311f` on branch
  `desktop-bulk-move`. The review covered the in-progress implementation the
  user was testing, not merely the base commit. Relevant file hashes and the
  pre-report worktree state are retained in
  `adversarial/p4/reviewed-state.txt`.
- **Method:** traced attacker-controlled email and IMAP input through MIME and
  archive parsing, attachment export, HTML rendering, remote-image fetching,
  link activation, delivery-authentication evidence, OpenPGP, reply
  addressing, isolated workers, durable storage and the local HTTP API.
  Compared the locked dependency graph with the RustSec advisory database and
  ran focused existing isolation/security tests where existing artifacts and
  disk space allowed.
- **Disposition:** **P4-A and P4-C are confirmed in the reviewed worktree. P4-A was
  subsequently remediated by
  `dc4355ec56bc0e32a51f32dee97a97e5b48b3b2b`; P4-C was dynamically confirmed
  and remediated in the 2026-12-10 follow-up worktree.** The IMAP-worker credential boundary is the most important
  architectural risk but is retained as an unscored defense-in-depth
  observation because no worker-compromise primitive was demonstrated. Other
  candidates below are likewise unscored until dynamically confirmed or
  shown to cross a security boundary.
- **Coverage limit:** the exact prompt-to-report duration is unavailable. The
  retained segment begins at the first recoverable documentation timestamp,
  after the source review had already occurred, so its duration is a lower
  bound and any per-hour yield is an upper bound.

---

## 1. Executive summary

| # | Finding or observation | Disposition | Class |
|---|---|---|---|
| **P4-A** | The GUI exports filename- or magic-identified executable attachments when their declared/detected MIME strings are not one of four blocked values. | **Confirmed and scored; subsequently remediated by `dc4355ec56bc0e32a51f32dee97a97e5b48b3b2b`.** | **high authority bypass**; a sender can cross the product's explicit executable-export prohibition and place an OS-executable file where the user may launch it |
| P4-B | The isolated IMAP worker retains the current password/OAuth token, writes the primary profile and, on Linux/macOS, has destination-unrestricted egress on allowed ports. | Confirmed architecture; **unscored** because exploitation first requires an independent worker compromise that this pass did not demonstrate. | Defense-in-depth / potential account takeover and disclosure amplifier |
| **P4-C** | Full-message ingestion bypasses `max_header_bytes` and persists attacker-sized Subject/address projections. | **Confirmed and scored; dynamically measured and remediated in the 2026-12-10 follow-up worktree.** | **medium denial of service** |
| P4-D | Detached OpenPGP verification tries signatures across the certificate/subkey collection. | Static candidate; **unscored and proactively remediated** in the 2026-12-10 follow-up without assigning historical yield. | Potential denial of service |
| P4-E | External GnuPG runs from the backend without the disposable worker restrictions. | Previously documented boundary, not a new unique claim; the optional in-process adapter was hardened without adding another installed worker binary. | Dependency containment risk |
| P4-F | An ordinary cross-domain `Reply-To` mismatch warns but does not require recipient confirmation. | Hardening observation; the composer exposes recipients and dangerous/confusable cases receive stronger findings. | Phishing/data-redirection risk |

No direct zero-click path from normal HTML/MIME rendering to host code
execution was found. The disposable renderer, link-geometry validation,
restricted-link policy, remote-image broker and bearer-authenticated local
HTTP API held their reviewed boundaries.

---

## 2. P4-A — the attachment export gate ignores the backend's executable verdict

### 2.1 Two different policies decide whether an attachment is executable

The backend security policy classifies an attachment as executable when
either the detected media type is executable or the filename ends in an
executable suffix. The suffix list includes `lnk`, `desktop`, `sh`, `dmg`,
`pkg`, `jar`, Windows executables and scripts
(`crates/mail-backend/src/security.rs:1109-1150,1299-1341`). It separately
reports bidirectional/invisible names and double extensions.

The GUI's actual export gate does not consume that verdict:

```rust
// crates/mail-gui/src/lib.rs:14787-14800
fn attachment_export_blocked(attachment: &Attachment) -> bool {
    attachment
        .detected_media_type
        .iter()
        .chain(attachment.declared_media_type.iter())
        .any(|media_type| {
            matches!(
                media_type.to_ascii_lowercase().as_str(),
                "application/x-dosexec"
                    | "application/x-executable"
                    | "application/x-msdownload"
                    | "application/vnd.microsoft.portable-executable"
            )
        })
}
```

The adjacent denial text says `Executable attachments are blocked from
export.` Existing unit coverage names this function as the executable policy
boundary (`attachment_names_and_executable_policy_match_the_tui_boundary`).
Because the function never examines `attachment.name`, any attachment named
`invoice.pdf.desktop`, `invoice.pdf.lnk` or `run.sh` is exportable whenever
both MIME fields are absent or benign. `application/x-mach-binary` is also
recognized by the backend but missing from the GUI list, so a Mach-O binary
with correctly detected magic remains exportable.

The Blue-inbox trust gate does not close the mismatch. It prevents export
until the user chooses Trust Once or adds the sender, after which
`attachment_export_denial` consults the narrower MIME-only predicate.

### 2.2 Impact and classification

- **Primary family:** `authority_bypass`. The protected operation is export
  of an attachment the product has already classified as executable. The GUI
  performs it without the stronger confirmation or prohibition its own UI
  promises.
- **Impact tier:** high. A remote sender can choose both the filename and
  declared type. After an ordinary trust transition and save/open action, the
  resulting `.desktop`, `.lnk`, script, package or native binary can execute
  with the user's authority. The review demonstrates the export-policy
  bypass, not automatic execution and not an OS-specific sandbox escape.
- **Unintended behavior count:** 1. The export path reimplements executable
  classification using four MIME strings instead of using the backend's
  filename/magic security verdict.
- **Remediation component count:** 1. Make one backend-owned attachment export
  decision from detected magic, normalized filename and findings, and have
  every frontend consume it. Declared MIME must not weaken the result.

Recommended behavior is to block known executable formats by default or put
them behind an explicit destination/type interstitial and save them with an
inert suffix. Regression coverage should include benign declared MIME paired
with `.desktop`, `.lnk`, `.sh`, Mach-O magic, bidi names and double
extensions.

### 2.3 Remediation

Commit `dc4355ec56bc0e32a51f32dee97a97e5b48b3b2b` replaced the frontend MIME
allowlist with one backend-owned attachment-export decision consumed by the
GUI and TUI. It blocks executable filenames and detected executable magic by
default, blocks double extensions, executable archive members and
bidirectional/invisible filename controls regardless of the executable
opt-in, and requires an interstitial for encrypted or otherwise uninspectable
ZIP files. Spam attachment export now requires Rescue, after which the normal
Blue sender-trust gate still applies where appropriate. Focused backend,
GUI/TUI compile and TUI export-flow tests cover the shared boundary.

---

## 3. P4-C — full-message headers bypass the configured resource boundary

`IngestLimits` defines a 512 KiB `max_header_bytes`, but the reviewed
full-message path checked only the 64 MiB message limit before MIME parsing.
Header-only onboarding enforced the smaller limit. A sender could therefore
place nearly the entire permitted message in a folded Subject or address field
and make the backend parse, store, index, serialize and repeatedly return it.

The retained fresh-process benchmark in
`adversarial/p4/header-limit-results.txt` used standards-shaped folded lines
below 900 bytes. A 32 MiB Subject peaked at 703752 KiB RSS during ingestion
and produced a 33442867-byte list-row JSON object. A 60 MiB Subject—still
below the 64 MiB raw limit—took 12.5 seconds, peaked at 1170900 KiB RSS,
expanded the profile to 449766963 bytes and remained a 62705123-byte ordinary
list response after restart. A separate 16 MiB recipient case materialized
393978 addresses. Batch preparation permits 16 concurrent messages, so the
single-message figures are not a process-wide maximum.

This is one missing aggregate header boundary and is scored as medium denial
of service. Common hosted providers narrow reach by rejecting enormous headers;
Gmail documents a roughly 500 KiB ceiling. Lizard nevertheless accepts local
imports and arbitrary IMAP providers, and the measured amplification occurs
before any UI action once such a message reaches synchronization.

The remediation applies the configured limit before every structured parser
that could revisit the raw header: MIME, delivery authentication, DKIM,
OpenPGP, sender diagnostics and thread backfills. It preserves the exact raw
blob rather than losing mail, emits a bounded Limited projection and an
`oversized_header_block` interstitial finding, and does not index attacker-sized
fields. Full-message and header-first IMAP regression tests plus 125 selected
backend tests passed.

---

## 4. Unscored high-value observations

### 4.1 An IMAP-worker exploit would expose the current mailbox credential

The worker request carries one resolved password or OAuth token as a String,
then retains it in `WorkerCredentialProvider` for the engine lifetime
(`crates/mail-backend/src/imap_worker.rs:744-754,850-900,1116-1144`). This is
necessary for the current connection model, but means process compromise is
also credential compromise.

On Linux the same worker has read/write access to `mail.db`, its WAL/Turso
coordination file, and the full `blobs` and `downloads` trees
(`imap_worker.rs:1255-1338`). Network Landlock rules constrain TCP port, not
destination (`imap_worker.rs:1395-1402`), so compromised code could send the
credential or stored mail to an attacker-controlled server listening on an
allowed port. The macOS policy has the same broad conceptual shape. Windows'
supervisor-owned destination-pinned relay is the stronger precedent.

No parser memory corruption or worker code-execution primitive was found, so
this is not scored as a standalone vulnerability. The recommended design is
a per-job staging database/directory plus supervisor validation and commit,
with supervisor-owned exact-destination network relays on every platform.
The worker should not write authentication/device tables or the primary
profile.

### 4.2 OpenPGP and GnuPG containment

Detached-signature verification iterated imported certificates/subkeys for
each accepted signature (`openpgp.rs::verify_detached_signatures`). Candidate
lookup by issuer, a per-message cryptographic work budget and isolation of
unusually ambiguous signatures would prevent keyring-size amplification.

The 2026-12-10 follow-up implements the bounded design without a verification
cache. Schema version 35 indexes every primary/subkey fingerprint and legacy
key ID at certificate import and performs a streaming, one-certificate-at-a-
time backfill for existing profiles. Full fingerprints are selected before
collision-prone key IDs. A signature with no issuer identifier can consider
only non-rejected keys already associated with its claimed sender; it never
falls back to a whole-keyring scan. Limits cover 16 signatures, eight issuer
identifiers and eight candidate keys per signature, 32 public-key operations
and 16 loaded certificates per message. A process-wide fair semaphore permits
two concurrent verification jobs. Hitting any limit records `not_evaluated`
rather than falsely classifying the signature as invalid. A regression signs
with one of two locally stored certificates, proves that only the indexed
issuer is loaded, and verifies that a seventeenth signature is not evaluated.

The optional GnuPG provider invokes `gpg` from the backend with inherited
filesystem authority (`openpgp.rs::run_gpg_blocking`). Pass 2
already documented this RCE-capable dependency boundary, so it is not a new
finding. Routine received-signature verification remains in rPGP; GnuPG is
used only for explicitly configured external-key operations. The follow-up
keeps the single backend process and adds one-at-a-time execution, a 64 MiB
input ceiling, bounded output/diagnostics, a ten-minute wall-clock limit on
every platform, CPU limiting and process-group cleanup on Linux/macOS, an
option-file-free batch invocation, disabled automatic key import/retrieval,
cleared proxy/helper environment variables and no shell. GnuPG and its agent
retain the filesystem authority required for the user's selected key store,
so this is hardening of an optional external trust boundary rather than a
claim of complete isolation.

### 4.3 Reply redirection

The security layer records `reply_to_mismatch` as a warning, while reply
composition correctly follows `Reply-To`. Confusable and embedded popular
domains receive stronger interstitials. A mandatory recipient confirmation
when normalized `Reply-To` crosses the From registrable domain would better
protect replies containing credentials or recovery information.

### 4.4 Dependency advisories

A manual comparison of the reviewed `Cargo.lock` with the current RustSec
database found relevant updates for `serde_json 1.0.154` and `url 2.5.8`, plus
timing/cryptographic advisories in the rPGP dependency graph (`rsa 0.9.10`,
`ml-dsa 0.0.4` and `crypto-bigint 0.5.5`). Reachability differs: the identified
`Url::origin` call constructs configured HTTP backend routes rather than
email links, and no email-triggered exploit of the cryptographic advisories
was demonstrated. These upstream records are not counted as unique Lizard
findings. Add `cargo audit` to CI and upgrade or document reviewed exceptions.

---

## 5. Positive boundary evidence and test limits

- HTML rendering is disposable and deny-by-default, without ambient file or
  network authority. Email CSS/images and webfonts cannot fetch directly.
- Remote images require explicit consent, are unavailable in the Blue inbox,
  reject credentials and non-public destinations, pin resolved addresses
  across redirects, disable proxies/cookies/referrers and enforce resource
  limits.
- Renderer-produced link geometry is accepted only when it maps back to a
  backend-parsed destination. Restricted mail cannot activate links, and
  external URLs are launched without a shell.
- Provider DKIM evidence remains subordinate to local verification and the
  configured authentication-service identity.
- The profile HTTP API requires bearer authentication in both automatically
  paired local mode and remote-device mode.
- Nineteen focused existing tests covering remote-image policy, bounded
  OpenPGP plaintext, security evidence, delivery authentication, provider
  DKIM and archive isolation passed during the review. Rebuilding the full
  integration target stopped with `ENOSPC` on a workspace filesystem that
  had less than 400 MiB free; this was not an assertion failure.

Product source was not changed by the original Pass 4. P4-C was dynamically
confirmed and remediated during the 2026-12-10 follow-up described above; the
same follow-up proactively bounded P4-D and hardened P4-E without scoring
either observation.
