# Pass 5 — OpenPGP operational-policy and rPGP boundary review

- **Date:** 2026-12-10.
- **Subject:** clean `main` commit
  `486b36b510e6e6103e5e55b3ebd0175e847fe0c3` before Pass-5 artifacts were
  created.
- **Focus:** the policy and lifecycle work that a complete OpenPGP application
  must perform around rPGP's parsing and cryptographic primitives: component
  selection, revocation, expiration, key flags, certificate updates, evidence
  freshness, algorithm policy, outbound key use, transferable-certificate
  handling, secret lifetime, and the optional GnuPG boundary.
- **Method:** static data-flow and dependency review; a standalone client of
  the real backend with independently generated certificates and signatures;
  GnuPG 2.4.7 status comparison; the deterministic rPGP/GnuPG conformance
  matrix; negative authenticated-decryption controls; and an import comparison
  for a normal third-party-certified transferable certificate.
- **Disposition:** **P5-A is confirmed and scored.** Certificate replacement,
  evidence freshness, outbound component selection, third-party certification,
  designated revokers, GnuPG evidence attribution and secret zeroization are
  retained as unscored operational findings or dependency risks. No product
  source was modified during this pass.

---

## 1. Executive summary

| # | Finding or observation | Disposition | Class |
|---|---|---|---|
| **P5-A** | Lizard promotes mathematical signature verification directly to trusted `Valid`, without enforcing revocation, component expiration, key flags, signature expiration or application algorithm policy. | **Confirmed and scored.** The real backend labels an accepted, revoked signing subkey `Valid`; the whole certificate even says `certificate_revoked=false`. | **high cryptographic trust failure** |
| P5-B | Import replaces a certificate rather than merging it monotonically, and does not refresh existing message evidence. | Confirmed, **unscored separately**: no automatic hostile-certificate import path was found, and new-message exploitation is already captured by P5-A. | Certificate lifecycle / stale trust evidence |
| P5-C | Software signing and recipient selection use algorithm capability, not certified Key Flags or exact component lifecycle. | Confirmed static policy defect, **unscored** because no independent remote security impact was demonstrated. | Key-role separation failure |
| P5-D | A transferable certificate carrying an ordinary third-party user-ID certification is rejected. Designated revokers are likewise not operationally resolved. | Third-party case dynamically confirmed; **unscored availability/interoperability**. | Certificate graph handling |
| P5-E | The default SLH-DSA wrapper in locked rPGP 0.21.1 has an empty `Drop` with a `TODO` to zeroize. | Confirmed upstream secret-lifetime risk, **unscored** without a memory-disclosure primitive. | Key material hygiene |
| P5-F | GnuPG decryption can use any matching key in the selected home, while Lizard attributes success to the configured provider fingerprint. | Confirmed static evidence-attribution issue, **unscored** because that field is not currently used for an authorization decision. | External-provider attribution |

The positive result matters: the deterministic GnuPG comparison passes for
the primitives it covers, rPGP refuses unauthenticated legacy encrypted data
on its normal path, and Lizard rejects GnuPG's failed non-MDC result. The main
defect is not arithmetic. It is the missing layer between “these bytes verify
under this public component” and “this is currently acceptable evidence from
the saved contact.”

---

## 2. P5-A — cryptographic success bypasses OpenPGP key-eligibility policy

### 2.1 The backend equates one rPGP operation with application validity

`verify_detached_signatures` selects candidate primary keys and subkeys and
calls rPGP's `DetachedSignature::verify`. On success it unconditionally emits:

```rust
OpenPgpSignatureEvidence {
    status: OpenPgpSignatureStatus::Valid,
    ...
    certificate_revoked: summary.revoked,
    certificate_expired: certificate_expired(summary),
}
```

(`crates/mail-backend/src/openpgp.rs:2506-2672`.) The revocation and
expiration booleans are descriptive fields, not eligibility gates. The code
does not identify and evaluate the exact component's binding signature beyond
using it as a verification key. It therefore does not enforce:

- primary-key or signing-subkey revocation;
- signing-subkey expiration;
- the Key Flags that authorize a component to sign data;
- the detached signature's own expiration time;
- unreasonable future signature creation times; or
- a Lizard acceptance policy for classical weak hashes such as RSA/SHA-1.

rPGP correctly exposes these packet properties, but `verify` is primarily a
mathematical data-signature operation. It cannot choose Lizard's historical
time, key-usage and algorithm policy for the application.

### 2.2 Every downstream trust consumer discards the recorded caveats

The security layer emits `invalid_openpgp_signature` only for the literal
`Invalid` enum value (`security.rs:640-658`). Revoked or expired evidence with
status `Valid` receives no OpenPGP finding. The heuristic runtime's
`message.openpgp.signature.has_valid` predicate likewise checks only that enum
value (`heuristic.rs:1058-1065`). The TUI then describes a `Valid` signature
with an accepted binding as “valid signature from a key you saved for [the
contact]” (`mail-tui/src/ui.rs:2617-2663`). The GUI's security detail can dump
the raw evidence, but there is no ordinary per-message revoked/expired policy
presentation.

The enum already has `Obsolete`, but the received-signature path never assigns
it. These are not merely missing decorations: the saved-contact result is the
strongest identity statement the clients make.

### 2.3 Dynamic reproduction

`adversarial/p5/openpgp-policy` drives public backend APIs through certificate
import, contact binding, MIME ingestion, rPGP verification, persisted evidence
and security finding generation. Its five cryptographically valid signature
fixtures produced these relevant results:

```text
case=revoked-accepted-key status=Valid binding=Some(Accepted)
  certificate_revoked=true ... findings=["missing_aligned_dkim"]
case=expired-signature status=Valid binding=Some(Accepted)
  certificate_revoked=false ... findings=["missing_aligned_dkim"]
case=certification-only-primary status=Valid binding=Some(Accepted)
  certificate_revoked=false ... findings=["missing_aligned_dkim"]
case=revoked-signing-subkey status=Valid binding=Some(Accepted)
  certificate_revoked=false ... findings=["missing_aligned_dkim"]
```

For the last case, the signing subkey's authenticated revocation is timestamped
one hour before the data signature. The certificate's primary key is not
revoked, so Lizard not only labels the signature `Valid`; its only revocation
field is false. The certification-only case signs data using an RSA primary
whose self-certification grants certification but not signing usage. The
expired-signature case carries a hashed one-second signature lifetime and is
verified an hour after its creation. The SHA-1 control is also `Valid`, showing
that no Lizard algorithm policy is layered over classical rPGP verification.

The fixtures intentionally omit delivery-authentication evidence, so the
unrelated `missing_aligned_dkim` warning appears. No OpenPGP finding is emitted.
An otherwise identical legitimately delivered message with aligned DKIM would
not need that unrelated warning.

GnuPG's independent status stream for the embedded primary-revocation fixture
contains both `VALIDSIG` and `REVKEYSIG`/`KEYREVOKED` and prints “This could
mean that the signature is forged.” This is the distinction Lizard currently
collapses.

### 2.4 Attack and impact

The central revocation use case is compromise recovery. Suppose a user accepts
a correspondent's signing key. An attacker steals the signing subkey, the
owner revokes that component, and Lizard later imports the updated certificate.
The attacker can still sign arbitrary mail with the stolen component. Lizard
will verify the math, preserve the accepted address binding, label the message
`Valid`, and present it as signed by the saved contact. Because only the subkey
is revoked, the current whole-certificate caveat is false.

- **Primary family:** `cryptographic_trust_failure`.
- **Impact:** high. A key revocation is the standard control for terminating
  trust after secret compromise. Ignoring it lets the compromised secret retain
  the application's trusted-contact identity result. This pass does not claim
  code execution or mailbox-account takeover; the impact is cryptographic
  sender impersonation and the unsafe actions that trusted mail may induce.
- **Unintended behavior count:** 1. One missing post-verification acceptance
  policy promotes primitive success directly to application trust. Revocation,
  usage and expiration are alternate manifestations of that absent gate, not
  independent requirements for the demonstrated attack.

### 2.5 Required invariant

Introduce one backend-owned signature-policy evaluator. Given the parsed
certificate, exact primary/subkey component, detached signature, verification
time and Lizard policy version, it should return a structured result such as
`acceptable`, `revoked`, `expired`, `not_yet_valid`, `wrong_key_usage`,
`obsolete_algorithm`, or `mathematically_invalid`.

At minimum it must:

1. authenticate and select the applicable self-signature/subkey binding;
2. enforce the exact component's Key Flags, revocations and expiration;
3. evaluate signature creation/expiration with a documented clock-skew policy;
4. distinguish signatures made before and after a revocation according to its
   reason and the product's conservative policy;
5. apply a centrally versioned hash/public-key policy after rPGP verification;
6. make `has_valid`, findings, GUI/TUI labels and any future automation consume
   only the evaluated result; and
7. add the retained fixtures as regression cases, including a compromised
   subkey revoked before the data signature.

Do not silently map every non-acceptable state to `Invalid`: “bad math,”
“cryptographically valid but revoked,” and “not evaluated” have different
diagnostic and recovery meanings. They must all fail to produce saved-contact
trust.

---

## 3. Certificate lifecycle is replacement-based and evidence is stale

`store_public_certificate` performs an upsert that replaces
`certificate_bytes`, revoked/expired summaries and the verification-key index
for a fingerprint (`openpgp.rs:1140-1250`). It does not merge transferable
certificate packets with the stored version or reject a strict subset. After
an accepted certificate was updated with a revocation, importing its older
unrevoked form changed subsequent evidence back to:

```text
case=revocation-rollback-by-stale-import ... certificate_revoked=false
```

Revocations and newer self-signatures must be monotonic under ordinary import.
Import should authenticate and merge packet sets, retain the newest applicable
self-signatures, and never remove an authenticated revocation merely because a
later input omits it. Explicit destructive certificate replacement, if ever
offered, should be a separate high-friction operation.

The same upsert emits an event but does not re-evaluate existing message
evidence. The harness verified a message before the update, imported the
revocation, and read it again:

```text
case=existing-evidence-after-revocation ... certificate_revoked=false
```

There is a public one-message refresh method, but no frontend calls it and
wall-clock expiration also does not invalidate persisted results. Certificate
updates should enqueue affected message evidence for bounded recomputation, or
the UI must combine immutable “verification at ingest” proof with the current
certificate/component status at read time. Store the policy version and
verification timestamp so upgrades are auditable.

These are not scored as a second finding in this pass. The current product has
no automatic hostile WKD/Autocrypt/attachment import path, and the new-message
revoked-component impersonation already succeeds through P5-A without rollback
or stale evidence. They are nevertheless important operational correctness
work before automatic discovery is enabled.

---

## 4. Outbound component selection ignores certified roles

The software provider chooses the primary key whenever its *algorithm* can
sign, otherwise the first signing-capable algorithm among secret subkeys
(`openpgp.rs:1923-2004`). It does not inspect Key Flags, subkey revocation or
subkey expiration. Thus a conventional RSA certificate with a certification-
only primary and a separate signing subkey uses the high-value certification
primary for routine email signatures. If the primary secret is an offline
stub, Lizard can fail instead of selecting the intended signing subkey.

Certificate capability summaries have the same algorithm-versus-policy
mismatch. Encryption subkey selection checks algorithm, revocation and expiry,
but not `encrypt_comms`/`encrypt_storage` Key Flags; the primary fallback checks
only algorithm capability (`openpgp.rs:2030-2050, 2187-2285`).

Use one component-selection routine for capability display and operations. It
must select the newest eligible component whose authenticated binding grants
the requested operation, reject revoked/expired components, and prefer a
dedicated signing/encryption subkey over the certification primary. This is
retained as an unscored key-hygiene/interoperability defect because the pass did
not demonstrate a separate remote authority crossing.

---

## 5. Transferable-certificate graph handling is too strict in the wrong place

Lizard calls `SignedPublicKey::verify_bindings()` on the complete parsed
certificate. rPGP 0.21.1 iterates every user-ID certification and verifies it
with the certificate's own primary key. A GnuPG-generated RSA certificate was
accepted before a second RSA key certified its user ID, then rejected after
that perfectly ordinary third-party certification was added:

```text
import=rejected error=OpenPGP error: verify_certification: No matching
issuer_key_id or issuer_fingerprint for Key ID: KeyId(6ba0b4babcb46c41)
```

The importer should validate the certificate's self-signatures and subkey
bindings with its primary key, while retaining, ignoring, or separately
verifying third-party certifications with the actual issuer certificate. A
third party's unverifiable certification must not invalidate an otherwise
sound certificate.

The related designated-revoker subpacket is parsed by rPGP, but the reviewed
binding verification checks key revocations with the primary key and Lizard
does not resolve an authorized revoker certificate. Designated revocation is
therefore not operationally supported. This is rare and was not dynamically
scored, but the importer should either implement it or explicitly report the
unsupported authenticated update instead of treating it as malformed.

---

## 6. Secret lifetime and inherited cryptographic risks

Lizard does several things well: generated/loaded secret byte buffers use
`Zeroizing`, passphrases are wrapped, OS credentials are used for durable
storage, and key generation uses an OS-seeded CSPRNG. The GUI's random typing
box is correctly informational; it does not substitute human input for system
randomness.

The default SLH-DSA path nevertheless crosses an upstream lifetime gap. In
locked `pgp 0.21.1`, `crypto/slh_dsa_shake256s.rs` implements
`ZeroizeOnDrop` for its secret wrapper but its actual `Drop` is empty and says
`TODO: zeroize, fixed in latest master`. The underlying `slh-dsa 0.0.3`
`SigningKey` has no zeroization/drop implementation. The outer rPGP enums see
the marker and rely on the inner drop, so parsed/generated default signing-key
material and serialization temporaries can remain in freed process memory.

This is not scored without a process-memory disclosure primitive. Upgrade to
an rPGP release containing the fix, verify the exact locked dependency with a
drop/zeroization audit, and avoid unnecessary secret-key clones. The existing
`rsa 0.9.10`, `crypto-bigint 0.5.5` and `ml-dsa 0.0.4` advisories remain the
already documented upstream timing/cryptographic risks; this pass does not
count them as new Lizard findings without an applicable oracle.

---

## 7. Optional GnuPG boundary

The adapter's current containment is materially better than a naive shell-out:
no shell, `--no-options`, batch/no-tty operation, disabled automatic key
retrieval/import, bounded input/output/diagnostics, a ten-minute wall limit,
one-at-a-time execution, Unix CPU/process-group cleanup, and cleared proxy and
helper-path environment variables. GnuPG still intentionally inherits the
selected home, agent and filesystem authority; Pass 2 already records that
dependency boundary and this pass found no new GnuPG RCE primitive.

For decryption, however, `gpg --decrypt` is not constrained to the configured
provider fingerprint. A selected GnuPG home can contain several usable secret
keys. Lizard records `encrypted_to_fingerprint` as the provider it tried, not
the key GnuPG reports in `DECRYPTION_KEY`. This is currently diagnostic, not an
authorization input, so it is unscored. Parse exact `[GNUPG:]` records rather
than substring-searching combined diagnostics, require `DECRYPTION_OKAY`, and
record the actual decryption-key fingerprint.

The negative non-MDC test held: GnuPG emitted tentative plaintext internally
but exited nonzero with `DECRYPTION_FAILED`/`FAILURE`; Lizard rejects before
the status substring check. rPGP's normal decrypt path likewise requires
authenticated integrity and Lizard consumes it to EOF before releasing the
bounded result.

---

## 8. Coverage and retained evidence

- `adversarial/p5/openpgp-policy/` contains the standalone real-backend probe,
  embedded public-only revoked fixture, lockfile and exact output.
- `gnupg-revocation-oracle.txt` retains GnuPG's independent status for that
  fixture.
- `boundary-results.txt` retains conformance, third-party import, authenticated
  decryption and test-build results.
- The deterministic rPGP/GnuPG primitive matrix passed. The ordinary suite's
  SOP comparisons remain ignored because `gosop` and OpenSSL-backed `sqop` were
  unavailable in this environment.
- A fresh broader backend test target exhausted the 32 GiB workspace during
  dependency compilation and did not produce a test binary. The focused probe
  already links and exercises the real backend paths at the reviewed commit.

The current conformance suite is useful but incomplete for an application. Add
an operational-policy matrix covering primary/subkey revocation before and
after signing, compromised versus superseded revocation reasons, key and
signature expiration, future timestamps, Key Flags, weak hashes, third-party
certifications, designated revokers, monotonic certificate merge, evidence
refresh, and exact GnuPG status attribution.
