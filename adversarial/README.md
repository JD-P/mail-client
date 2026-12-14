# Mail-client adversarial findings

This directory is the independent adversarial record for the Lizard mail
client. It borrows the review discipline and fixed family ontology used by
httpd-rs, but its searches, finding IDs, durations, scores and trend lines are
mail-client-only. They must never be combined with the httpd-rs yield index.

## Current snapshot

The index currently covers **twelve passes**. Pass 1 reviewed commit
`4d04393b2fcd9f8cee25029279cc2fe3bd4a3b5c`; Pass 2's malicious-mail-server
review covered commit `47eb6b29fde5807dd9204aee2c4049eb7dd0ddb2`; Pass 3
reviewed commit `7c1a6683fbb7cd24e8779fc9b2c9c9b711e1e525`; Pass 4 reviewed
the security-relevant contents of a dirty worktree based on
`d4bfc6ca050573800b1bba615cf823e2b433311f`, with exact file hashes retained
under `p4/`; Pass 5 reviewed clean `main` commit
`486b36b510e6e6103e5e55b3ebd0175e847fe0c3`; Pass 6 reviewed clean `main`
commit `eaccb808944a96c1cb95a2353067fc3fe9ca0a1a`; Pass 7 reviewed clean `main`
commit `3629c3f332e43f3369db6f917f2f70fe95161ce5`; Pass 8 reviewed clean `main`
commit `76d94c33a05c5245d2ff5c0f167d8c58d399a275`; Pass 9 reviewed clean `main`
commit `013a10cb066608e902b09a56c70a278504c2b282`; Pass 10 reviewed clean
`main` commit `8ef81a49e6cd12185f526a42a49e049f3048e8407`; Pass 11 reviewed
clean `main` commit `0773402fb97139296b34269d99bcee9b6a335f01`; Pass 12 reviewed
clean `main` commit `11864d500f3a863fc406aa205dda6aadb4703a23`. Together they contain two high
and one medium denial-of-service findings, one high authority-bypass finding,
one low integrity finding and one medium availability defect in a fail-closed
security control, plus one high OpenPGP cryptographic-trust failure,
plus one high HTTP-boundary integrity finding, and one additional medium
authority-bypass finding, plus one medium identity-integrity failure and one
medium provider-evidence cryptographic-trust failure. Pass 9 adds two high
attachment-filesystem authority bypasses, and Pass 10 adds one medium
credential-scoping information-disclosure finding and one low reader-sanitizer
integrity residual. Pass 11 adds one medium remote device-credential disclosure
and two high remote-service denial-of-service findings. Pass 12 adds one
medium JMAP/provider-spam integrity finding, contributing **982
adjusted points**. The Pass-1 findings
were remediated by
`562aea7d3b29ec64c6e65851137caf557b01750b`; P2-A was remediated by
`4d1ab6614bfcb103edb2d8cd721f63fdef0e96a4`. P3-A was confirmed at its
reviewed commit and was not remediated there. P4-A was unremediated in its
reviewed worktree and was subsequently remediated by
`dc4355ec56bc0e32a51f32dee97a97e5b48b3b2b`. Confirmed historical findings
remain in the yield total. P4-C was dynamically confirmed and remediated in a
2026-12-10 follow-up. That follow-up also proactively replaced P4-D's
whole-keyring OpenPGP verification with indexed, budgeted candidate selection
and hardened the optional GnuPG adapter; neither unconfirmed observation adds
yield points. Pass 5 confirmed that mathematically valid signatures from
operationally ineligible key components are promoted to saved-contact trust;
it remains unremediated at the reviewed commit. Pass 6 found no confirmed
malicious-email escape from the Windows LPAC or macOS XPC/Seatbelt renderer
boundaries and therefore adds no score; its hardening and coverage
observations are retained explicitly.
Pass 7 confirmed and remediated generic remote-ingestion provenance forgery
and a device-revocation/body-receipt race; its complete five-class RPC matrix
is retained as a regression.
Pass 8 confirmed and remediated complete-mailbox case folding across the
contact trust boundary and provider DMARC evidence that was not bound to the
visible From identity. Its retained mutation matrix also covers Sender,
Reply-To, encoded words, IDNs, lists, ARC, link restrictions, remote-content
consent and attachment export.
Pass 9 confirmed and remediated cross-platform active-file classification
bypasses and missing Windows/macOS download provenance. Its native probe and
regression matrix cover Linux, macOS and Windows filesystem/handler behavior.
Pass 10 confirmed but did not remediate endpoint-scoped credential reuse and
a reader-only directional-mark gap; its retained probes cover IMAP and CalDAV
credential scoping, account-removal credential destruction and the spam
retention scope.
Pass 11 confirmed and remediated loopback-upstream credential capture during
remote-backend downtime, global request-pool exhaustion by long authenticated
operations, and authenticated body-reader starvation through the public
pairing route. Its retained evidence includes a loopback rebind probe, socket
activation smoke output and exact request-admission accounting.
Pass 12 confirmed that JMAP's standard Junk mailbox role is persisted but not
translated into common provider-spam evidence, allowing provider-classified
junk to appear as Cold or Warm. The finding was remediated after review; the retained
probe also records bounded negative results and an unscored macOS worker-egress
observation.

| Primary family | Confirmed findings | Adjusted points |
|---|---:|---:|
| `denial_of_service` | 5 | 410.0 |
| `authority_bypass` | 4 | 310.0 |
| `integrity_violation` | 5 | 122.0 |
| `cryptographic_trust_failure` | 2 | 110.0 |
| `information_disclosure` | 2 | 20.0 |
| `unclassified` | 1 | 10.0 |
| all other fixed families | 0 | 0.0 |

The scoring model is impact weight low `1`, medium `10`, high `100`, critical
`1000`, catastrophic `10000`, multiplied by `2^(1-b)` where `b` is the number
of independently wrong behaviors required for the exploit. Only confirmed,
unique findings contribute points. Every completed search, including a
zero-finding search, contributes its active duration.

## Layout

| Path | Purpose |
|---|---|
| `findings_p1.md` | Pass-1 analysis, impact, reproduction, remediation and negative observations |
| `findings_p2.md` | Pass-2 malicious-server/RCE analysis and confirmed IMAP resource finding |
| `findings_p3.md` | Pass-3 isolated-worker Landlock misclassification, default worker-discovery observation and negative evidence |
| `findings_p4.md` | Pass-4 malicious-message account/host takeover review, confirmed attachment-export policy bypass and unscored containment candidates |
| `findings_p5.md` | Pass-5 OpenPGP operational-policy review, confirmed revoked/ineligible signing-key trust and certificate/provider boundary observations |
| `findings_p6.md` | Pass-6 Windows/macOS native renderer containment review, negative escape evidence and unscored hardening observations |
| `findings_p7.md` | Pass-7 HTTP credential-class matrix, confirmed provenance/revocation failures, remediation and negative secret-disclosure evidence |
| `findings_p8.md` | Pass-8 message-identity/provider-evidence composition review, confirmed trust collisions, remediation and negative mutation evidence |
| `findings_p9.md` | Pass-9 cross-platform attachment filesystem/handler review, confirmed policy and provenance failures, remediation and native evidence |
| `findings_p10.md` | Pass-10 credential-scoping and reader-sanitizer review, confirmed endpoint/credential binding and directional-mark residual, retained observations |
| `findings_p11.md` | Pass-11 remote-backend deployment review, three confirmed/remediated credential and admission findings, negative boundary evidence |
| `findings_p12.md` | Pass-12 JMAP transport/policy review, confirmed Junk-role evidence loss and bounded observations |
| `p10/credential-scope-probe.rs` | Temporary backend integration probe source for P10-A and the removal/spam controls |
| `p10/credential-scope-probe-results.txt` | Complete passing probe output |
| `p10/reader-bidi-probe.rs` | Temporary TUI integration probe source for P10-B |
| `p10/reader-bidi-probe-results.txt` | Complete passing probe output |
| `p10/reviewed-state.txt` | Exact Pass-10 commit and source hashes |
| `p10/async-imap-upstream-diff.txt` | Vendored async-imap diff against the declared upstream commit, reviewed for hidden channels |
| `p11/loopback-rebind-probe.py`, `p11/loopback-rebind-results.txt` | Repeatable proxy-upstream credential-capture primitive and interpretation |
| `p11/request-admission-results.txt` | Long-operation/pairing admission accounting and remediation validation |
| `p11/reviewed-state.txt` | Exact Pass-11 baseline commit and source hashes |
| `p12/jmap-policy-probe.py`, `p12/jmap-policy-probe-results.txt` | Repeatable JMAP Junk-role policy-composition proof and exact output |
| `p12/reviewed-state.txt` | Exact Pass-12 baseline commit and source hashes |
| `p1/openpgp-compression-bomb/` | End-to-end received-message OpenPGP expansion harness |
| `p1/tui-bidi-queue/` | Real Ratatui/Crossterm queue-output harness |
| `p1/results_openpgp.txt`, `p1/results_tui_bidi.txt` | Retained measurements from the reviewed commit |
| `p1/results_remediation.txt` | Post-fix regression and resource measurements |
| `p1/negative-results.txt` | Rejected hypotheses and scoped negative evidence |
| `p2/imap-response-flood/` | Real async-imap LIST flood plus IMAP/MIME mutation harness |
| `p2/results_imap_flood.txt`, `p2/negative-results.txt` | Pass-2 measurements and scoped negative RCE evidence |
| `p2/results_remediation.txt` | Post-fix command-budget, resource and compatibility results |
| `p3/imap-worker-landlock/` | Isolated IMAP worker Landlock reproduction, bisection and corrected-policy verification |
| `p3/worker-discovery/` | Retained cargo-layout worker-discovery failure and explicit-path contrast |
| `p4/reviewed-state.txt` | Base commit and content hashes identifying the dirty worktree reviewed by Pass 4 |
| `p4/header-limit-results.txt` | P4-C full-message header amplification and remediation measurements |
| `p5/openpgp-policy/` | Real-backend operational-policy probe, exact results and GnuPG revocation oracle |
| `p5/boundary-results.txt` | Primitive conformance, third-party certification, authenticated-decryption and coverage evidence |
| `p6/reviewed-state.txt` | Exact Pass-6 commit and source hashes |
| `p6/native-renderer-containment/` | Repeatable source contract probe and exact-commit native CI evidence |
| `p7/` | Exact reviewed-state hashes and live HTTP authorization proof/matrix results |
| `p8/` | Exact reviewed-state hashes and retained identity-composition matrix results |
| `p9/` | Exact reviewed-state hashes, repeatable native probes and retained Linux/macOS/Windows evidence |
| `vulnerability-families.md` | Fixed classification/scoring contract and mail-client yield table |
| `yield-index/searches.jsonl` | Mail-client logical searches and active segments |
| `yield-index/findings.jsonl` | Mail-client claims, evidence, severity and composition |
| `yield-index/validate_index.py` | Local schema/referential-integrity validator |
| `yield-index/yield-summary.md` | Deterministic per-pass and cumulative score/rate calculation |

Validate the independent index from the repository root:

```sh
python3 adversarial/yield-index/validate_index.py
```

