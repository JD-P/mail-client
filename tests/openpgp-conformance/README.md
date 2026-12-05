# OpenPGP differential conformance harness

This test-only crate compares rPGP with GnuPG, GopenPGP, and OpenSSL-backed
Sequoia. It lives outside the application workspace so its oracle tools and
deterministic entropy hook stay test-only.

## SOP interoperability

The Stateless OpenPGP Protocol (SOP) tests give each implementation the
original binary signatures, certificates, and ciphertext from the other.
Both directions check detached signature verification and exact recovery of
the original plaintext from SEIPDv2 ciphertext. Each profile covers empty
and binary inputs, including a payload larger than rPGP's AEAD chunk size.

- RFC 9580 uses v6 Ed25519 and X25519 keys.
- RFC 9980 uses v6 ML-DSA-65+Ed25519 and ML-KEM-768+X25519 hybrid keys.

Build gosop with Go 1.24.2 or newer from the pinned commit that adds RFC 9980
profiles. Build sqop with OpenSSL 3.5 or newer, using its development headers.
The sqop build also needs pkg-config, libclang, and SQLite development files.

```sh
go install github.com/ProtonMail/gosop@fde86e891afee69ff0a0b10cc64076dc26c75c98
cargo install sequoia-sop --version 0.38.0 --locked --no-default-features \
  --features cli,crypto-openssl --bin sqop
```

Run the SOP comparisons with both binaries on your PATH, or set
`OPENPGP_CONFORMANCE_GOSOP` and `OPENPGP_CONFORMANCE_SQOP` to their paths.
The tests check the reported backends and require both profiles to pass.

```sh
cargo test --manifest-path tests/openpgp-conformance/Cargo.toml --locked \
  --test sop -- --ignored --nocapture
```

## Deterministic GnuPG matrix

The exact-output comparison gives GnuPG and rPGP the same semantic inputs and
the same random byte stream. It covers three operations.

- RSA-3072 with SHA-256 detached signatures.
- RSA-3072 PKCS#1 v1.5 session-key wrapping.
- AES-256 OpenPGP CFB with an integrity-protected SEIPDv1 container.

GnuPG 2.4.7 emits LibrePGP v5 packets with `--force-aead`. The SOP comparisons
cover RFC 9580 SEIPDv2.

The C interposer deliberately destroys GnuPG's randomness.  Its constructor
terminates the process unless the harness supplies the exact test-only opt-in
value.  Never preload it outside this harness.

The exact-output test requires Linux, a C compiler, and exactly GnuPG 2.4.7.
It is ignored during ordinary project tests:

```sh
cargo test --manifest-path tests/openpgp-conformance/Cargo.toml --locked
cargo test --manifest-path tests/openpgp-conformance/Cargo.toml --locked \
  --test differential -- --ignored --nocapture
```

Set `OPENPGP_CONFORMANCE_GPG` or `CC` to override the executable paths.
With all three oracles installed, run the complete suite with
`cargo test --manifest-path tests/openpgp-conformance/Cargo.toml --locked -- --include-ignored`.

## Differential fuzzer

Install `cargo-fuzz`, then run the fuzzer from its manifest directory.  The
harness generates one disposable RSA key per fuzzer process and reuses it for
all cases.  Each input selects a primitive, a deterministic random-stream
offset and up to 8 KiB of payload.  GnuPG is executed once per case, so this is
an intentionally slow fuzzer; use a single worker and retain its corpus.

```sh
cargo install cargo-fuzz --locked
cd tests/openpgp-conformance/fuzz
cargo fuzz run differential --sanitizer none -- \
  -max_len=8194 -timeout=30 -workers=1
```

`--sanitizer none` lets the pinned stable Rust toolchain build the target.  A
nightly toolchain may instead use libFuzzer's supported sanitizers.

The fuzzer treats any GnuPG failure or byte mismatch as a crash and preserves
the reproducing input in `fuzz/artifacts/differential/`.
