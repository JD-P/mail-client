# Pass 5 OpenPGP operational-policy probe

This standalone probe sends five valid detached signatures through the real
`Backend::open`, certificate import/binding, MIME ingestion, rPGP verification
and built-in security-finding paths:

- a SHA-256 signature from a GnuPG-generated certificate carrying a primary-key
  revocation;
- a SHA-1 signature made by a classical RSA key;
- a SHA-256 signature whose hashed expiration subpacket expired before ingest;
- a data signature made directly by a certification-only primary key; and
- a data signature made by a revoked signing subkey on an otherwise unrevoked
  certificate.

For the primary-key revocation case, the probe follows the ordinary lifecycle:
it imports and accepts the unrevoked certificate, ingests one message, imports
the revocation update, and then ingests another message. It also demonstrates
the existing-evidence refresh and stale packet-subset reimport paths. These
were failing at the reviewed commit and are retained as regression cases.

The revoked fixture retains only the public certificate, detached signature and
signed MIME entity; no private key is present. Reproduce from the repository
root with:

```sh
CARGO_TARGET_DIR=target/p5-openpgp-policy \
  cargo run --manifest-path adversarial/p5/openpgp-policy/Cargo.toml --locked
```

To pass an independently generated transferable public certificate through
Lizard's real import boundary:

```sh
cargo run --manifest-path adversarial/p5/openpgp-policy/Cargo.toml --locked -- \
  import /path/to/certificate.pgp
```

`results.txt` records the vulnerable reviewed commit's output;
`fixed-results.txt` records the corrected policy states. GnuPG's independent
verdict for the revoked fixture is retained in `gnupg-revocation-oracle.txt`.

