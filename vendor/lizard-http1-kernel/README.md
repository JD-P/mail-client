# lizard-http1-kernel

This vendored package is the portable HTTP/1 security-kernel subset extracted
from `JD-P/httpd-rs` commit
`3a61f6e7907ad0bfd58f0b7624fd8e2785328e78` (2026-12-09).

It intentionally contains only single-source executable Verus definitions for:

- strict HTTP/1.0 and HTTP/1.1 request-head parsing;
- unambiguous `Content-Length` / `Transfer-Encoding` framing;
- chunk-size, extension, trailer, and framing-overhead admission; and
- token and field-value validation.

It does not contain networking, TLS, Apache configuration, filesystem access,
proxying, or operating-system adapters. Lizard uses the parser both as an
independent differential oracle for Hyper and as the live request-head
admission boundary before Hyper. The package is kept separate so its API and
proof boundary can be evaluated before proposing a generic upstream crate
name.

The executable bodies are the bodies checked by Verus. Do not substitute a
separately maintained runtime implementation or proof model.

The extracted code remains licensed under Apache License 2.0. See `LICENSE` and
`NOTICE`.
