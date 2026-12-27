# Parr Mail

The core idea behind this mail client came to me after I nearly got phished at work.
I received what appeared to be my employers quarterly password reset email a week or two
early and assumed I must have lost track of time. It was a startup so losing track of time
wasn't unusual, and I had gotten so used to acting on these emails that I had become
complacent about the fact they are emails and therefore easily spoofable. In my mind
they were an "internal" thing and it had not occurred to me that these emails were
being sent in that exact format to thousands of Google workspaces. Luckily I happened
to know that email is fundamentally untrustworthy, so out of caution I decided to quickly
double check that the mail was legitimate. I leaned forward so I could carefully read
the tiny print email address underneath the sender's bold and bigger print claimed name,
then recoiled in horror as I realized I had nearly fallen for a fake.

I was furious and suddenly bewildered that you could copy our password reset email
word for word, swap out the link, send it from an external email, and my only hint 
that something was wrong was if I squinted at the tiny little text that tells me the
senders actual email address. There are moments where having gotten used to something
being broken we are shaken out of our complacency and able to see the brokenness again
with fresh eyes, and it was at that moment I realized three very important things about email:

1. I am a relatively paranoid savvy professional who understands that emails are not necessarily from who the "name" field says they are from, and that you should not clink links that you find in emails if you can avoid it. I am probably in the 90th percentile or greater for understanding of how email works and that is not enough to reliably stop me from getting phished.
2. The fundamental design flaw in email that lets this happen is that emails are presented to the user as an undifferentiated stream of legitimate emails that must be acted on and adversarial mimics that must not be acted on, and if the user ever confuses the two terrible consequences can result.
3. Despite this, email clients put almost no effort into helping users distinguish between the two, and do not seem to recognize that they have any obligation to do so.

What I realized was that when you open an email inbox you must be on top of your game at all 
times. You must be in a constant state of paranoia, you must double check and triple check
the sender of every important email you receive, you must memorize a list of opsec rules 
that work against the design of the mail client and personally deprecate features like 
*clicking links(!)* to protect yourself from email's brokenness while using clients which 
unhelpfully assume that email is not broken. I realized that if you ever slip up in doing
this, if you open your email while you're distracted or you have a cold or through
circumstance a spam mail happens to align so strongly with what you expect to see that
you forego your usual caution, you will get owned and everyone will blame you for being
stupid instead of blaming email for being stupid. But email is stupid, and it is stupid
in the specific sense that typical email clients do not present a workflow which prevents
phishing if followed even in principle. In many cases, as in the handling of the name field
from unknown senders, your mail client is almost actively conspiring against you to get you
phished.

So what I have done is refactor the client design so that the default workflow is phishing
resistant and hopefully prevents phishing in principle even if followed mostly rote while you are
slightly mentally impaired by a cold or lack of sleep or other circumstances. 

Here is how it works.

## The Three Inboxes: Warm, Cold, and Spam

Most mail clients recognize two basic kinds of email, legitimate and spam.

My client recognizes three basic kinds of email: 

1. Mail from known "warm" contacts.
2. Mail from unknown "cold" contacts.
3. Spam.

Correspondingly my client has a warm ("red"), cold ("blue"), and spam inbox.
The warm inbox presents mail you want to act on from contacts in your address 
book, while the blue inbox presents mail you want to scrutinize from contacts 
not in your address book. Spam is of course spam (at least once you've trained 
your spam filter, until then you might have to rescue a legitimate mail or two). 
Senders start in the cold inbox and the intended workflow is for you to figure out
who they are, and then add them to contacts before working with them if you expect
to have an ongoing relationship with the sender. Consider the example of the password 
reset phish I described earlier. This was an email I received every three months from
a known and trusted sender, that is precisely the reason why the phish nearly worked.
Imagine if the first time I got this email, I checked with my coworkers it was legitimate,
and then added them to my address book. Then when I get the fake password reset email
I would have a first strong clue in the fact that it's in my cold inbox rather than my
warm inbox.

If you are at all familiar with how people use software in practice you are probably
thinking that this sounds great in theory but nobody habitually adds people to their
address book and they're not about to start now just because the client expects them
to. You would of course be correct, which is why I have added several features to the
cold inbox which double as both security features and intolerable friction to push you
to add senders to your address book:

1. You cannot open links from cold senders by clicking them. You must scroll to the bottom of the email and copy-paste the relevant links from a list into your browser.
2. HTML email, which is rendered by a secure Rust reimplementation of [Gecko](https://en.wikipedia.org/wiki/Gecko_(software)), is disabled in the cold inbox. I do this despite the fact that it's both Rust and process isolated with [seccomp](https://en.wikipedia.org/wiki/Seccomp) (or your platform's equivalent) because actually email should be kind of plain and ugly until you affirm that you know the sender. Instead of trying to train users to mentally adjust that the beauty of an HTML email has nothing to do with its trustworthiness, I simply align the security model with the users innate intuition by letting known senders make their mail beautiful while unknown presumed-phishers have to make plaintive appeals in plaintext, making it easier to distinguish the two mentally.
3. You cannot save or open attachments from a cold sender, because why would you want to? If you don't know or trust this person, you shouldn't be opening any file they send you.
4. You cannot load remote images from a cold sender, despite the fact that our media decoders are all Rust and also process isolated.

I have also tried to make adding contacts to the address book as simple a process as
possible. There is a button to do it from an email in the cold inbox and it's 
a two click operation unless you want to change the contacts name or other details. 
On first setup the client will try to identify frequent and recent contacts so you 
can add them quickly as a starter address book and have a functional warm inbox
right away that you add people to over time.

## Cold Inbox Workflow

(this is a good start I will write this section and more in a little bit)

# AI-Generated README

A Rust HTML/CSS email frontend feeding Mozilla WebRender + SWGL. It independently
parses the original UTF-8 HTML, applies a restricted cascade, lays out static
message content, and emits pixels plus semantic/link metadata.

The workspace also contains an independent headless mail backend crate at
`crates/mail-backend`. It uses local Turso for authoritative metadata and a
separate native Tantivy search projection rather than Turso's experimental FTS
index. It keeps exact RFC 5322 bytes in a hash-checked blob store and exposes
typed async services for accounts, folders, ingestion, messages, contacts,
search and sequenced changes. It deliberately has no dependency on this
renderer. Local frontends launch its authenticated loopback HTTP service
automatically; see [remote backend deployment](docs/remote-backend.md) for the
explicit pairing and reverse-proxy model.

Connect a [CardDAV address book](spec/carddav.md) from **Contacts → CardDAV**
in the GUI or press `s` in Contacts in the TUI. Synced addresses appear in
recipient suggestions. By default, you choose which addresses enter Warm.

This is a working initial engine, **not a finished implementation of the entire
requested profile**. All 155 requested Support/Bounded entries are mapped in
[implementation status](docs/implementation-status.md), with a machine-readable
version in `spec/implementation-status.json`. “Implemented” denotes executable
bounded behavior, not complete standards conformance. The original requested
policy and 308-entry feature audit remain separate design inputs under `spec/`.
No empirical inbox-coverage claim is made.

## Build and render

The standalone renderer host and sandbox target **Linux x86-64**. The
[macOS desktop bundle](packaging/README.md#macos-gui-bundle) has a separate
XPC launch path for the GUI reader. The [Windows desktop build](packaging/README.md#windows-gui)
uses a Less Privileged AppContainer worker. On Linux, install Rust
1.100.0, a C++ compiler, pkg-config, system FreeType development files, DejaVu
core fonts, Liberation fonts, Noto core fonts and Noto CJK fonts. Liberation
provides the Arial/Helvetica, Times and Courier
aliases used by the checked environment; those aliases fall back to the generic
DejaVu families if Liberation is absent. Noto Sans Arabic and Noto Sans CJK
provide bounded local fallback for glyphs absent from the selected face; the
worker preloads those approved files only when the source can require them.
Other platform font resolvers, language-specific CJK face selection and emoji
fallback are unfinished. No sender-supplied font files are loaded.

```sh
cargo build --locked --release
target/release/lizard sandbox-self-test
target/release/lizard render tests/fixtures/text-basic.html message.png 800 600 trace.json
```

FreeType must be discoverable through pkg-config. The build deliberately rejects
an absent system package rather than letting freetype-sys silently build its
bundled fallback. Native/font versions affect exact pixels. Cargo.lock pins the
application dependency graph; rendering sources are vendored.

`render INPUT OUTPUT [WIDTH HEIGHT TRACE SCROLL]` uses the sandboxed worker.
SCROLL is in CSS pixels. The optional trace contains the DOM, computed styles and
layout scene for diagnostics. Ordinary rendering sends only bounded semantic
metadata, avoiding the cost of full diagnostic serialization.

## Architecture and integration

The host launches a fresh disposable worker for a render job. Before untrusted
HTML/CSS/shaping/codecs/SWGL run, the worker loads approved OS font bytes, closes
inherited descriptors and installs a Linux x86-64 seccomp syscall allowlist.
Filesystem opens, networking, process exec, tracing and display/GPU access are
unavailable. Thread-style clone is constrained; clone3 returns ENOSYS so libc
uses the inspectable legacy operation. The worker also installs checked
address-space/CPU/core-dump limits. Failure to install the sandbox or limits is
an error. Namespace isolation was unavailable in this environment; this is not
Chrome's full layered sandbox.

The host owns dimensions, paths, expected RGBA length, reply limits and an
8-second wall deadline. Nonblocking pipes cover both job writes and reply reads;
errors kill and reap the child. Pixels cross as raw RGBA. The CLI receives the
full viewport and encodes PNG in the host. The desktop reader can receive fewer
complete rows after laying out the full viewport. The host validates dimensions
and interaction geometry against the returned surface and treats all child
metadata as untrusted input.
The syscall/transport/graphics adapters contain explicitly separate unsafe code.
The core/DOM/CSS/style/text/layout/resource modules forbid local unsafe Rust.

The library's `paint::Painter` retains its display list, scene, glyph resources
and WebRender caches. Call `set_scene` after layout and `frame(scroll_app_units)`
for scrolling; layout and initialization do not repeat for each frame. The CLI
is deliberately a one-shot conformance tool. A client embedding this API should
keep it inside a message worker and discard that worker between messages; a
persistent interactive IPC session is not implemented by the CLI yet.

The Parr Mail renderer has no account/credential store, MIME reader, network
fetcher, mailbox/application UI, OS link launcher or send-mail API. The
separate backend crate owns those mail concerns: local state and search,
credential-provider boundaries, IMAP synchronization, SMTP submission, MIME,
security evidence and data lifecycle. Resources must still be explicitly
supplied to each render job, or be allowed literal raster data.
External/CID resource keys confer no fetching authority. Link fragments,
logical readable text and scoped accessibility labels/roles are emitted for
integration. Trusted focus indication, canonical destination display, validated
user-gesture navigation/compose actions and native accessibility/selection UI
belong to the surrounding application. Development `worker` mode is explicitly
unsandboxed; normal `render` uses `worker-stdio` through the host transport.

## Independent Gecko conformance

```sh
python3 -m pip install -r requirements-oracle.txt
python3 tools/bootstrap.py --only firefox
python3 tools/bootstrap.py --only geckodriver
python3 tools/conformance.py --binary target/release/lizard \
  --firefox .tools/firefox/firefox --geckodriver .tools/geckodriver
```

The bootstrap verifies pinned archive SHA-256 checksums from
`spec/toolchains.json` before extraction. The oracle requires stock Firefox
160.0 build 20261104181552 and geckodriver 0.37.1, forces SWGL, fixes DPR/fonts
and blocks document scripts and external HTTP/S through its test preferences.
It loads original fixture files directly. Parr Mail never preprocesses input for
Gecko. Raw source hashes, independent DOM/layout traces, screenshots, diffs and
an HTML report are saved under `results/conformance`.

The runner classifies each case as `EXACT`, `EQUIVALENT`, `MATERIAL` or
`UNSAFE`. The hard gate requires matching independently parsed DOMs, exact
app-unit geometry for element boxes Parr Mail emits, exact canonical painted-text
line coverage and actionable-link traces, a valid bounded worker-output
contract, exact alpha, and exact pixels outside any annotated raster-media
region. DOM checks include node kinds,
attributes and tree relationships. Missing element boxes remain outside
geometry probe coverage. See [the conformance contract](spec/render-conformance.md).

Seven isolated raster-media fixtures explicitly allow RGB differences only
inside fixed fixture-authored image rectangles. The current policy permits at
most 1/255 per channel in flat fields, 32/255 within one pixel of a
reference-derived image edge, and 3/255 mean error in each channel over a
rectangle. These are test-policy allowances for media filtering/compositing,
not a claim of bit-equivalent media rendering. No rectangle or edge is inferred
from Parr Mail's output or an observed diff. All surrounding pixels remain exact,
as do DOM, text/link trace, alpha and geometry. The report separates exact
passes from equivalent media cases and retains the original diffs.
`--strict-images` disables those allowances. The 1:1 PNG control has no
allowance, and the Rust source-pixel test checks decoded RGBA.

The runner exits nonzero if cases still fail the selected policy.
`--reuse-oracle` checks raw bytes, viewport, oracle code and font/FreeType
fingerprints. A small synthetic fixture passing does not establish property-wide
or inbox coverage. Test the comparison policy itself with
`python3 -m unittest discover -s tools -p 'test_*.py'`.

The deterministic differential fuzzer explores combinations within the
requested email-rendering profile. In addition to focused layout families, it
builds bounded recursive documents that combine tables, inline content, local
links, literal images, lists, floats and bidirectional text. A second family
mutates reviewed, sanitized production-template seeds under `tests/fuzz-seeds`.
The generated bytes remain inert and are supplied independently to both
renderers:

```sh
python3 tools/fuzz_conformance.py --binary target/release/lizard \
  --firefox .tools/firefox/firefox --geckodriver .tools/geckodriver \
  --cases 512 --viewports 320x240 360x260 600x480 800x600 \
  --minimize 12 --output results/conformance-fuzz
```

The composition and template factors use deterministic all-pairs plans. The
JSON/HTML reports state achieved pairwise coverage, family-by-viewport coverage
and observed feature-pair diversity; `--min-pairwise-percent` can gate a run.
`--seed` and `--start` make campaigns replayable and shardable, while a complete
family block rotates to the next viewport. `--width`/`--height` retain the old
single-viewport replay mode.

Passing random cases are discarded by default. Failures, independent traces,
images, canonical text/link traces, output-contract results, exact environment
hashes and `findings.json` are retained. The
structure-aware reducer can remove complete generated subtrees, text spans, CSS
rules, attributes and declarations; pixel-only failures are minimized alongside
DOM, geometry, trace, unsafe-output, crash and timeout failures. It preserves
the exact failure bucket by default; `--minimize-scope kind` deliberately peels
stacked compositional faults even when the first differing node changes.
`--fail-on crash` supports
discovery campaigns where known visual differences should be reported without
making the job permanently red. Minimized failures that remain relevant across
campaigns live in `tests/fuzz-corpus` until promoted to the fixture manifest.

`.github/workflows/renderer-fuzz.yml` runs four independent 512-case seeds every
week against the pinned Gecko build and uploads all findings. This is still a
bounded grammar and a small reviewed seed corpus, not a claim of exhaustive CSS
or empirical-inbox coverage.

Both rendering source sets use Firefox tag `FIREFOX_160_0_RELEASE`, Git revision
`2887d9de1f69c0e9776413da80e7ba0d1225dd9b`; the official binary records Mercurial
revision `d84e7a6936554efe26097d9d9b24a0e11330e630`. Run
`python3 tools/check_upstream.py` to check the 245 pinned rendering files and
reject unexpected files. Reviewed conformance patches are separately hashed and
explained in `spec/webrender-local-patches.json`; standalone Cargo/Glean
adjustments are hashed in `spec/standalone-adapters.json`.

## Verus and checks

```sh
rustup toolchain install 1.99.1 --profile minimal
python3 tools/bootstrap.py --only verus
.tools/verus-x86-linux/verus --crate-type lib src/verified.rs
.tools/verus-x86-linux/verus --crate-type lib crates/verified-kernel/src/lib.rs
.tools/verus-x86-linux/verus --crate-type lib vendor/lizard-http1-kernel/src/lib.rs
cargo test --locked --release
cargo fmt --package lizard --check
python3 tools/check_upstream.py
```

Six executable renderer-kernel functions in `src/verified.rs` and ten shared
mail-security functions in `crates/verified-kernel/src/lib.rs` pass Verus
0.2026.11.02.8bf68ee. They cover the original geometry/raster/table invariants
plus exact resource charging, OpenPGP read windows, heuristic cost arithmetic,
storage reservations, thread trust admission and SMTP/IMAP transition graphs.
The verifier reports 26 obligations in those application kernels and another
76 in the vendored strict HTTP/1 parser and framing kernel, all with zero
errors. Cargo erases contracts from those same definitions; no duplicate model
bodies, `assume`, `admit` or `external_body` are used. See
[verification boundaries](docs/verification.md).

The remainder is ordinary Rust, arranged around indexed owned arenas, explicit
budgets, typed lengths and fixed-point geometry for later contracts. Parsing,
shaping/Unicode, codecs, native fonts, WebRender/SWGL, serialization, OS adapters
and their specifications are not verified. This is not a proof of whole-engine
security, layout equivalence, termination, memory bounds or availability.

## Known conformance gaps

The retained report includes a one-app-unit table column distribution difference,
image upsampling/filter differences, native list
markers, rounded/mixed borders, skip-ink and subpixel text/ellipsis details,
gradient/opacity rounding, and other cases listed in implementation status.
Table border groups/joins, some inline formatting and opacity, percentage-height
interactions, complete decoration styles, arbitrary Boolean media grammar,
language/font fallback and application accessibility/navigation need more work.
Resource exhaustion returns an error; a trusted readable fallback UI is an
application responsibility.

Third-party rendering sources retain their Mozilla Public License notices;
Parr Mail's own code is MIT licensed. To create a source/results archive, run
`python3 tools/package.py /path/to/lizard-source.zip`.

## Mail-client releases

The terminal mail client is released separately from this graphical renderer.
Tagged builds publish a portable Linux x86-64 musl tarball, a Debian package,
an RPM package and `SHA256SUMS`. Each payload contains one matched set of the
interactive client and its HTML-render, IMAP-sync and ZIP-inspection workers;
the workers are never offered as independently versioned downloads. The build
is performed twice at different paths in a network-isolated, digest-pinned
container and every output byte must match before publication. See
[`packaging/README.md`](packaging/README.md) for layouts and verification.

For fresh-worker timing on one allowed CPU, run
`python3 tools/benchmark.py --one-cpu --binary target/release/lizard`.
Add `--firefox .tools/firefox/firefox --geckodriver .tools/geckodriver` for the
matched Gecko comparison. The report keeps persistent-browser message latency
separate from complete Gecko cold startup, records Parr Mail's disposable-worker
time separately from total CLI wall time, and measures process-tree PSS in
dedicated passes so memory sampling does not perturb latency samples. The
output documents the cloud-hardware and WebDriver/screenshot limitations.
