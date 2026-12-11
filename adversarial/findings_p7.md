# Pass 7 — HTTP authorization and credential-class review

- **Date:** 2026-12-10.
- **Subject:** clean `main` commit
  `3629c3f332e43f3369db6f917f2f70fe95161ce5` before Pass-7 changes.
  Exact baseline hashes are retained in `adversarial/p7/reviewed-state.txt`.
- **Focus:** whether every HTTP operation is reachable by exactly the intended
  credential class: unauthenticated, remote ReadOnly, remote ReadWrite, remote
  Admin, or the private local startup credential.
- **Method:** complete generated and manual route inventory; semantic review of
  request/response types, credential and provider-evidence flows, read-side
  effects and device administration; a live five-class authorization matrix;
  durable profile hashing and change-cursor checks; concurrent pairing and
  revocation review; and two end-to-end adversarial regressions.
- **Disposition:** **P7-A and P7-B are confirmed and remediated in this
  worktree.** One harmless under-grant was corrected. No password, OAuth token,
  private-key byte or local HTTP bearer-token disclosure was found.

---

## 1. Executive summary

| # | Finding or observation | Disposition | Class |
|---|---|---|---|
| **P7-A** | A paired remote ReadWrite device can call `messages/ingest[_batch]` with a caller-selected remote account/folder/UID identity, causing attacker-authored `Authentication-Results` to be treated as evidence from that account's trusted delivery provider. | **Confirmed and scored; remediated.** Ingestion is now local-only and the regression requires 403 plus no state change. | **high integrity violation** |
| **P7-B** | Authorization occurs before reading the body and is not revalidated, so a device can pre-stage an incomplete write, be revoked, finish the body, and commit afterward. | **Confirmed and scored; remediated.** The exact grant is revalidated after complete bounded body receipt and before dispatch. | **medium authority bypass** |
| P7-C | `openpgp/export_public_certificate` required Write even though it returns only public certificate bytes. | Confirmed under-grant; corrected to Read, **unscored** because it denies rather than grants authority. | Authorization availability/ergonomics |
| P7-D | Read clients receive opaque credential references and configured GnuPG-home/card metadata as part of normal account/provider objects. | Retained as an explicit boundary decision, **unscored**: no credential value or private-key material is serialized, and ReadOnly is currently a full mailbox-client role. | Metadata exposure |

The live matrix covers all 185 catalogued operations, all 22 operations in the
manual special dispatcher, all 15 IMAP/CalDAV engine operations, and all three
device-management operations. It tests every credential class and fails if a
new manually dispatched route is added without an inventory entry. After the
two fixes, all eight focused HTTP tests pass, the backend all-target check
passes, the matrix leaves the change cursor and durable profile files
unchanged, and unknown routes remain unavailable.

---

## 2. P7-A — ordinary remote write authority can forge delivery provenance

### 2.1 The boundary grants an ingestion primitive, not just mail edits

At the reviewed commit, `messages/ingest` and `messages/ingest_batch` were
classified `Write`. `Write` is granted to both ReadWrite and Admin remote
devices. Their wire type is the public `IngestMessage`, which contains both
exact caller-controlled RFC 5322 bytes and an optional `RemoteMessageIdentity`:

- account and folder IDs;
- IMAP UID validity, UID, flags and modification sequence; and
- a caller-selected receive timestamp and user spam classification.

That type is appropriate inside the trusted IMAP/import pipeline. It is not an
ordinary client-side mailbox mutation. The receiving account determines which
`Authentication-Results` authserv-ids Lizard trusts. Supplying a remote
identity therefore crosses a distinct provenance boundary.

The official remote GUI/TUI synchronize with `imap/sync_once`; they do not
need a generic remote ingestion call. Local test fixtures and local import do,
and the private startup credential can retain it.

### 2.2 Dynamic proof reaches the actual evidence decision

The regression constructed a real IMAP account configured to trust
`mx.provider.example`, a remote INBOX folder, and a paired ReadWrite device.
The device posted a complete `IngestMessage` whose raw header claimed:

```text
Authentication-Results: mx.provider.example;
 dkim=pass header.d=example.com; dmarc=pass header.from=example.com
```

Its `RemoteMessageIdentity` named the configured account/folder and a fresh
IMAP UID. The baseline returned `200 OK`. A diagnostic run loaded the saved
message and found `AuthenticationResultsTrust::Trusted`; the backend change
cursor advanced.

The device was already paired, but it was granted ordinary mailbox-write
authority, not the right to claim that bytes arrived through a particular
receiving provider. That distinction matters because Lizard deliberately uses
delivery-time provider evidence to avoid false interstitials when historical
DKIM keys are unavailable.

### 2.3 Impact, score and remediation

- **Primary family:** `integrity_violation`.
- **Impact:** a malicious or compromised ReadWrite client can manufacture mail
  whose provider authentication is presented as trusted for any configured
  account/folder it can enumerate. It can also choose remote UID identity and
  user-classification state. The attack does not reveal the mail credential,
  and the device already has full mailbox read/write access.
- **Severity:** **high**. The primitive subverts a phishing-resistance evidence
  boundary and persists the forged item in the user's mailbox view. Requiring a
  previously paired ReadWrite credential prevents critical scope.
- **Unintended behaviors:** one: a trusted ingestion/provenance type is exposed
  under the general remote Write permission.

`messages/ingest` and `messages/ingest_batch` are now `Local`. The private
per-process startup credential retains them; every remote role, including
Admin, receives 403. Remote synchronization continues through the isolated
IMAP/CalDAV operations, which construct provenance inside the trusted path.

`remote_devices_cannot_assert_message_delivery_provenance` retains the full
account, folder and forged-header setup, requires 403, and verifies the change
cursor is unchanged.

---

## 3. P7-B — revoked devices can complete pre-authorized bodies

### 3.1 Authorization precedes the attacker-controlled delay

The reviewed server authenticated the bearer token as soon as Hyper produced
a complete request head. It then spent up to 30 seconds collecting the bounded
body before dispatch, without consulting the device table again. Revocation
deleted the device row immediately and blocked new requests, but an authorized
device could keep incomplete bodies open in advance.

After revocation, completing such a body used the cached `(Access, local)`
pair. The gap covered ordinary writes and device-admin operations, including
mail deletion, sending/queue changes, filter actions and account
administration for Admin credentials.

### 3.2 Dynamic reproduction

`revocation_invalidates_a_request_whose_body_is_still_arriving` uses reqwest's
supported streaming-body implementation:

1. pair a ReadWrite device and a separate Admin audit device;
2. start a valid `contacts/add` request with an exact Content-Length;
3. stall the body stream after the request reaches the server;
4. revoke the ReadWrite device through the trusted local `Devices` handle;
5. release the complete body; and
6. inspect the reply and backend change cursor.

The baseline returned `200 OK` where the test required 401, and the contact
committed after revocation. A discarded raw-TCP prototype returned no response
because of unreliable framing; it is explicitly not evidence. The streaming
reqwest reproduction was deterministic.

### 3.3 Impact, score and remediation

- **Primary family:** `authority_bypass`.
- **Impact:** a compromised paired device anticipating revocation can retain a
  bounded window of mutation authority for pre-staged requests after the user
  revokes it. Default ReadWrite authority currently includes permanent
  deletion; Admin can also modify accounts and devices.
- **Severity:** **medium**. The attacker must already possess a valid paired
  credential, must stage requests before revocation, and is bounded by the
  concurrent request/body budgets and 30-second deadline. It is nevertheless a
  direct failure of the revocation boundary.
- **Unintended behaviors:** one: a grant acquired from headers remains
  authoritative across an attacker-controlled body interval despite revocation.

The server now retains the presented token and access class in a `Grant`. It
authenticates at admission, collects the body under existing resource limits,
and authenticates the same token again immediately before dispatch.
Device-management bodies cross the same check, and the stored access must
still exactly match the admitted class. The regression now receives 401 and
the audit cursor remains unchanged.

This gives revocation a precise boundary: incomplete requests do not survive
revocation; an operation already executing when revocation occurs retains
ordinary in-flight semantics. Eliminating the latter race would require every
backend transaction to participate in device revocation and is not normal HTTP
revocation behavior.

---

## 4. Complete permission matrix

The source-derived catalogue had this baseline split:

| Permission | Operations | Unauthenticated | ReadOnly | ReadWrite | Admin | Local startup |
|---|---:|---:|---:|---:|---:|---:|
| Read | 81 | deny | allow | allow | allow | allow |
| Write | 77 | deny | deny | allow | allow | allow |
| Local | 17 | deny | deny | deny | deny | allow |
| Admin | 10 | deny | deny | deny | allow | allow |

P7-A moves two operations from Write to Local. Public-certificate export moves
Write to Read. The remediated split is therefore Read 82, Write 74, Local 19
and Admin 10.

The retained test also inventories routes outside the macro:

- 22 special operations: six read, three write, seven strictly local and six
  local-or-Admin account/credential configuration calls;
- 15 engine operations: two ReadOnly-safe IMAP state queries, eight IMAP write
  operations including initial import, and five CalDAV write/sync operations;
- three remote Admin-only device operations.

For each route the test sends a complete but invalid argument shape. Permission
checks occur before argument decoding, so denied calls must return exactly 403,
while allowed calls must reach decoding rather than return 401, 403 or 404.
This exercises the live dispatcher without performing a permitted mutation.
The test then verifies the change cursor and a SHA-256 snapshot of all durable
profile files. It excludes only Turso's WAL/shared-memory bookkeeping bytes,
which change during a read-only reopen; the durable database remains hashed
and logical mutation is separately covered by the cursor.

The manual inventory cannot silently rot: a test parses literal routes from
the special dispatcher and engine macro and requires exact set equality with
the matrix.

---

## 5. Negative results and policy decisions

### 5.1 No serialized secret values

ReadOnly can read the mailbox, raw messages, attachments, contacts, drafts,
outbox state, calendars, account settings, provider descriptions and change
events. That is the intended meaning of a full read-only mail client.

Account, SMTP and calendar structures include opaque credential-store
references. OpenPGP providers include fingerprints, configured GnuPG home and
YubiKey card serial. Static response/event review found no serialization of:

- IMAP/SMTP/CalDAV passwords;
- OAuth access or refresh tokens;
- software OpenPGP secret-key bytes or passphrases;
- the local startup token; or
- another paired device's bearer token.

Opaque references cannot be resolved by ReadOnly/ReadWrite operations;
credential-bearing configuration requires Admin and returns only the public
configured object. Local paths/card identifiers are a privacy detail, but are
retained as an explicit full-profile-read boundary rather than misclassified
as a secret/account-takeover finding.

### 5.2 Read operations and side effects

The Read catalogue was traced through implementations. Rule/heuristic
previews implement no applications/findings; IMAP state calls are database
reads; event reads do not acknowledge or delete events. Storage usage walks
the profile and refreshes process-local accounting but persists no mailbox
mutation. No ReadOnly call was found that performs a mail, account, credential,
device or remote-server mutation.

Some previews can scan much of a large mailbox. A paired ReadOnly device can
consume work by repeatedly invoking them, as it can with search/list/raw calls.
Existing global concurrency, resident-byte and response budgets bound
concurrency and memory, but there is no per-device CPU/rate quota. This is an
authenticated-client resource-policy question, not a unique authority bypass.

### 5.3 Pairing, administration and explicit broad Write policy

Pairing redemption remains the only unauthenticated state-changing endpoint.
It consumes the previously selected 64-bit, one-use, 15-minute invitation in
an immediate transaction; the concurrent redemption test shows only one call
succeeds. That explicit architecture decision is not reopened as a finding.

Only Admin can invite, list or revoke devices over HTTP. Local mode does not
expose those routes; local operator commands use the trusted profile path.

Default ReadWrite devices retain sending, organization, rule, mailbox mutation
and permanent-deletion authority. The user previously made this an explicit
temporary policy decision pending richer permissions, so this pass does not
relabel it as an authorization defect.

### 5.4 One under-grant

`openpgp/export_public_certificate` was catalogued Write even though it returns
only public transferable certificate bytes and the GUI offers export as a read
action. It is now Read. This improves correct ReadOnly behavior but adds no
adversarial yield.

---

## 6. Validation

Exact output and baseline/fixed contrasts are retained in
`adversarial/p7/http-authorization-results.txt`.

```text
cargo test -p lizard-mail-backend --test http_api -- --nocapture
test result: ok. 8 passed; 0 failed

cargo check -p lizard-mail-backend --all-targets
Finished `dev` profile

git diff --check
(no output)
```

The initial host had a 17 GiB stale development target and exhausted its 32
GiB overlay during compilation. Only reproducible development-profile build
artifacts were cleared with `cargo clean --profile dev`; the focused suite was
then rebuilt from source. That infrastructure failure is not a product result.
