# Mail-client adversarial yield — Passes 1–12

This summary covers only the Lizard mail-client index. No httpd-rs search,
finding, duration or point total is included.

Both confirmed Pass-1 findings were remediated by
`562aea7d3b29ec64c6e65851137caf557b01750b`. The yield calculation is a
historical measure of confirmed defects and therefore does not remove fixed
findings. Pass-2 P2-A was remediated by
`4d1ab6614bfcb103edb2d8cd721f63fdef0e96a4`. Pass-3 P3-A is confirmed at the
reviewed commit and was not remediated there; a disposable-copy verification
of the proposed fix is retained with the Pass-3 harness.
Pass-4 P4-A was unremediated in the reviewed dirty worktree and was
subsequently remediated by
`dc4355ec56bc0e32a51f32dee97a97e5b48b3b2b`. P4-C was retained as an
unscored candidate during the same search, then dynamically confirmed and
remediated in the 2026-12-10 continuation. The initial Pass-4 segment begins
only at the first recoverable documentation action after the source review,
and the continuation begins at the first retained benchmark-source timestamp,
so its duration is still a lower bound and its per-hour rates are
correspondingly upper bounds.
Pass-5 P5-A is unremediated at its reviewed commit: the received-signature
path promotes rPGP primitive success to saved-contact trust without enforcing
the exact signing component's operational eligibility. Its retained segment
also begins after source review had started, so its duration is a lower bound.
Pass 6 found no confirmed malicious-email escape from the Windows LPAC or
macOS XPC/Seatbelt native renderer boundaries. Its four hardening/coverage
observations do not add historical yield points. The retained segment again
begins after source review had started.
Pass 7 confirmed two HTTP authorization defects: a high integrity violation
in generic remote ingestion provenance and a medium post-revocation authority
gap for incomplete request bodies. Both were remediated in the Pass-7
worktree. Its retained segment begins after initial source review/harness work,
so its duration is a lower bound.
Pass 8 confirmed a medium sender-identity integrity failure and a medium
provider-evidence cryptographic-trust failure. Both were remediated in the
Pass-8 worktree and retained in a whole-backend mutation matrix. Its retained
segment begins after initial source review, so its duration is a lower bound.
Pass 9 confirmed two high attachment-filesystem authority bypasses: the
active-content gate did not model native path/handler/archive semantics, and
exports omitted Windows/macOS Internet-origin provenance. Both were
remediated and exercised on native Linux, macOS and Windows runners. Its
retained segment begins after initial source review, so its duration is a
lower bound.
Pass 10 confirmed a medium information-disclosure defect: editing an
account's IMAP endpoint or a calendar account's CalDAV origin preserves and
reuses the stored credential, so the next synchronization presents the old
secret to the new server. It also confirmed a low integrity residual: the
reader's HTML sanitizer and wire validator omit directional marks that the
client-wide `safe_text` predicate removes. Neither finding was remediated in
this pass, and the reviewed checkout was not modified. Its retained segment
begins at harness session creation after the prompt, so its duration is a
lower bound and its per-hour rates are upper bounds.
Pass 11 confirmed a medium device-credential disclosure during remote-backend
downtime, a high authenticated long-operation admission denial of service, and
a high unauthenticated pairing-body admission denial of service. All three
were remediated in the Pass-11 worktree. Its retained segment begins at the
first explicit UTC timestamp after pulling and source review had already
started, so its duration is a lower bound and its rates are upper bounds.
Pass 12 confirmed one medium integrity violation: the JMAP adapter persists
the standard Junk mailbox role but does not translate it into common
provider-spam evidence. It was remediated after review. The retained segment begins
at the first explicit UTC timestamp after pulling and source review had
already started, so its duration is a lower bound and its rates are upper
bounds.

## Formula

For each confirmed unique finding:

```text
adjusted points = impact weight × 2^(1 - unintended behavior count)
```

Impact weights are low `1`, medium `10`, high `100`, critical `1000` and
catastrophic `10000`. Search yield divides totals by all completed active
search time, including zero-finding searches.

## Pass-1 calculation

The retained segment runs from `2026-11-19T07:39:20.289Z` (first recoverable
local task action; the UI prompt was earlier but unavailable) through
`2026-11-19T08:12:57.796Z`, or 2,017.507 seconds / **0.560419 hours**.

| Claim | Severity | Behaviors | Factor | Adjusted points |
|---|---:|---:|---:|---:|
| P1-A | high (100) | 1 | 1.0 | 100.0 |
| P1-B | low (1) | 1 | 1.0 | 1.0 |
| **Total** |  |  |  | **101.0** |

- Confirmed findings per search-hour: **3.57**
- Adjusted points per search-hour: **180.22**

Pass 1 alone was not a trend. These rates are retained for reproducible
comparison, not as an estimate of vulnerabilities remaining.

## Pass-2 calculation

The recoverable Pass-2 segment runs from `2026-11-19T17:17:29.000Z` through
`2026-11-19T17:27:49.724Z`, or 620.724 seconds / **0.172423 hours**. The user
prompt and initial static analysis preceded the first timestamp by an
unavailable interval after context compaction, so this duration is a lower
bound and its per-hour rate is correspondingly an upper bound.

| Claim | Severity | Behaviors | Factor | Adjusted points |
|---|---:|---:|---:|---:|
| P2-A | high (100) | 1 | 1.0 | 100.0 |
| **Pass-2 total** |  |  |  | **100.0** |

- Confirmed findings per recoverable search-hour: **5.80**
- Adjusted points per recoverable search-hour: **579.97**

## Pass-3 calculation

The recoverable Pass-3 segment runs from `2026-11-20T23:22:03.447Z` (harness
session creation; the user prompt preceded it) through
`2026-11-21T00:51:56.982Z`, or 5,393.535 seconds / **1.498204 hours**. The
pre-compaction interval of the same logical search is not recoverable, so this
duration is a lower bound and its per-hour rate is an upper bound.

| Claim | Severity | Behaviors | Factor | Adjusted points |
|---|---:|---:|---:|---:|
| P3-A | medium (10) | 1 | 1.0 | 10.0 |
| **Pass-3 total** |  |  |  | **10.0** |

- Confirmed findings per recoverable search-hour: **0.67**
- Adjusted points per recoverable search-hour: **6.67**

Pass-3 resource accounting (harness session counters when the index records
were written; the same budget covers the scored finding and every
zero-finding probe, including the unscored P3-B observation): 896,727 input
tokens, 75,647 output tokens, 127,906 reasoning tokens, 109,479,296
cache-read tokens, 0 cache-write tokens — 1,100,280 billed tokens in total.
The harness-recorded session cost is **$1.974953**; a recomputation at the
listed model prices ($0.15 per million input, $0.60 per million output,
$0.003 per million cache read) is **$0.585079**, and the harness value is
authoritative.

## Pass-4 calculation

The two recoverable Pass-4 segments total 6,218.001 seconds / **1.727222
hours**. The first runs from `2026-12-09T00:13:07.287828Z` (first retained
documentation timestamp; the prompt and source audit were earlier but
unavailable) through `2026-12-09T00:16:58.110263Z`, or 230.822 seconds. The
measurement/remediation continuation runs from
`2026-12-10T07:45:08.483777Z` (first retained benchmark-source timestamp)
through `2026-12-10T09:24:55.662574Z`, or 5,987.179 seconds. Both are lower
bounds; the rates below must not be compared naively with earlier passes.

| Claim | Severity | Behaviors | Factor | Adjusted points |
|---|---:|---:|---:|---:|
| P4-A | high (100) | 1 | 1.0 | 100.0 |
| P4-C | medium (10) | 1 | 1.0 | 10.0 |
| **Pass-4 total** |  |  |  | **110.0** |

- Confirmed findings per recoverable search-hour: **1.16**
- Adjusted points per recoverable search-hour: **63.69**

The IMAP-worker credential/profile boundary, OpenPGP work scaling, GnuPG
containment, Reply-To confirmation and dependency advisories remain unscored.
The OpenPGP candidate was proactively bounded and the optional GnuPG adapter
was hardened in the 2026-12-10 follow-up; remediation does not retroactively
turn an unconfirmed observation into a scored finding.

## Pass-5 calculation

The recoverable Pass-5 segment runs from `2026-12-10T10:26:43.000000Z`
through `2026-12-10T11:00:02.186350Z`, or 1,999.186 seconds / **0.555330
hours**. Initial source review preceded the first recoverable timestamp, so
this duration is a lower bound and its rates are upper bounds.

| Claim | Severity | Behaviors | Factor | Adjusted points |
|---|---:|---:|---:|---:|
| P5-A | high (100) | 1 | 1.0 | 100.0 |
| **Pass-5 total** |  |  |  | **100.0** |

- Confirmed findings per recoverable search-hour: **1.80**
- Adjusted points per recoverable search-hour: **180.07**

Certificate subset rollback, stale OpenPGP evidence, outbound component-role
selection, third-party certifications, designated revokers, default-key
zeroization and GnuPG decryption attribution remain unscored. They are
retained in the Pass-5 report without being multiplied into separate claims.

## Pass-6 calculation

The recoverable Pass-6 segment runs from `2026-12-10T20:38:41.000000Z`
through `2026-12-10T20:53:50.000000Z`, or 909 seconds / **0.252500 hours**.
Initial source inspection preceded the first timestamp, so this duration is a
lower bound.

Pass 6 contains **zero confirmed unique findings** and contributes **0.0
adjusted points**. Same-UID macOS XPC admission, persistent Windows
AppContainer state, the consent-gated remote-image deputy channel and optional
exploit-mitigation/test improvements remain explicitly unscored.

- Confirmed findings per recoverable search-hour: **0.00**
- Adjusted points per recoverable search-hour: **0.00**

## Pass-7 calculation

The recoverable Pass-7 segment runs from
`2026-12-10T23:25:32.265384Z` through
`2026-12-11T00:00:08.848109Z`, or 2,076.583 seconds / **0.576829 hours**.
Initial source inspection and harness editing preceded the first retained
build timestamp, so this duration is a lower bound.

| Claim | Severity | Behaviors | Factor | Adjusted points |
|---|---:|---:|---:|---:|
| P7-A | high (100) | 1 | 1.0 | 100.0 |
| P7-B | medium (10) | 1 | 1.0 | 10.0 |
| **Pass-7 total** |  |  |  | **110.0** |

- Confirmed findings per recoverable search-hour: **3.47**
- Adjusted points per recoverable search-hour: **190.70**

The public-certificate export under-grant, opaque credential-reference/provider
metadata exposure and authenticated-client preview cost are retained unscored.

## Pass-8 calculation

The recoverable Pass-8 segment runs from
`2026-12-11T00:16:40.212437035Z` through
`2026-12-11T01:17:04.632340589Z`, or 3,624.420 seconds / **1.006783
hours**. Initial source inspection preceded the first retained timestamp, so
this duration is a lower bound.

| Claim | Severity | Behaviors | Factor | Adjusted points |
|---|---:|---:|---:|---:|
| P8-A | medium (10) | 1 | 1.0 | 10.0 |
| P8-B | medium (10) | 1 | 1.0 | 10.0 |
| **Pass-8 total** |  |  |  | **20.0** |

- Confirmed findings per recoverable search-hour: **1.99**
- Adjusted points per recoverable search-hour: **19.87**

The live-evidence opening gate correction is retained with P8-B rather than
scored separately. Ambiguous From syntax, Sender/Reply-To mismatches, encoded
words, IDN spelling, lists, ARC and untrusted or duplicate provider evidence
produced no additional unique finding in the retained matrix.

## Pass-9 calculation

The recoverable Pass-9 segment runs from
`2026-12-11T02:04:55.689003695Z` through
`2026-12-11T02:56:07.777600206Z`, or 3,072.089 seconds / **0.853358
hours**. Initial source inspection preceded the first retained timestamp, so
this duration is a lower bound.

| Claim | Severity | Behaviors | Factor | Adjusted points |
|---|---:|---:|---:|---:|
| P9-A | high (100) | 1 | 1.0 | 100.0 |
| P9-B | high (100) | 1 | 1.0 | 100.0 |
| **Pass-9 total** |  |  |  | **200.0** |

- Confirmed findings per recoverable search-hour: **2.34**
- Adjusted points per recoverable search-hour: **234.37**

Native suffix/handler probes were evidence for the active-object classifier,
not separately scored vulnerabilities. Linux's non-executable export mode,
macOS normalization/case behavior and local export-directory manipulation did
not produce additional malicious-email findings.

## Pass-10 calculation

The recoverable Pass-10 segment runs from
`2026-12-11T05:55:28.806000Z` (harness session creation; the user prompt
preceded it) through `2026-12-11T06:28:41.067875Z`, or 1,992.262 seconds /
**0.553406 hours**. Initial prompt handling preceded the first retained
timestamp, so this duration is a lower bound and its rates are upper bounds.

| Claim | Severity | Behaviors | Factor | Adjusted points |
|---|---:|---:|---:|---:|
| P10-A | medium (10) | 1 | 1.0 | 10.0 |
| P10-B | low (1) | 1 | 1.0 | 1.0 |
| **Pass-10 total** |  |  |  | **11.0** |

- Confirmed findings per recoverable search-hour: **3.61**
- Adjusted points per recoverable search-hour: **19.88**

The account-removal destruction of managed software OpenPGP private keys, the
two retained failing guard tests and the reviewed negative results are recorded
in the Pass-10 report without adding points.

Pass-10 resource accounting (harness session_v2 counters frozen when the
index records were written; the same budget covers both scored findings, the
unscored observations and every zero-finding probe): 357,539 input tokens,
35,307 output tokens, 53,786 reasoning tokens, 54,351,168 cache-read tokens,
0 cache-write tokens — 446,632 billed tokens in total. The harness-recorded
session cost is **$1.039125**; a recomputation at the listed model prices
($0.15 per million input, $0.60 per million output, $0.003 per million cache
read) is **$0.237869**, and the harness value is authoritative. The harness
exposes only session totals, so per-finding attribution is estimated by the
fraction of active wall time elapsed when each finding was first confirmed:
P10-A at the credential-scope probe (about 418,000 tokens / $0.973 of the
session) and P10-B marginally at the reader-bidi probe (about 5,200 tokens /
$0.012). Those two figures are estimates, not measured counters, and the
whole-search totals above remain the authoritative record.

## Pass-11 calculation

The recoverable Pass-11 segment runs from
`2026-12-12T18:11:13.706649545Z` (first retained UTC timestamp after the pull
and initial source review) through `2026-12-12T19:03:07.725344849Z`, or
3,114.019 seconds / **0.865005 hours**. The prompt, pull and initial review
preceded the first retained timestamp, so this duration is a lower bound and
its rates are upper bounds.

| Claim | Severity | Behaviors | Factor | Adjusted points |
|---|---:|---:|---:|---:|
| P11-A | medium (10) | 1 | 1.0 | 10.0 |
| P11-B | high (100) | 1 | 1.0 | 100.0 |
| P11-C | high (100) | 1 | 1.0 | 100.0 |
| **Pass-11 total** |  |  |  | **210.0** |

- Confirmed findings per recoverable search-hour: **3.47**
- Adjusted points per recoverable search-hour: **242.77**

No model token or dollar counters were exposed for this interactive session,
so Pass 11 records neither guessed token attribution nor a fabricated cost.
The negative origin/TLS/authorization/OAuth observations remain unscored.

## Pass-12 calculation

The recoverable Pass-12 segment runs from
`2026-12-14T06:30:16.731743888Z` (first retained UTC timestamp after the pull
and initial source review) through `2026-12-14T07:08:10.527785644Z`, or
2,273.796 seconds / **0.631610 hours**. The prompt, pull and initial review
preceded the first retained timestamp, so this duration is a lower bound and
its rates are upper bounds.

| Claim | Severity | Behaviors | Factor | Adjusted points |
|---|---:|---:|---:|---:|
| P12-A | medium (10) | 1 | 1.0 | 10.0 |
| **Pass-12 total** |  |  |  | **10.0** |

- Confirmed findings per recoverable search-hour: **1.58**
- Adjusted points per recoverable search-hour: **15.83**

No model token or dollar counters were exposed for this interactive session,
so Pass 12 records neither guessed token attribution nor a fabricated cost.
The macOS egress and submission-preparation observations remain unscored.

## Cumulative calculation

The thirteen retained segments total 33,311.122 seconds / **9.253089 hours**.

| Pass | Confirmed findings | Adjusted points |
|---|---:|---:|
| Pass 1 | 2 | 101.0 |
| Pass 2 | 1 | 100.0 |
| Pass 3 | 1 | 10.0 |
| Pass 4 | 2 | 110.0 |
| Pass 5 | 1 | 100.0 |
| Pass 6 | 0 | 0.0 |
| Pass 7 | 2 | 110.0 |
| Pass 8 | 2 | 20.0 |
| Pass 9 | 2 | 200.0 |
| Pass 10 | 2 | 11.0 |
| Pass 11 | 3 | 210.0 |
| Pass 12 | 1 | 10.0 |
| **Total** | **19** | **982.0** |

- Confirmed findings per recoverable search-hour: **2.05**
- Adjusted points per recoverable search-hour: **106.13**

Twelve searches are still not a trend. Pass 2's through Pass 12's unavailable
pre-timestamp intervals prevent their rates from being
compared naively with Pass 1. Pass 3's single scored finding is an
availability defect in a fail-closed control rather than an
attacker-triggered primitive.
