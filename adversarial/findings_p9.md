# Pass 9 — cross-platform attachment filesystem semantics

- **Date:** 2026-12-11.
- **Subject:** clean `main` commit
  `013a10cb066608e902b09a56c70a278504c2b282` before Pass-9 changes.
  Exact baseline hashes are retained in `adversarial/p9/reviewed-state.txt`.
- **Focus:** whether an attacker-selected attachment name, archive entry or
  exported file crosses Lizard's active-content policy after Windows, macOS
  or Linux applies its native filesystem and launch semantics.
- **Method:** source review plus an exact-commit native probe on
  `ubuntu-24.04`, `macos-15` and `windows-2025`. The probe materialized
  ambiguous names, queried Windows associations and macOS LaunchServices,
  tested Linux execute-bit behavior, and measured whether Lizard-created
  files initially carry Mark-of-the-Web or macOS quarantine provenance.
- **Disposition:** **P9-A and P9-B are confirmed and remediated on the audit
  branch.** Native post-remediation regressions cover the shared policy,
  archive metadata and platform provenance.

## 1. Executive summary

| # | Finding or observation | Disposition | Class |
|---|---|---|---|
| **P9-A** | The active-attachment predicate modeled only the final textual suffix. Windows canonicalized allowed names into `.exe` files or NTFS streams, registered Windows/macOS active formats were absent, and ZIP inspection ignored application-bundle components, links and Unix execute bits. | **Confirmed and scored; remediated.** One backend predicate now blocks platform-deceptive names unconditionally, recognizes the measured active types, and consumes ZIP mode/link/path-component evidence. | **high authority bypass** |
| **P9-B** | Exported attachments were fresh local files without Windows `Zone.Identifier` or macOS `com.apple.quarantine`, so the OS could treat received mail as locally created content and omit its independent download warning. | **Confirmed and scored; remediated.** Export writes provenance through the already-open file identity, and the macOS bundle opts into file quarantine. | **high authority bypass** |

Linux did not add a third finding. Files created by the export primitive are
mode `0644`; direct execution fails even when `file(1)` recognizes a shell
script. Bash executes the same bytes only when the user explicitly chooses an
interpreter. That is the intended local-user authority boundary.

## 2. P9-A — native path and launch semantics bypassed the active-content policy

### 2.1 Windows changes the materialized object

The baseline predicate took the substring after the last dot and compared it
with a finite executable list. On the native Windows runner, .NET/Win32 file
creation produced these observable results:

- `program.exe.` and `program.exe ` both materialized as `program.exe`;
- `program.exe::$DATA` wrote the ordinary `program.exe` data stream; and
- `document.txt:payload.exe` created an executable-named alternate stream on
  the apparently empty `document.txt` base file.

All four names passed the old policy because the final textual suffix was
empty or not `exe`. The attacker controls the original attachment name, and
the save dialog/caller may also choose a destination whose final Win32
identity differs from the spelling Lizard checked.

The same runner reported active shell associations for formats absent from
the old list, including `.url`, `.hta`, `.chm`, `.cpl`, `.msc`, `.reg`,
`.inf`, `.pif`, `.scf`, `.application`, `.appref-ms` and `.xbap`. The audit
does not equate every association with silent code execution: it establishes
that Windows dispatches these to privileged shell/application handlers, so
they belong behind Lizard's explicit active-attachment opt-in rather than the
ordinary document path.

### 2.2 macOS and archives add active structure beyond the final suffix

LaunchServices associated `.command` and `.tool` with Terminal, `.terminal`
with Terminal settings, `.workflow` with Automator Installer, `.action` with
Automator, `.webloc` with Safari, `.dmg` with DiskImageMounter, `.pkg` with
Installer, and executable `.jar` content with JavaLauncher. Several of these
were absent from the policy.

ZIP inspection compounded the mismatch. It checked only each regular entry's
final extension. It therefore missed:

- an apparently ordinary file inside an `Example.app/...` application-bundle
  path;
- a suffixless entry carrying Unix execute bits; and
- a symbolic link whose eventual extracted target is not established by the
  ZIP directory name.

This violated the existing product rule that a ZIP containing active content
is blocked even when the user enabled direct executable attachments.

### 2.3 Impact, score and remediation

- **Primary family:** `authority_bypass`.
- **Impact:** a remote sender could make Lizard export a filesystem object or
  archive that the supported host routes as active content despite the
  default executable block or the unconditional executable-archive rule.
  Ordinary save/extract/open interaction could then run or install content
  with the user's authority.
- **Severity:** **high**. This crosses the same explicit consent boundary as
  P4-A, but is a distinct root cause after that finding's shared backend gate:
  the gate did not model the OS object it was authorizing. The finding does
  not claim automatic execution or an OS sandbox escape.
- **Unintended behaviors:** one: policy was evaluated on an unnormalized final
  suffix rather than the host's materialized path and active-object semantics.

The remediation rejects colons, trailing dots/spaces and reserved Windows
device components on every host, both for the message-supplied name and the
caller-selected destination. It expands active filename and MIME coverage
from the native measurement. ZIP evidence now includes Unix execute bits and
symbolic-link status, and every path component is checked so application
bundles cannot hide behind an inert leaf. Platform-deceptive names and active
archive entries remain blocked even when executable attachments are enabled.

## 3. P9-B — exports discarded operating-system download provenance

The baseline export used `create_new` and streamed bytes, but attached no
Internet-origin metadata. The native controls confirmed that a newly created
ZIP had neither Windows' `Zone.Identifier` stream nor macOS's
`com.apple.quarantine` xattr. Both could be attached after creation.

This is a real security boundary, not cosmetic metadata. The repository's
retained mail-client CVE corpus describes the same macOS behavior in
CVE-2022-3033: Thunderbird attachments without `com.apple.quarantine` could
start an application without the normal confirmation. NVD scores that issue
8.1 High. Windows uses Mark-of-the-Web to drive SmartScreen and file-type
warnings and to let document handlers retain Internet-zone protections.

### 3.1 Impact, score and remediation

- **Primary family:** `authority_bypass`.
- **Impact:** after the user authorizes export, a sender-controlled file is
  represented to the OS as locally created. A later open can therefore omit
  the independent OS consent/security transition that normally applies to
  Internet content. This matters both to opt-in executable exports and to
  encrypted/uninspectable archives that Lizard deliberately allows after its
  own interstitial.
- **Severity:** **high**. The comparable Thunderbird defect is a high network
  issue with required user interaction. Lizard's default active-content block
  narrows direct exploitation, but uninspectable archives and the deliberate
  executable opt-in keep the missing provenance security-relevant.
- **Unintended behaviors:** one: attachment export did not preserve the
  received-from-the-Internet security provenance expected by the host.

On macOS, Lizard now writes `com.apple.quarantine` using `fsetxattr` on the
already-open descriptor, avoiding a path-replacement race, and declares
`LSFileQuarantineEnabled` in the application bundle. On Windows it writes a
`Zone.Identifier` alternate stream containing `ZoneId=3`. Filesystems that
cannot store xattrs/alternate streams retain Lizard's central block and
interstitial policy rather than making all export impossible. Exported Unix
files remain non-executable (`mode & 0111 == 0`).

## 4. Native empirical results and negative boundaries

The exact native probe run is
<https://github.com/JD-P/mail-client/actions/runs/48696151230>; retained output
is in `adversarial/p9/native-results/`.

- **Windows:** confirmed suffix trimming, NTFS alternate streams, active shell
  associations and writable Mark-of-the-Web. The current Windows runner did
  permit literal `CON.txt` and `NUL.exe`; Lizard nevertheless blocks reserved
  device stems because behavior varies across Win32 APIs and Windows versions.
- **macOS:** trailing dots/spaces remain literal. The default APFS volume
  normalized NFC/NFD spellings to one stored entry, while `create_new`
  prevents replacement. Case-distinct names coexisted on the runner. Neither
  behavior produced a policy bypass. LaunchServices and quarantine results
  above were positive.
- **Linux:** suffix and MIME do not grant execution. Every created probe was
  `0644`; direct execution returned 126 and did not run, while an explicit
  `bash file` did. Lizard continues to refuse to synthesize execute bits.
- **Local filesystem races:** an attacker who already controls the chosen
  export directory may manipulate parent symlinks/reparse points, but that is
  not a malicious-email privilege escalation. `create_new` still prevents
  overwriting an existing final object, and provenance is applied through the
  opened identity where the OS provides an identity-based API.

## 5. Validation

- Local `cargo check -p lizard-mail-backend --lib` — **passed**.
- Local attachment-policy unit tests — **6 passed**.
- Local ZIP mode/link regression — **passed**.
- Local backend export regression — **passed**, including Linux non-execute
  mode.
- Native Linux regression, including export policy — **passed**.
- Native macOS regression, including real quarantine xattr — **passed**.
- Native Windows regression, including real `Zone.Identifier` — **passed**.

The final exact-commit native run subsequently completed successfully on all
three hosts: <https://github.com/JD-P/mail-client/actions/runs/48703615212>.
Retained regression logs record 6/6 policy tests, the ZIP mode/link test and
the export test on Linux/macOS, plus the export/provenance test on Windows.

The source remediation is commit
`cc8e1ce` (`Harden cross-platform attachment exports`). The native CI harness
and retained probe evidence are audit support commits on the disposable
`adversarial/pass9-filesystem-probe` branch; `main` was not changed by this
pass.
