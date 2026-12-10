# Pass 6 — native renderer containment on Windows and macOS

- **Date:** 2026-12-10.
- **Subject:** clean `main` commit
  `eaccb808944a96c1cb95a2353067fc3fe9ca0a1a` before Pass-6 artifacts were
  created. Exact hashes are retained in `adversarial/p6/reviewed-state.txt`.
- **Focus:** whether hostile HTML, CSS, text or image bytes can use the native
  GUI renderer to acquire the user's files, network, display, mail profile,
  GUI process or child-process authority on Windows or macOS.
- **Method:** static trust-boundary and launch-path review; mechanical source
  contract probe; exact-commit native CI evidence; review of pre-sandbox work,
  inherited handles, environment, executable selection, broker behavior,
  resource limits, cancellation, worker exit authentication, reply framing,
  metadata validation and the only worker-output path that can induce a
  network request.
- **Disposition:** **no confirmed unique malicious-email containment escape was
  found, so Pass 6 adds no scored finding.** Four hardening observations are
  retained below. They are not silently promoted to vulnerabilities because
  they either require an independent renderer compromise, require a same-UID
  local process, or could not be dynamically exercised on the Linux audit
  host.
- **Coverage limit:** the selected host cannot run macOS XPC/Seatbelt or
  Windows LPAC/Job Object probes and has no Rust toolchain. The repository's
  existing native CI containment steps completed successfully for the exact
  reviewed commit. Their coverage and the missing probes are stated exactly
  in `adversarial/p6/native-renderer-containment/results.txt`.

---

## 1. Executive summary

| # | Finding or observation | Disposition | Security significance |
|---|---|---|---|
| P6-A | The macOS XPC supervisor admits peers by effective UID only, processes requests on one serial queue, and performs its final status write without nonblocking I/O or a deadline. | Confirmed source behavior; **unscored local hardening observation**. Arbitrary-client reachability was not dynamically tested, and a renderer compromised after Seatbelt has neither an inherited XPC handle nor Mach lookup permission. | A same-UID peer that can reach the service can consume eight-second render slots; a pre-filled status pipe can wedge the serial service. |
| P6-B | Windows reuses one named AppContainer profile indefinitely and applies no cleanup or disk-I/O/storage budget. | Confirmed lifecycle; default private-storage writability needs a native probe. **Unscored** because no renderer code-execution primitive was demonstrated and ordinary private-file access is denied. | A compromised LPAC may be able to retain data in its own container state or consume disk across jobs even though it cannot read the mail profile. |
| P6-C | The host accepts the worker's syntactically valid remote-image manifest as the source list for the consent-gated network broker; it does not independently bind each URL to the immutable input HTML. | Confirmed boundary; **unscored** because it first requires worker compromise, fetches only public HTTP(S) addresses under existing user consent, and no mail/profile secret is exposed to the worker. | This is a narrow post-compromise egress/deputy channel, especially if Windows private container state proves writable. |
| P6-D | Windows explicitly requests Win32k lockdown but not ACG, extension-point disable, strict handle checks, image-load restrictions or a binary-signing policy. Native CI also omits several post-compromise probes on both platforms. | **Defense in depth / coverage gap**, not a demonstrated exploit. Compiler PE mitigations were not measured by this pass. | More exploit mitigations and authority probes would narrow the consequences of future SWGL, font or image-decoder memory corruption. |

The positive finding is substantive. Hostile message bytes are not parsed
before the native sandbox is active. The children inherit only the bounded job
protocol, cannot survive a successful reply, and cannot make the long-lived
GUI accept an unbounded surface or metadata packet. The macOS service never
parses the email body. The Windows launcher assigns the LPAC token and Job
Object before the suspended process executes.

No direct route from a received message to mailbox credentials, the mail
database, arbitrary local files, arbitrary network destinations, the GUI
process or OS command execution was found.

---

## 2. Threat model and data flow

The remote sender controls the message's HTML, CSS, text, literal URLs,
inline images and any remote-image bytes the separately authorized network
broker downloads. Native SWGL, OS font rasterization and image decoders are
treated as potentially exploitable. The useful containment question is
therefore stronger than “does the current Rust code intentionally open a
file?”: assume native code execution inside one disposable renderer and ask
which authority survives.

The common protocol is deliberately small:

1. the GUI constructs a bounded `RenderJob` and sends a length-prefixed packet;
2. one disposable child parses and renders exactly one job;
3. the child returns one bounded RGBA surface and one bounded JSON metadata
   packet; and
4. the host validates dimensions, selection ranges, link rectangles,
   content height and remote-image metadata before constructing GUI state
   (`src/worker.rs:47-50,130-180`, `src/runtime.rs:465-526`).

The renderer receives no mailbox path, authentication token, backend HTTP
credential or open mail-database handle. Remote image bytes are copied into
the job; the renderer itself does not download them.

---

## 3. macOS boundary

### 3.1 Hostile input is read only after Seatbelt

The worker first applies a 512 MiB virtual-memory-growth limit, a three/four
second CPU soft/hard limit, zero core size and zero child-process allowance.
It loads only the application's fixed font set, enters a `(deny default)`
Seatbelt policy, and only then reads the length-prefixed job from stdin
(`src/macos/renderer.c:41-82`, `src/runtime.rs:1017-1063`). The only explicit
Seatbelt allowances are a narrow set of CPU/page-size `sysctl` reads needed by
the renderer.

This ordering matters. Font parsing and dynamic initialization occur before
Seatbelt, but no sender bytes have been read at that point. The font paths are
fixed app/system paths, not CSS `font-family` paths or URL-derived paths.

Sandbox entry fails closed. After `sandbox_init`, every child proves that it
cannot open even `/dev/null` and cannot connect a socket to loopback. Failure
produces a fixed renderer error rather than continuing with the email
(`src/macos/renderer.c:84-105`).

### 3.2 The broker does not leak ambient descriptors

The XPC supervisor validates that all four supplied endpoints are FIFOs with
the required direction. `POSIX_SPAWN_CLOEXEC_DEFAULT` closes its ambient file
descriptors. The child receives only request input as stdin and response
output as stdout; stderr is a fresh `/dev/null`. The status and cancellation
pipes remain supervisor-only (`packaging/macos/renderer-service.c:17-55,77-95`).
The environment contains only `LANG=C.UTF-8`, removing `DYLD_*`, proxy and
application variables from the child.

The service never parses a job. It selects a fixed sibling executable, spawns
it, waits at most eight seconds, kills and reaps it on cancellation/deadline,
and writes a one-byte result only after the process has exited. The GUI does
not return a frame unless that supervisor-owned byte says the already-reaped
worker exited successfully (`packaging/macos/renderer-service.c:58-94`,
`src/macos_renderer.rs:94-116`). This prevents a compromised worker from
returning a frame and remaining resident.

The app and XPC bundle are signed with the hardened-runtime option. No
entitlement disables library validation in the reviewed packaging script.

### 3.3 P6-A — same-UID XPC admission is not a robust service boundary

Once a peer reaches the XPC service, its only identity check is
`xpc_connection_get_euid(peer) == geteuid()`
(`renderer-service.c:99-105`). There is no audit-token/designated-requirement
check tying the peer to the Lizard GUI. The service also executes every event
on one serial queue and synchronously waits for the child. A peer can consume
an eight-second slot with a stalled input. More sharply, `write(status, ...)`
at line 91 is a blocking write outside the child deadline; a same-UID client
can supply an already-full FIFO and wedge that serial queue.

This is not scored as a remote denial of service:

- this pass did not dynamically establish which unrelated processes can
  discover the app-scoped XPC service;
- an unsandboxed same-UID process can already stop or kill the desktop app;
- the renderer child inherits no XPC connection because of close-on-exec
  default; and
- its deny-by-default Seatbelt profile grants no Mach service lookup after
  sender input is parsed.

It is still worth hardening. Authenticate the client using its XPC audit token
and the containing app's code requirement (or an equivalent per-launch
capability), cap queued/active requests, and make the final status write
nonblocking with a deadline. A native regression should attempt admission
from an unrelated same-UID executable and from the sandboxed child.

The use of deprecated `sandbox_init` is a future maintenance risk, not a
present bypass. The existing post-entry probes make removal or failure of the
policy fail closed.

---

## 4. Windows boundary

### 4.1 The process begins inside the containment boundary

The launcher creates a registered per-user AppContainer and supplies only its
AppContainer SID: the `SECURITY_CAPABILITIES` capability array remains empty.
It opts out of broad `ALL APPLICATION PACKAGES` access, enables Win32k
lockdown, restricts child-process creation, supplies an explicit two-handle
inheritance list, and attaches the process to its Job Object during
`CreateProcessW` (`src/windows_renderer.rs:303-354`). The process is created
suspended and resumed only after the GUI has installed its watchdog.

The Job Object permits one process, kills it when the controlling handle
closes, caps process memory at 512 MiB and caps process CPU time at four
seconds (`windows_renderer.rs:225-266`). The independent GUI watchdog applies
an eight-second wall deadline and closes the kill-on-close job on cancellation
or timeout (`windows_renderer.rs:365-478`). There is no pre-job execution
window.

The worker verifies for itself that it is an AppContainer, has zero
capabilities, satisfies the LPAC restricted-SID access check, has Win32k
disabled and belongs to a Job Object before it loads embedded fonts or reads
the job (`windows_renderer.rs:518-613`, `src/runtime.rs:1027-1063`). A direct
ordinary launch therefore fails closed.

Only stdin and the combined stdout/stderr pipe cross the process boundary.
The environment contains `LOCALAPPDATA`, `SystemRoot`, `TEMP` and `TMP`; the
current directory is fixed to `SystemRoot`; the executable path is absolute;
and `PATH` is absent. Packaging grants the renderer SID read/execute access
only to the worker executable.

### 4.2 Native denial tests cover the principal authorities

The exact-commit Windows CI step successfully rendered two jobs and verified:

- both read and write access to a user-only private file are denied;
- loopback network initialization/connect is denied;
- a direct worker launch outside the expected LPAC fails;
- cancellation ends a blocked worker promptly;
- an input-stalled worker is killed by the watchdog; and
- a GUI copy missing its packaged worker fails closed.

These are real platform checks, not Linux emulation. The retained result lists
the run and exact commit.

### 4.3 P6-B — the fixed AppContainer profile is durable and unbudgeted

`CreateAppContainerProfile("Lizard.Mail.Renderer", ...)` registers one fixed
per-user profile and treats `ERROR_ALREADY_EXISTS` as the normal subsequent
launch (`windows_renderer.rs:68-70,117-148`). The code never deletes or cleans
that profile. The launch comment and environment explicitly anticipate
container-redirected `LocalAppData`/temporary storage. The Job Object has CPU,
memory, process-count and lifetime limits, but no disk-I/O or storage limit.

The present native probe demonstrates that ordinary user-private files are
unavailable. It does not try to create and reopen a file in the AppContainer's
own profile, enumerate private container registry state, or measure how much
data can be retained across disposable jobs. Consequently this pass does not
claim a confirmed disk-exhaustion exploit.

If a native renderer exploit obtains arbitrary code and Windows supplies the
usual private profile storage, the fixed SID gives that code a durable place
to retain data between jobs or consume disk. It should not expose the mail
profile or arbitrary user files, but it weakens the intended “disposable,
no-filesystem-authority” invariant.

The next Windows probe should locate the current AppContainer profile from
inside the LPAC, attempt create/read/write/rename across two jobs, inspect its
private registry, and measure write volume under the current deadlines. If
writes are possible, use an ephemeral/cleaned profile or an explicit storage
quota and clean it after every abnormal exit. Do not weaken the existing LPAC
to make cleanup easier.

### 4.4 P6-D — additional Windows exploit mitigations are available

The launch mitigation word explicitly requests only Win32k system-call
disable. It does not request prohibit-dynamic-code (ACG), extension-point
disable, strict handle checks, no-remote/no-low-label image loading, or a
non-Microsoft-binary policy. This pass did not inspect the built PE, so it
does not make claims about compiler-provided DEP, ASLR, CFG or CET flags.

This is not a sandbox bypass. LPAC, zero capabilities, handle minimization and
the Job Object remain the principal authority controls. But the worker contains
large native SWGL/font/image attack surfaces, and the missing policies can
make a future memory-safety exploit easier to stabilize. Each compatible
policy should be enabled in a native test branch, with the worker querying and
asserting it before reading a job. ACG and image-load restrictions look like
the least conceptually conflicting candidates; CIG/strict CFG require actual
binary and dependency compatibility testing.

**Post-review ACG validation:** commit
`b06178b900347bb74ebea8bf19ca3db27f196e04` enabled
`PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON` for the
Windows renderer and made the worker fail closed unless
`ProcessDynamicCodePolicy` reports `ProhibitDynamicCode`. Native Windows run
`48651649527` successfully rendered text, links, an inline PNG and a
broker-supplied PNG while that assertion was active; its private-file,
network, cancellation and stalled-worker checks also passed. ACG is therefore
compatible with the currently packaged renderer. The other P6-D policies
remain separate compatibility questions.

---

## 5. Worker output and the long-lived GUI

The GUI treats the child as untrusted more consistently than many renderer
designs:

- job bytes are capped at 20,000,000;
- RGBA replies are capped at 64 MiB and must be exactly the requested surface
  or a whole-row compact prefix;
- metadata is capped at 16 MiB;
- text selection is capped and every UTF-8 range and rectangle is checked;
- reader links are capped and every rectangle is bounded to the viewport;
- worker link geometry is joined to independently stored backend link details
  before click handling; and
- worker success is accepted only after clean process exit.

These checks reject obvious worker-to-host allocation, geometry and link
forgery attacks. A malformed reply falls back to plaintext rather than being
partially consumed.

### 5.1 P6-C — the remote-image manifest remains a narrow deputy channel

One child-produced field has external authority. The host verifies that there
are at most 256 remote-image source strings and that each is a bounded HTTP(S)
shape, but does not prove that each string appears in the immutable input HTML
(`src/runtime.rs:498-505`, `src/resources.rs:159-181`). On the first successful
render, the GUI stores those strings as the message manifest and may
immediately pass them to `fetch_approved_images` for a contact whose policy is
`Allow` (`crates/mail-gui/src/lib.rs:3405-3448`,
`crates/mail-gui/src/reader_remote.rs:93-184`).

The broker itself is strong: it requires current message/contact consent,
blocks Blue and Spam messages, accepts only public HTTP(S) addresses, disables
proxies/cookies/automatic redirects, pins validated DNS on every hop, limits
redirects and concurrency, and caps time and bytes. A malicious sender could
also place any such public URL directly in the email, which is precisely what
remote-image consent authorizes.

The remaining difference appears only after renderer compromise: arbitrary
code can make the URL depend on state visible inside the sandbox. On macOS
that state is essentially fixed fonts and the explicitly allowed hardware
`sysctl` values. On Windows it includes the small fixed environment and may
include P6-B's private container state. It does not include the mailbox
credential, database or arbitrary user files under the reviewed policy.

This is therefore retained as a post-compromise egress observation, not a
standalone SSRF or disclosure finding. To close it, derive an immutable remote
image manifest independently of native rendering and intersect worker output
with that manifest before any request. The extractor must remain bounded and
must not move native image decoding or general browser behavior into the GUI.

---

## 6. Rejected escape hypotheses and negative evidence

| Hypothesis | Result |
|---|---|
| Sender input reaches a font/image/parser before sandbox entry. | Rejected for both native GUI workers. macOS preloads fixed fonts and enters Seatbelt before stdin; Windows starts in LPAC and verifies it before fonts/stdin. |
| Broker or launcher leaks mail/profile handles into the child. | Rejected by macOS close-on-exec default plus explicit stdio mapping, and Windows' explicit two-handle list. No mail/profile handle is supplied. |
| Worker launches a helper to escape or persist. | macOS has zero `RLIMIT_NPROC` plus deny-default Seatbelt; Windows has child-process restriction plus a one-process Job Object. |
| Worker opens a network connection directly. | macOS post-entry loopback connect probe and Windows zero-capability LPAC probe succeed in native CI. No fetch API exists in renderer code. |
| Worker reads or writes ordinary private files. | macOS post-entry `/dev/null` open is denied; Windows native CI denies read and write of a user-only private file. P6-B limits this conclusion to ordinary files, not private container storage. |
| Worker returns a valid-looking frame and stays alive. | macOS supervisor status is written after reaping; Windows waits for clean exit while retaining kill-on-close job control. |
| Worker forges a clickable link not present in backend security data. | Renderer rectangles are bounded, then joined by exact destination to backend-owned link details; unmatched targets are discarded. |
| Worker forces local-network SSRF through image metadata. | The network broker re-resolves and pins every hop and rejects loopback, private, link-local, documentation, transition and other non-public address classes. P6-C concerns public egress after compromise, not local SSRF. |

The exact-commit native CI passed the principal file, network, cancellation,
stalled-job, rendering and fail-closed packaging checks. The source contract
probe is retained as a rerunnable inventory, not as a replacement for those
native checks.

---

## 7. Recommended next probes

In priority order:

1. **Windows private-state probe:** write/reopen across two LPAC jobs, inspect
   container registry state and measure disk consumption.
2. **macOS broker-admission probe:** connect from an unrelated same-UID binary,
   attempt a full status-pipe wedge, then add audit-token authentication and
   prove rejection.
3. **Post-sandbox authority matrix:** attempt child creation, process opens,
   named pipes/Unix sockets, Mach lookup, signals, clipboard/display APIs,
   registry writes and IPv4/IPv6 network variants from inside the real
   packaged workers.
4. **Windows mitigation compatibility:** enable ACG, extension-point disable,
   strict handle checks and image-load restrictions one at a time, then assert
   the effective policies inside the worker.
5. **Hostile-worker reply harness:** substitute a test worker that returns
   oversized, truncated, deeply nested and semantically forged metadata and
   prove the GUI never fetches an unbound manifest or retains a frame from a
   nonzero/lingering child.

Until those are run, the defensible conclusion is scoped: the reviewed design
has a strong native containment boundary and no demonstrated malicious-email
escape, with three post-compromise hardening edges and one mitigation/coverage
gap still worth closing.
