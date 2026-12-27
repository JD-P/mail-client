# Release artifacts

The application is named **Parr Mail**. Existing `lizard-mail-*` package
and executable names, desktop IDs, profile locations and credential identifiers
are retained so upgrades continue to open existing mail and saved accounts.
The window, launcher, notifications and desktop bundles use Parr Mail branding.
The source icon is `crates/mail-gui/assets/parr-mail.svg`. Its PNG, ICO and
ICNS versions serve Linux, Windows and macOS respectively.
Run `python3 packaging/generate-mail-icons.py` with Inkscape and Pillow
installed to regenerate the platform files from the supplied SVG.

The graphical and terminal clients are separate products. Install
`lizard-mail-gui` for the desktop application or `lizard-mail-tui` for the
terminal application; they may be installed together.

Each tagged Parr Mail release publishes:

- `lizard-mail-tui-VERSION-linux-x86_64-musl.tar.gz` — portable terminal client;
- `lizard-mail-tui_VERSION-1_amd64.deb` — Debian-family terminal package;
- `lizard-mail-tui-VERSION-1.x86_64.rpm` — RPM-family terminal package;
- `lizard-mail-gui_VERSION-1_amd64.deb` — Debian/Ubuntu graphical client;
- `lizard-mail-gui-VERSION-1.x86_64.rpm` — Fedora-family graphical client;
- `Parr-Mail-VERSION-x86_64.AppImage` — portable Linux graphical client;
- `lizard-mail-gui-VERSION-linux-x86_64.tar.gz` — plain Linux GUI archive;
- `lizard-mail-gui-VERSION-macos-arm64.zip` — Apple Silicon app bundle;
- `lizard-mail-gui-VERSION-windows-x86_64.zip` — Windows desktop bundle; and
- `SHA256SUMS` — SHA-256 checksums for every download.

Pushing a `vVERSION` tag starts all four build jobs from the tagged commit.
The release job publishes their archives and packages together after the
build jobs succeed. To rebuild an existing release, run `linux-artifacts`
from the default branch and enter the existing tag in `release_tag`.

## Linux graphical client

The Debian and RPM packages install a `Parr Mail` launcher, icon and AppStream
metadata, so the application appears in KDE, GNOME and other freedesktop menus.
After installation, launch it from the menu or run `lizard-mail-gui`. The GUI's
private workers live outside `PATH` under `/usr/libexec/lizard-mail-gui/`.

The native GUI build targets glibc 2.35 or newer. That includes Ubuntu 22.04,
Debian 12, current Fedora and RHEL 10, but not RHEL 9. The package manager pulls
in FreeType, X11/keyboard runtime libraries and DejaVu fonts.

The AppImage carries its non-system libraries and does not alter the system.
It uses the distribution's DejaVu fonts; Parr Mail reports the appropriate font
package if they are absent. Run it as:

```sh
chmod +x Parr-Mail-*-x86_64.AppImage
./Parr-Mail-*-x86_64.AppImage
```

AppImage launchers are intentionally not registered globally. A desktop may
offer to integrate it; otherwise keep it wherever you store portable apps. The
plain archive is useful when AppImage/FUSE is unavailable:

```sh
tar -xzf lizard-mail-gui-*-linux-x86_64.tar.gz
cd lizard-mail-gui-*-linux-x86_64
./lizard-mail-gui
```

For untagged builds, open a `linux-artifacts` Actions run. Its GUI and TUI
artifacts contain the same Linux formats and are retained for 30 days.

## Linux terminal client

There is deliberately no loose `lizard-mail-tui` download. A functioning and
secure installation is a matched set of five executables: the interactive
client plus the HTML-render, IMAP-sync, shared CalDAV/CardDAV and ZIP-inspection workers.
Publishing the client alone would invite version skew at the process
boundaries. The portable archive keeps all five executables together:

```sh
tar -xzf lizard-mail-tui-*-linux-x86_64-musl.tar.gz
cd lizard-mail-tui-*-linux-x86_64-musl
./lizard-mail-tui
```

The client uses `$XDG_DATA_HOME/lizard-mail` or
`~/.local/share/lizard-mail` by default. Pass `--profile /path/to/profile` for
a portable, test, or recovery profile.

The Debian and RPM packages install `/usr/bin/lizard-mail-tui` and keep the
internal workers outside `PATH` under `/usr/libexec/lizard-mail/`. Worker
discovery first checks beside the running executable (Cargo and portable
layouts), then Cargo's integration-test directory, and finally the fixed
`libexec` directory. Every resolved path is canonicalized before execution.

The TUI artifacts target Linux x86-64 using musl and contain no dynamic-library
dependencies. The disposable workers still require a kernel with Landlock ABI
6 for their complete production sandboxes; unsupported kernels fail closed.

## Reproducible build

The reproducible TUI release gate uses a digest-pinned Rust 1.100.0 container
and exact Debian package versions. After Cargo verifies the sources in
`Cargo.lock`, the actual release build runs without network access. It builds
in two deliberately different source and target paths and compares every
resulting byte, including the tarball, Debian package, RPM package and checksum
file.

Each disposable source copy is reduced to a virtual workspace containing only
the backend, TUI, verified kernel and their vendored mail dependencies. This
keeps the CLI release independent of the graphical renderer's patched graphics
toolchain without changing any source compiled into the five executables. Its
dependency graph is independently pinned by `packaging/Cargo.cli.lock`.

Run the same gate locally with Docker:

```sh
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) \
  packaging/run-reproducible-build.sh --output release
```

The GitHub workflow inspects package contents, installs the Debian and RPM
payloads in clean containers, runs every executable's version probe, checks
the standalone seccomp probes, verifies `SHA256SUMS`, and emits GitHub build
provenance attestations. Tagged `vVERSION` builds become permanent GitHub
Release assets only when the tag, checkout and crate versions all agree.

## macOS GUI bundle

Expand the desktop ZIP from Releases to obtain `Parr Mail.app`. For a
development build, download the artifact from a `macos-gui-renderer` run and
expand its inner ZIP. The app uses the runner's architecture and an ad hoc
signature.

On macOS 14 or later, install the Xcode command-line tools and the Rust
toolchain pinned in the workspace. Extract the official
[DejaVu Fonts 2.37 TTF archive](https://github.com/dejavu-fonts/dejavu-fonts/releases/download/version_2_37/dejavu-fonts-ttf-2.37.tar.bz2).
The bundle seals the fonts and their license with its signature.

```sh
bash packaging/build-macos-app.sh "target/Parr Mail.app" /path/to/dejavu-fonts-ttf-2.37
"target/Parr Mail.app/Contents/MacOS/lizard-mail-gui" --renderer-self-test
open "target/Parr Mail.app"
```

The script uses an ad hoc signature for local builds. Set
`LIZARD_MACOS_SIGN_IDENTITY` to sign with an installed identity.

The GUI finds a private XPC service in the app bundle and passes anonymous
pipe endpoints for input, output, exit status, and cancellation. The service
launches the fixed, signed helper with a clean environment and explicit
standard descriptors. It also terminates the helper if the GUI closes the
cancellation pipe and acknowledges success after reaping the process.
Only the helper reads the render job. It sets
resource limits, loads the bundled fonts and installs a deny-by-default
Seatbelt policy before reading any job bytes. The launcher uses a regular
code signature since a child of an App Sandbox service would inherit a
policy and Seatbelt cannot install a second one. The Seatbelt setup uses
macOS's deprecated `sandbox_init` API and is checked by the native CI job.

The GUI retains its existing eight-second deadline, response validation,
and plaintext fallback. The smoke test exercises the path twice and
requires a valid rendered frame after file and network denials were checked
inside each worker. The smoke test also checks inline images and decoding
image bytes supplied by the GUI after an authorized download.

The app bundles a separate, signed IMAP sync worker. It runs with a
deny-by-default Seatbelt policy that limits file access to the mail database,
blobs and partial downloads. The sandbox permits outbound TCP on the account's
IMAP port and the encrypted DKIM resolver port. The IMAP client uses the
account addresses resolved by the parent. CI checks the sandbox denials and
imports a test message over TLS using XOAUTH2. The separately signed CalDAV
worker runs with a Seatbelt policy permitting the profile database and its
WAL files, plus outbound TCP on the configured calendar port. The parent
resolves the server address. Mail blobs and downloads are outside this policy.
Archive processing still requires Linux.

## Windows GUI

Use the x64 MSVC Rust target on Windows with Visual Studio C++ Build Tools,
the Windows SDK and a compatible `clang-cl` (CI uses Clang 22). Extract the
[DejaVu 2.37 TTF archive](https://github.com/dejavu-fonts/dejavu-fonts/releases/download/version_2_37/dejavu-fonts-ttf-2.37.tar.bz2).
The build embeds its approved faces in the worker and includes their license
in the output.

```powershell
.\packaging\build-windows-app.ps1 'target\Parr Mail' 'C:\path\to\dejavu-fonts-ttf-2.37'
& '.\target\Parr Mail\lizard-mail-gui.exe'
```

Keep the GUI, renderer and IMAP worker executables together. The packaging
script grants the renderer's specific AppContainer SID read/execute access
to just the worker executable. After extracting the desktop ZIP from
Releases or the artifact from a `windows-gui-renderer` run, run the bundled
`initialize-windows-renderer.ps1` in PowerShell to restore the grant.
You can also apply it directly with `icacls.exe`.

```powershell
$sid = & .\lizard-mail-gui.exe --renderer-package-sid
icacls.exe .\lizard-mail-windows-render-worker.exe '/grant:r' "*$($sid):(RX)"
```

The GUI passes only the job's two pipe handles to a new Less Privileged
AppContainer with no capabilities. Windows registers a dedicated per-user
profile for the renderer, separate from Parr Mail's mail profile. Windows
applies Win32k lockdown, prohibits dynamic executable code, and restricts
child-process creation at launch. A Job Object limits the process count, CPU
time, and memory. It kills the worker
if the GUI exits or the render reaches its eight-second deadline.

The worker verifies its token, Win32k and dynamic-code policies, and Job
Object membership before it reads a job. Rendering uses embedded fonts and
DirectWrite.
The GUI validates each reply and falls back to plaintext if isolation or
rendering fails. Native CI checks text, links, inline and broker-supplied
images, private file and network denials, cancellation, and termination of a
stalled worker.

The package includes a separate IMAP worker. The supervisor grants its
per-profile AppContainer access to the mail database and downloaded-message
files and relays only the configured IMAP connection and Quad9 DNS-over-TLS
traffic. Keep the profile on a local volume that supports Windows ACLs and
shared-WAL locking. Native CI checks the packaged worker and synchronizes a
TLS fixture. The CalDAV worker has a distinct per-profile AppContainer with
database and shared WAL access. It receives a relay to the configured HTTPS
endpoint only. It has no IMAP, DKIM, mail blob or download grants.
Archive processing still requires Linux.

On both desktop platforms, calendar TLS and HTTP processing run inside the
worker. The worker uses WebPKI trust anchors and configured additional DER
roots. A private CA installed only in the OS trust store must also be supplied
to the CalDAV engine. Native CI runs the packaged sandbox check on every
build and exercises calendar discovery, sync and event changes against a
private TLS fixture on scheduled, manual and release runs.
