#!/bin/bash -p
set -euo pipefail

LC_ALL=C
TZ=UTC
export LC_ALL TZ
unset CDPATH ENV BASH_ENV
umask 022

usage() {
    echo "Usage: $0 --bin-dir DIR --version VERSION --output DIR" >&2
    exit 2
}

bin_dir=
version=
output=
while (($#)); do
    case "$1" in
        --bin-dir) (($# >= 2)) || usage; bin_dir=$2; shift 2 ;;
        --version) (($# >= 2)) || usage; version=$2; shift 2 ;;
        --output) (($# >= 2)) || usage; output=$2; shift 2 ;;
        *) usage ;;
    esac
done
[[ -n "$bin_dir" && -n "$version" && -n "$output" ]] || usage
[[ "$version" =~ ^[0-9][0-9A-Za-z.+~-]*$ ]] || {
    echo "gui-packaging: unsupported version: $version" >&2
    exit 1
}
source_date_epoch=${SOURCE_DATE_EPOCH:-0}
[[ "$source_date_epoch" =~ ^[0-9]+$ ]] || {
    echo "gui-packaging: SOURCE_DATE_EPOCH must be a non-negative integer" >&2
    exit 1
}
export SOURCE_DATE_EPOCH=$source_date_epoch

for command in dpkg-deb file gzip readelf rpmbuild sha256sum tar; do
    command -v "$command" >/dev/null || {
        echo "gui-packaging: missing required command: $command" >&2
        exit 1
    }
done

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(cd -- "$script_dir/.." && pwd -P)
bin_dir=$(cd -- "$bin_dir" && pwd -P)
output=$(mkdir -p -- "$output" && cd -- "$output" && pwd -P)
desktop="$script_dir/linux/io.github.jd_p.LizardMail.desktop"
metainfo="$script_dir/linux/io.github.jd_p.LizardMail.metainfo.xml"
icon="$repo_root/crates/mail-gui/assets/parr-mail.png"
work_dir=$(mktemp -d)
trap 'rm -rf -- "$work_dir"' EXIT INT TERM

gui="$bin_dir/lizard-mail-gui"
workers=(lizard-mail-sync-worker lizard-mail-caldav-worker lizard-mail-archive-worker)
for binary in "$gui" "${workers[@]/#/$bin_dir/}"; do
    [[ -f "$binary" && -x "$binary" ]] || {
        echo "gui-packaging: missing executable: $binary" >&2
        exit 1
    }
done
[[ "$("$gui" --version)" == "lizard-mail-gui $version" ]] || {
    echo "gui-packaging: GUI does not report release version $version" >&2
    exit 1
}
readelf -h "$gui" | grep -q 'Machine:.*Advanced Micro Devices X86-64' || {
    echo "gui-packaging: GUI is not x86-64" >&2
    exit 1
}
if file "$gui" | grep -q 'statically linked'; then
    echo "gui-packaging: GUI must be dynamically linked" >&2
    exit 1
fi
for worker in "${workers[@]}"; do
    [[ "$("$bin_dir/$worker" --version)" == "$worker $version" ]] || {
        echo "gui-packaging: $worker does not report release version $version" >&2
        exit 1
    }
done

release=1
rpm_version=${version//-/~}
deb_name="lizard-mail-gui_${version}-${release}_amd64.deb"
rpm_name="lizard-mail-gui-${rpm_version}-${release}.x86_64.rpm"
archive_root_name="lizard-mail-gui-${version}-linux-x86_64"
archive_name="$archive_root_name.tar.gz"

install_docs() {
    local root=$1
    local base=$2
    install -Dm 0644 "$script_dir/README.md" "$root/$base/PACKAGING.md"
    install -Dm 0644 "$repo_root/LICENSE" "$root/$base/copyright"
    install -Dm 0644 "$repo_root/LICENSE-MPL-2.0.txt" "$root/$base/LICENSE-MPL-2.0.txt"
    install -Dm 0644 "$repo_root/LICENSE-SKIA.txt" "$root/$base/LICENSE-SKIA.txt"
    install -Dm 0644 "$repo_root/vendor/ruzstd/LICENSE" "$root/$base/ruzstd-LICENSE.txt"
    install -Dm 0644 "$repo_root/THIRD-PARTY.md" "$root/$base/THIRD-PARTY.md"
    install -Dm 0644 "$repo_root/crates/mail-gui/assets/NotoSans-OFL.txt" \
        "$root/$base/NotoSans-OFL.txt"
    install -Dm 0644 "$repo_root/crates/mail-gui/assets/AtkinsonHyperlegibleMono-OFL.txt" \
        "$root/$base/AtkinsonHyperlegibleMono-OFL.txt"
}

install_payload() {
    local root=$1
    local worker_dir=$2
    install -Dm 0755 "$gui" "$root/usr/bin/lizard-mail-gui"
    for worker in "${workers[@]}"; do
        install -Dm 0755 "$bin_dir/$worker" "$root/$worker_dir/$worker"
    done
    install -Dm 0644 "$desktop" \
        "$root/usr/share/applications/io.github.jd_p.LizardMail.desktop"
    install -Dm 0644 "$metainfo" \
        "$root/usr/share/metainfo/io.github.jd_p.LizardMail.metainfo.xml"
    install -Dm 0644 "$icon" \
        "$root/usr/share/icons/hicolor/256x256/apps/io.github.jd_p.LizardMail.png"
    install -Dm 0644 "$repo_root/crates/mail-gui/assets/parr-mail.svg" \
        "$root/usr/share/icons/hicolor/scalable/apps/io.github.jd_p.LizardMail.svg"
}

archive_root="$work_dir/$archive_root_name"
# Portable workers stay beside the executable they serve. The native packages
# use a private libexec directory compiled into the GUI instead.
install_payload "$archive_root" "usr/bin"
install_docs "$archive_root" "usr/share/doc/lizard-mail-gui"
ln -s usr/bin/lizard-mail-gui "$archive_root/lizard-mail-gui"
find "$archive_root" -depth -exec touch -h -d "@$source_date_epoch" -- {} +
tar --sort=name --mtime="@$source_date_epoch" --owner=0 --group=0 --numeric-owner \
    -C "$work_dir" -cf - "$archive_root_name" | gzip -n >"$output/$archive_name"

deb_root="$work_dir/deb"
install_payload "$deb_root" "usr/libexec/lizard-mail-gui"
install_docs "$deb_root" "usr/share/doc/lizard-mail-gui"
install -d -m 0755 "$deb_root/DEBIAN"
cat >"$deb_root/DEBIAN/control" <<EOF
Package: lizard-mail-gui
Version: ${version}-${release}
Section: mail
Priority: optional
Architecture: amd64
Maintainer: Parr Mail contributors <noreply@github.com>
Homepage: https://github.com/JD-P/mail-client
Depends: fonts-dejavu-core, libc6 (>= 2.35), libfreetype6, libgcc-s1, libx11-6, libxkbcommon0, libxkbcommon-x11-0
Recommends: xdg-utils
Description: security-first graphical mail client
 Parr Mail is a local-first graphical mail client with warm, cold and spam
 workflows. Hostile IMAP, CalDAV, ZIP and HTML inputs are handled by isolated
 worker processes.
EOF
cat >"$deb_root/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -eu

# A local backend outlives the client that launched it so other local clients
# can share it. Retire installed GUI/TUI local backends after an upgrade;
# remote backends use --backend and are deliberately untouched.
stopped=0
for process in /proc/[0-9]*; do
    [ -r "$process/cmdline" ] || continue
    executable=$(readlink "$process/exe" 2>/dev/null || true)
    case "$executable" in
        /usr/bin/lizard-mail-gui|'/usr/bin/lizard-mail-gui (deleted)'|\
        /usr/bin/lizard-mail-tui|'/usr/bin/lizard-mail-tui (deleted)') ;;
        *) continue ;;
    esac
    arguments=$(tr '\000' '\n' <"$process/cmdline" 2>/dev/null || true)
    first=$(printf '%s\n' "$arguments" | sed -n '1p')
    second=$(printf '%s\n' "$arguments" | sed -n '2p')
    case "$first" in
        /usr/bin/lizard-mail-gui|/usr/bin/lizard-mail-tui) ;;
        *) continue ;;
    esac
    [ "$second" = --backend-local ] || continue
    pid=${process##*/}
    if kill -TERM "$pid" 2>/dev/null; then
        stopped=1
    fi
done
if [ "$stopped" -eq 1 ]; then
    echo 'Stopped an older local Parr Mail backend; reopen Parr Mail to use the updated backend.'
fi
exit 0
EOF
chmod 0755 "$deb_root/DEBIAN/postinst"
find "$deb_root" -depth -exec touch -h -d "@$source_date_epoch" -- {} +
dpkg-deb --root-owner-group -Zxz -z6 --build "$deb_root" "$output/$deb_name"

rpm_top="$work_dir/rpm"
mkdir -p "$rpm_top"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS,rpmdb}
install -m 0755 "$gui" "$rpm_top/SOURCES/lizard-mail-gui"
for worker in "${workers[@]}"; do install -m 0755 "$bin_dir/$worker" "$rpm_top/SOURCES/$worker"; done
install -m 0644 "$desktop" "$rpm_top/SOURCES/io.github.jd_p.LizardMail.desktop"
install -m 0644 "$metainfo" "$rpm_top/SOURCES/io.github.jd_p.LizardMail.metainfo.xml"
install -m 0644 "$icon" "$rpm_top/SOURCES/io.github.jd_p.LizardMail.png"
install -m 0644 "$repo_root/crates/mail-gui/assets/parr-mail.svg" "$rpm_top/SOURCES/io.github.jd_p.LizardMail.svg"
install -m 0644 "$script_dir/README.md" "$rpm_top/SOURCES/PACKAGING.md"
install -m 0644 "$repo_root/LICENSE" "$rpm_top/SOURCES/LICENSE"
install -m 0644 "$repo_root/LICENSE-MPL-2.0.txt" "$rpm_top/SOURCES/LICENSE-MPL-2.0.txt"
install -m 0644 "$repo_root/LICENSE-SKIA.txt" "$rpm_top/SOURCES/LICENSE-SKIA.txt"
install -m 0644 "$repo_root/vendor/ruzstd/LICENSE" "$rpm_top/SOURCES/ruzstd-LICENSE.txt"
install -m 0644 "$repo_root/THIRD-PARTY.md" "$rpm_top/SOURCES/THIRD-PARTY.md"
install -m 0644 "$repo_root/crates/mail-gui/assets/NotoSans-OFL.txt" "$rpm_top/SOURCES/NotoSans-OFL.txt"
install -m 0644 "$repo_root/crates/mail-gui/assets/AtkinsonHyperlegibleMono-OFL.txt" "$rpm_top/SOURCES/AtkinsonHyperlegibleMono-OFL.txt"
cat >"$rpm_top/SPECS/lizard-mail-gui.spec" <<EOF
Name:           lizard-mail-gui
Version:        ${rpm_version}
Release:        ${release}
Summary:        Security-first graphical mail client
License:        MIT AND MPL-2.0 AND BSD-3-Clause
URL:            https://github.com/JD-P/mail-client
Source0:        lizard-mail-gui
Source1:        lizard-mail-sync-worker
Source2:        lizard-mail-caldav-worker
Source3:        lizard-mail-archive-worker
Source4:        io.github.jd_p.LizardMail.desktop
Source5:        io.github.jd_p.LizardMail.metainfo.xml
Source6:        io.github.jd_p.LizardMail.png
Source14:       io.github.jd_p.LizardMail.svg
Source15:       AtkinsonHyperlegibleMono-OFL.txt
Source7:        PACKAGING.md
Source8:        LICENSE
Source9:        LICENSE-MPL-2.0.txt
Source10:       LICENSE-SKIA.txt
Source11:       ruzstd-LICENSE.txt
Source12:       THIRD-PARTY.md
Source13:       NotoSans-OFL.txt
BuildArch:      x86_64
AutoReqProv:    yes
Requires:       dejavu-sans-fonts
Requires:       dejavu-sans-mono-fonts
Requires:       dejavu-serif-fonts
%global __os_install_post %{nil}

%description
Parr Mail is a local-first graphical mail client with isolated content and
synchronization workers.

%prep
%build
%install
install -Dm 0755 %{SOURCE0} %{buildroot}/usr/bin/lizard-mail-gui
install -Dm 0755 %{SOURCE1} %{buildroot}/usr/libexec/lizard-mail-gui/lizard-mail-sync-worker
install -Dm 0755 %{SOURCE2} %{buildroot}/usr/libexec/lizard-mail-gui/lizard-mail-caldav-worker
install -Dm 0755 %{SOURCE3} %{buildroot}/usr/libexec/lizard-mail-gui/lizard-mail-archive-worker
install -Dm 0644 %{SOURCE4} %{buildroot}/usr/share/applications/io.github.jd_p.LizardMail.desktop
install -Dm 0644 %{SOURCE5} %{buildroot}/usr/share/metainfo/io.github.jd_p.LizardMail.metainfo.xml
install -Dm 0644 %{SOURCE6} %{buildroot}/usr/share/icons/hicolor/256x256/apps/io.github.jd_p.LizardMail.png
install -Dm 0644 %{SOURCE14} %{buildroot}/usr/share/icons/hicolor/scalable/apps/io.github.jd_p.LizardMail.svg
install -Dm 0644 %{SOURCE7} %{buildroot}/usr/share/doc/lizard-mail-gui/PACKAGING.md
install -Dm 0644 %{SOURCE8} %{buildroot}/usr/share/licenses/lizard-mail-gui/LICENSE
install -Dm 0644 %{SOURCE9} %{buildroot}/usr/share/licenses/lizard-mail-gui/LICENSE-MPL-2.0.txt
install -Dm 0644 %{SOURCE10} %{buildroot}/usr/share/licenses/lizard-mail-gui/LICENSE-SKIA.txt
install -Dm 0644 %{SOURCE11} %{buildroot}/usr/share/licenses/lizard-mail-gui/ruzstd-LICENSE.txt
install -Dm 0644 %{SOURCE12} %{buildroot}/usr/share/doc/lizard-mail-gui/THIRD-PARTY.md
install -Dm 0644 %{SOURCE13} %{buildroot}/usr/share/licenses/lizard-mail-gui/NotoSans-OFL.txt
install -Dm 0644 %{SOURCE15} %{buildroot}/usr/share/licenses/lizard-mail-gui/AtkinsonHyperlegibleMono-OFL.txt
find %{buildroot} -depth -exec touch -h -d '@${source_date_epoch}' -- {} +

%posttrans
stopped=0
for process in /proc/[0-9]*; do
    [ -r "\$process/cmdline" ] || continue
    executable=\$(readlink "\$process/exe" 2>/dev/null || true)
    case "\$executable" in
        /usr/bin/lizard-mail-gui|'/usr/bin/lizard-mail-gui (deleted)'|\
        /usr/bin/lizard-mail-tui|'/usr/bin/lizard-mail-tui (deleted)') ;;
        *) continue ;;
    esac
    arguments=\$(tr '\\000' '\\n' <"\$process/cmdline" 2>/dev/null || true)
    first=\$(printf '%%s\\n' "\$arguments" | sed -n '1p')
    second=\$(printf '%%s\\n' "\$arguments" | sed -n '2p')
    case "\$first" in
        /usr/bin/lizard-mail-gui|/usr/bin/lizard-mail-tui) ;;
        *) continue ;;
    esac
    [ "\$second" = --backend-local ] || continue
    pid=\${process##*/}
    if kill -TERM "\$pid" 2>/dev/null; then
        stopped=1
    fi
done
if [ "\$stopped" -eq 1 ]; then
    echo 'Stopped an older local Parr Mail backend; reopen Parr Mail to use the updated backend.'
fi

%files
/usr/bin/lizard-mail-gui
/usr/libexec/lizard-mail-gui/lizard-mail-sync-worker
/usr/libexec/lizard-mail-gui/lizard-mail-caldav-worker
/usr/libexec/lizard-mail-gui/lizard-mail-archive-worker
/usr/share/applications/io.github.jd_p.LizardMail.desktop
/usr/share/metainfo/io.github.jd_p.LizardMail.metainfo.xml
/usr/share/icons/hicolor/256x256/apps/io.github.jd_p.LizardMail.png
/usr/share/icons/hicolor/scalable/apps/io.github.jd_p.LizardMail.svg
%doc /usr/share/doc/lizard-mail-gui/PACKAGING.md
%doc /usr/share/doc/lizard-mail-gui/THIRD-PARTY.md
%license /usr/share/licenses/lizard-mail-gui/*
EOF
find "$rpm_top/SOURCES" "$rpm_top/SPECS" -depth -exec touch -h -d "@$source_date_epoch" -- {} +
rpmbuild --define "_topdir $rpm_top" --define "_dbpath $rpm_top/rpmdb" \
    --define "_build_id_links none" --define "_buildhost reproducible.invalid" \
    --define "use_source_date_epoch_as_buildtime 1" \
    --define "clamp_mtime_to_source_date_epoch 1" \
    -bb "$rpm_top/SPECS/lizard-mail-gui.spec"
rpm_path=$(find "$rpm_top/RPMS" -type f -name '*.rpm' -print -quit)
[[ -n "$rpm_path" ]] || { echo "gui-packaging: rpmbuild did not produce an RPM" >&2; exit 1; }
install -m 0644 "$rpm_path" "$output/$rpm_name"

(
    cd -- "$output"
    sha256sum "$archive_name" "$deb_name" "$rpm_name" >GUI-SHA256SUMS
)
printf 'gui-packaging: wrote artifacts to %s\n' "$output"
