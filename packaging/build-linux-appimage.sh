#!/bin/bash -p
set -euo pipefail

LC_ALL=C
TZ=UTC
export LC_ALL TZ
unset CDPATH ENV BASH_ENV
umask 022

usage() {
    echo "Usage: $0 --bin-dir DIR --version VERSION --output DIR --linuxdeploy FILE --runtime FILE" >&2
    exit 2
}

bin_dir=
version=
output=
linuxdeploy=
runtime=
while (($#)); do
    case "$1" in
        --bin-dir) (($# >= 2)) || usage; bin_dir=$2; shift 2 ;;
        --version) (($# >= 2)) || usage; version=$2; shift 2 ;;
        --output) (($# >= 2)) || usage; output=$2; shift 2 ;;
        --linuxdeploy) (($# >= 2)) || usage; linuxdeploy=$2; shift 2 ;;
        --runtime) (($# >= 2)) || usage; runtime=$2; shift 2 ;;
        *) usage ;;
    esac
done
[[ -n "$bin_dir" && -n "$version" && -n "$output" && -n "$linuxdeploy" && -n "$runtime" ]] || usage
[[ "$version" =~ ^[0-9][0-9A-Za-z.+~-]*$ ]] || {
    echo "appimage: unsupported version: $version" >&2
    exit 1
}

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(cd -- "$script_dir/.." && pwd -P)
bin_dir=$(cd -- "$bin_dir" && pwd -P)
output=$(mkdir -p -- "$output" && cd -- "$output" && pwd -P)
linuxdeploy=$(cd -- "$(dirname -- "$linuxdeploy")" && pwd -P)/$(basename -- "$linuxdeploy")
runtime=$(cd -- "$(dirname -- "$runtime")" && pwd -P)/$(basename -- "$runtime")
[[ -x "$linuxdeploy" ]] || { echo "appimage: linuxdeploy is not executable" >&2; exit 1; }
[[ -f "$runtime" ]] || { echo "appimage: runtime is not a file" >&2; exit 1; }
work_dir=$(mktemp -d)
trap 'rm -rf -- "$work_dir"' EXIT INT TERM
appdir="$work_dir/Parr-Mail.AppDir"

install -Dm 0644 "$repo_root/crates/mail-gui/assets/parr-mail.png" \
    "$appdir/usr/share/icons/hicolor/256x256/apps/io.github.jd_p.LizardMail.png"
install -Dm 0644 "$repo_root/crates/mail-gui/assets/parr-mail.svg" \
    "$appdir/usr/share/icons/hicolor/scalable/apps/io.github.jd_p.LizardMail.svg"
install -Dm 0644 "$script_dir/linux/io.github.jd_p.LizardMail.metainfo.xml" \
    "$appdir/usr/share/metainfo/io.github.jd_p.LizardMail.appdata.xml"
install -Dm 0644 "$script_dir/README.md" "$appdir/usr/share/doc/lizard-mail-gui/PACKAGING.md"
install -Dm 0644 "$repo_root/LICENSE" "$appdir/usr/share/doc/lizard-mail-gui/copyright"
install -Dm 0644 "$repo_root/LICENSE-MPL-2.0.txt" "$appdir/usr/share/doc/lizard-mail-gui/LICENSE-MPL-2.0.txt"
install -Dm 0644 "$repo_root/LICENSE-SKIA.txt" "$appdir/usr/share/doc/lizard-mail-gui/LICENSE-SKIA.txt"
install -Dm 0644 "$repo_root/vendor/ruzstd/LICENSE" "$appdir/usr/share/doc/lizard-mail-gui/ruzstd-LICENSE.txt"
install -Dm 0644 "$repo_root/THIRD-PARTY.md" "$appdir/usr/share/doc/lizard-mail-gui/THIRD-PARTY.md"
install -Dm 0644 "$repo_root/crates/mail-gui/assets/NotoSans-OFL.txt" \
    "$appdir/usr/share/doc/lizard-mail-gui/NotoSans-OFL.txt"
install -Dm 0644 "$repo_root/crates/mail-gui/assets/AtkinsonHyperlegibleMono-OFL.txt" \
    "$appdir/usr/share/doc/lizard-mail-gui/AtkinsonHyperlegibleMono-OFL.txt"

appimage="$output/Parr-Mail-${version}-x86_64.AppImage"
export LDAI_OUTPUT="$appimage"
export LDAI_RUNTIME_FILE="$runtime"
export LINUXDEPLOY_OUTPUT_VERSION="$version"
export NO_STRIP=1
"$linuxdeploy" --appimage-extract-and-run \
    --appdir "$appdir" \
    --executable "$bin_dir/lizard-mail-gui" \
    --executable "$bin_dir/lizard-mail-sync-worker" \
    --executable "$bin_dir/lizard-mail-caldav-worker" \
    --executable "$bin_dir/lizard-mail-archive-worker" \
    --desktop-file "$script_dir/linux/io.github.jd_p.LizardMail.desktop" \
    --icon-file "$appdir/usr/share/icons/hicolor/256x256/apps/io.github.jd_p.LizardMail.png" \
    --output appimage
chmod 0755 "$appimage"
printf 'appimage: wrote %s\n' "$appimage"
