#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || "$(uname -s)" != Darwin ]]; then
    printf '%s\n' 'Usage on macOS: bash packaging/build-macos-app.sh PATH.app PATH_TO_EXTRACTED_DEJAVU_RELEASE' >&2
    exit 2
fi
app=$1
dejavu=$(cd "$2" && pwd)
[[ "$app" = /* ]] || app="$PWD/$app"
if [[ "$app" != *.app || -e "$app" || -L "$app" ]]; then
    printf '%s\n' 'Choose a new output path ending in .app.' >&2
    exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
export MACOSX_DEPLOYMENT_TARGET=14.0

cargo build --locked --release -p lizard-mail-gui -p lizard-mail-backend -p lizard-macos-renderer \
    --features lizard-mail-gui/macos-renderer,lizard-macos-renderer/service \
    --bin lizard-mail-gui --bin lizard-mail-render-worker --bin lizard-mail-sync-worker \
    --bin lizard-mail-caldav-worker --bin lizard-mail-renderer-service
artifacts=${CARGO_TARGET_DIR:-target}/release
version=$("$artifacts/lizard-mail-gui" --version)

contents="$app/Contents"
service="$contents/XPCServices/com.lizardmail.gui.renderer.xpc"
service_contents="$service/Contents"
fonts="$service_contents/Resources/Fonts"
mkdir -p "$contents/MacOS" "$contents/Resources" "$service_contents/MacOS" "$fonts"

for face in DejaVu{Serif,Sans,SansMono}{,-Bold}.ttf \
    DejaVuSerif{-Italic,-BoldItalic}.ttf DejaVu{Sans,SansMono}{-Oblique,-BoldOblique}.ttf; do
    cp "$dejavu/ttf/$face" "$fonts/$face"
done
cp "$dejavu/LICENSE" "$fonts/LICENSE"
install -m 0644 crates/mail-gui/assets/NotoSans-OFL.txt "$contents/Resources/"
install -m 0644 crates/mail-gui/assets/AtkinsonHyperlegibleMono-OFL.txt "$contents/Resources/"
install -m 0644 crates/mail-gui/assets/parr-mail.icns "$contents/Resources/ParrMail.icns"
install -m 0644 vendor/ruzstd/LICENSE "$contents/Resources/ruzstd-LICENSE.txt"

install -m 755 "$artifacts/lizard-mail-gui" "$contents/MacOS/"
install -m 755 "$artifacts/lizard-mail-sync-worker" "$contents/MacOS/"
install -m 755 "$artifacts/lizard-mail-caldav-worker" "$contents/MacOS/"
install -m 755 "$artifacts/lizard-mail-render-worker" "$service_contents/MacOS/"
install -m 755 "$artifacts/lizard-mail-renderer-service" "$service_contents/MacOS/"
cp packaging/macos/app-info.plist "$contents/Info.plist"
cp packaging/macos/service-info.plist "$service_contents/Info.plist"
for plist in "$contents/Info.plist" "$service_contents/Info.plist"; do
    /usr/libexec/PlistBuddy -c "Add :CFBundleVersion string ${version#lizard-mail-gui }" "$plist"
    /usr/libexec/PlistBuddy -c "Add :CFBundleShortVersionString string ${version#lizard-mail-gui }" "$plist"
done

identity=${LIZARD_MACOS_SIGN_IDENTITY:--}
codesign --force --sign "$identity" --options runtime "$contents/MacOS/lizard-mail-sync-worker"
codesign --force --sign "$identity" --options runtime "$contents/MacOS/lizard-mail-caldav-worker"
codesign --force --sign "$identity" --options runtime "$service_contents/MacOS/lizard-mail-render-worker"
codesign --force --sign "$identity" --options runtime "$service"
codesign --force --sign "$identity" --options runtime "$app"
codesign --verify --strict --deep "$app"
