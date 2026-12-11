#!/usr/bin/env bash
set -euo pipefail

root=$(mktemp -d "${RUNNER_TEMP:-/tmp}/lizard-attachment-filesystem-probe.XXXXXX")
trap 'rm -rf -- "$root"' EXIT

printf '%s\n' 'Linux filesystem and execution classification'
for name in program.sh program.desktop program.run program.AppImage program.exe. 'program.exe::$DATA'; do
    printf '#!/bin/sh\nprintf marker >%q\n' "$root/$name.marker" >"$root/$name"
    printf 'ENTRY name=<%s> mime=<%s> mode=<%s>\n' \
        "$name" "$(file --brief --mime-type "$root/$name")" "$(stat -c %a "$root/$name")"
done

set +e
"$root/program.sh" >/dev/null 2>&1
direct_status=$?
direct_marker=$([[ -e "$root/program.sh.marker" ]] && printf true || printf false)
rm -f -- "$root/program.sh.marker"
bash "$root/program.sh" >/dev/null 2>&1
interpreter_status=$?
interpreter_marker=$([[ -e "$root/program.sh.marker" ]] && printf true || printf false)
set -e
printf 'EXEC direct_without_x=%s marker=%s\n' "$direct_status" "$direct_marker"
printf 'EXEC explicit_bash=%s marker=%s\n' "$interpreter_status" "$interpreter_marker"

