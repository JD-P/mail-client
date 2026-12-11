#!/usr/bin/env bash
set -euo pipefail

root=$(mktemp -d "$RUNNER_TEMP/lizard-attachment-filesystem-probe.XXXXXX")
trap 'rm -rf -- "$root"' EXIT

printf '%s\n' 'macOS filesystem materialization'
python3 - "$root" <<'PY'
import os
from pathlib import Path
import sys

root = Path(sys.argv[1])
for name in [
    "program.command.", "program.command ", "CON.txt", "Admin.txt", "admin.txt",
    "caf\u00e9.txt", "cafe\u0301.txt",
]:
    try:
        path = root / name
        path.write_bytes(("probe:" + name).encode())
        print(f"CREATE ok logical=<{name}> stored=<{path.name}> exists={path.exists()}")
    except Exception as error:
        print(f"CREATE error logical=<{name}> type={type(error).__name__} message={error}")
for path in root.iterdir():
    print(f"ENTRY name=<{path.name}> length={path.stat().st_size}")
PY

printf '%s\n' 'macOS LaunchServices and UTI classification'
cat >"$root/probe.swift" <<'SWIFT'
import AppKit
import Foundation
import UniformTypeIdentifiers

let root = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let extensions = [
    "app", "command", "tool", "terminal", "workflow", "action", "webloc", "inetloc",
    "dmg", "pkg", "sh", "jar", "zip", "pdf", "txt"
]
for ext in extensions {
    let url = root.appendingPathComponent("sample.\(ext)")
    FileManager.default.createFile(atPath: url.path, contents: Data("probe".utf8))
    let type = UTType(filenameExtension: ext)
    let executable = type?.conforms(to: .executable) ?? false
    let application = type?.conforms(to: .application) ?? false
    let handler = NSWorkspace.shared.urlForApplication(toOpen: url)?.path ?? "<none>"
    print("CLASS extension=.\(ext) uti=\(type?.identifier ?? "<none>") executable=\(executable) application=\(application) handler=\(handler)")
}
SWIFT
swift "$root/probe.swift" "$root"

printf '%s\n' 'macOS quarantine control'
plain="$root/plain-download.zip"
printf 'PK\005\006\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000' >"$plain"
if xattr -p com.apple.quarantine "$plain" >/dev/null 2>&1; then
    printf '%s\n' 'QUARANTINE unexpected-before=true'
else
    printf '%s\n' 'QUARANTINE before=false'
fi
xattr -w com.apple.quarantine '0081;00000000;Lizard Mail;' "$plain"
printf 'QUARANTINE after=true value=<%s>\n' "$(xattr -p com.apple.quarantine "$plain")"

printf '%s\n' 'macOS safe execution probes'
command_file="$root/execute.command"
marker="$root/command-executed.txt"
printf '#!/bin/sh\nprintf marker >%q\n' "$marker" >"$command_file"
chmod 0644 "$command_file"
open -a Terminal "$command_file" || true
sleep 3
printf 'EXEC extension=.command mode=0644 marker=%s\n' "$([[ -e "$marker" ]] && printf true || printf false)"
chmod 0755 "$command_file"
open -a Terminal "$command_file" || true
sleep 3
printf 'EXEC extension=.command mode=0755 marker=%s\n' "$([[ -e "$marker" ]] && printf true || printf false)"
killall Terminal >/dev/null 2>&1 || true

