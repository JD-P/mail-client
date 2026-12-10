#!/usr/bin/env python3
"""Retain source-level evidence for the Pass-6 native renderer review.

This is deliberately a contract probe, not a substitute for the native CI
self-tests.  It makes the exact launch and validation properties reviewed in
Pass 6 mechanically repeatable on a non-macOS/non-Windows audit host.
"""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]


def source(path: str) -> str:
    return (ROOT / path).read_text()


def require(text: str, needle: str, label: str) -> None:
    if needle not in text:
        raise AssertionError(f"missing {label}: {needle}")
    print(f"PASS {label}")


def require_order(text: str, needles: list[str], label: str) -> None:
    offsets = [text.index(needle) for needle in needles]
    if offsets != sorted(offsets) or len(set(offsets)) != len(offsets):
        raise AssertionError(f"wrong order for {label}: {needles}")
    print(f"PASS {label}")


def absent(text: str, needles: list[str], label: str) -> list[str]:
    missing = [needle for needle in needles if needle not in text]
    print(f"OBSERVATION {label}: {', '.join(missing) if missing else 'none'}")
    return missing


def main() -> None:
    mac_service = source("packaging/macos/renderer-service.c")
    mac_bridge = source("src/macos/renderer.c")
    mac_host = source("src/macos_renderer.rs")
    runtime = source("src/runtime.rs")
    windows = source("src/windows_renderer.rs")
    windows_acl = source("packaging/initialize-windows-renderer.ps1")
    worker = source("src/worker.rs")

    require(mac_service, "POSIX_SPAWN_CLOEXEC_DEFAULT", "macOS closes ambient descriptors")
    require(mac_service, "posix_spawn_file_actions_adddup2(&actions, input, STDIN_FILENO)",
            "macOS maps only the request input to stdin")
    require(mac_service, "posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO)",
            "macOS maps only the response output to stdout")
    require(mac_service, 'posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null"',
            "macOS gives stderr only /dev/null")
    require(mac_service, "S_ISFIFO(info.st_mode)", "macOS broker requires FIFO endpoints")
    require(mac_service, "xpc_connection_get_euid(peer) == geteuid()",
            "macOS broker rejects cross-uid clients")
    require(mac_service, "8ULL * NSEC_PER_SEC", "macOS supervisor has an eight-second wall limit")
    require(mac_service, "kill(pid, SIGKILL)", "macOS supervisor kills an over-time child")

    require(mac_bridge, '"(deny default)"', "macOS Seatbelt policy is deny-by-default")
    require(mac_bridge, "setrlimit(RLIMIT_AS", "macOS applies an address-space limit")
    require(mac_bridge, "setrlimit(RLIMIT_CPU", "macOS applies a CPU limit")
    require(mac_bridge, "setrlimit(RLIMIT_NPROC", "macOS applies a process limit")
    require(mac_bridge, 'open("/dev/null"', "macOS probes filesystem denial after sandbox entry")
    require(mac_bridge, "connect(fd", "macOS probes network denial after sandbox entry")
    require_order(
        runtime,
        [
            "crate::macos_renderer::set_limits()",
            "let fonts = Fonts::system()",
            "crate::macos_renderer::enter()",
        ],
        "macOS sets limits, preloads fixed fonts, then enters Seatbelt",
    )
    prepare = runtime.index("let fonts = prepare()?")
    read_job = runtime.index("let mut input = std::io::stdin().lock()", prepare)
    if prepare >= read_job:
        raise AssertionError("macOS preparation must finish before reading a sender job")
    print("PASS native worker preparation precedes attacker-controlled job input")
    require(mac_host, "exit_status != [1]", "macOS host requires supervisor-authenticated success")

    require(windows, "PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES",
            "Windows launches with an AppContainer token")
    require(windows, "PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT",
            "Windows opts into LPAC rather than broad AppContainer reads")
    require(windows, "PROC_THREAD_ATTRIBUTE_HANDLE_LIST",
            "Windows uses an explicit inherited-handle allowlist")
    require(windows, "PROC_THREAD_ATTRIBUTE_JOB_LIST",
            "Windows joins the Job Object at process creation")
    require(windows, "PROCESS_CREATION_CHILD_PROCESS_RESTRICTED",
            "Windows prohibits child-process creation")
    require(windows, "WIN32K_LOCKDOWN", "Windows disables Win32k system calls")
    for limit in [
        "JOB_OBJECT_LIMIT_ACTIVE_PROCESS",
        "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
        "JOB_OBJECT_LIMIT_PROCESS_MEMORY",
        "JOB_OBJECT_LIMIT_PROCESS_TIME",
    ]:
        require(windows, limit, f"Windows enables {limit}")
    require(windows, "caps.GroupCount != 0", "Windows worker rejects any capability")
    require_order(
        runtime,
        [
            "crate::windows_renderer::verify_sandbox()",
            "let fonts = Fonts::bundled(font_bytes)",
        ],
        "Windows verifies containment before loading fonts or reading a job",
    )
    require(windows, "file_denied", "Windows native probe checks private-file denial")
    require(windows, "WSAEACCES | WSASYSCALLFAILURE",
            "Windows native probe checks network denial")
    require(windows, "cancelled renderer did not exit promptly",
            "Windows native probe checks cancellation")
    require(windows, "renderer watchdog did not end the stalled job",
            "Windows native probe checks a stalled worker")
    require(windows_acl, '"*$($sid):(RX)"',
            "Windows grants the renderer only read/execute on its executable")

    require(worker, "const MAX_JOB: usize = 20_000_000", "host bounds serialized jobs")
    require(worker, "MAX_SURFACE_BYTES: u64 = 67_108_864", "host bounds pixel replies")
    require(worker, "const MAX_TRACE: usize = 16_777_216", "host bounds metadata replies")
    require(worker, "actual != surface.max_bytes as u64", "host validates worker surface length")
    require(runtime, "validate_selection_fragments(", "host validates selection geometry")
    require(runtime, "validate_reader_links(", "host validates link geometry")
    require(runtime, 'return Err(Error::Invalid("remote image metadata"))',
            "host validates remote-image metadata")

    absent(
        mac_service,
        ["xpc_connection_get_audit_token", "SecCodeCopyGuestWithAttributes"],
        "macOS broker has no code-signature/audit-token client allowlist",
    )
    absent(
        windows,
        [
            "PROHIBIT_DYNAMIC_CODE",
            "BLOCK_NON_MICROSOFT_BINARIES",
            "EXTENSION_POINT_DISABLE",
            "STRICT_HANDLE_CHECKS",
            "IMAGE_LOAD_NO_REMOTE",
            "IMAGE_LOAD_NO_LOW_LABEL",
        ],
        "Windows launch does not request additional exploit mitigations",
    )
    absent(
        windows,
        ["DeleteAppContainerProfile", "JobObjectIoRateControlInformation"],
        "Windows fixed AppContainer profile has no cleanup or disk-I/O budget",
    )

    print("RESULT source containment contract satisfied; observations require native follow-up")


if __name__ == "__main__":
    main()
