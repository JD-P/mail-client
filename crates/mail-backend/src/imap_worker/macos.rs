use super::WorkerLimits;
use std::ffi::{CStr, CString};
use std::fmt::Write;
use std::io;
use std::net::SocketAddr;
use std::path::Path;

unsafe extern "C" {
    fn sandbox_init(
        profile: *const libc::c_char,
        flags: u64,
        error: *mut *mut libc::c_char,
    ) -> libc::c_int;
    fn sandbox_free_error(error: *mut libc::c_char);
}

pub(super) fn install(
    profile: &Path,
    imap_addresses: &[SocketAddr],
    limits: &WorkerLimits,
) -> Result<(), String> {
    if !profile.is_absolute() {
        return Err("IMAP worker profile path must be absolute".into());
    }
    let mut policy = String::from(
        r#"(version 1)
(deny default)
(allow sysctl-read
    (sysctl-name-prefix "hw.optional.")
    (sysctl-name "hw.activecpu")
    (sysctl-name "hw.logicalcpu")
    (sysctl-name "hw.logicalcpu_max")
    (sysctl-name "hw.ncpu")
    (sysctl-name "hw.pagesize")
    (sysctl-name "hw.physicalcpu"))
"#,
    );
    for ancestor in profile.ancestors() {
        write_path_rule(&mut policy, "file-read-metadata", "literal", ancestor)?;
    }
    for name in ["mail.db", "mail.db-wal", "mail.db-tshm"] {
        write_path_rule(
            &mut policy,
            "file-read* file-write*",
            "literal",
            &profile.join(name),
        )?;
    }
    for name in ["blobs", "downloads"] {
        write_path_rule(
            &mut policy,
            "file-read* file-write*",
            "subpath",
            &profile.join(name),
        )?;
    }
    for address in imap_addresses {
        writeln!(
            policy,
            r#"(allow network-outbound (remote tcp "{address}"))"#
        )
        .unwrap();
    }
    // Match the encrypted DKIM resolver in authentication.rs (Hickory's QUAD9).
    for address in [
        "9.9.9.9:853",
        "149.112.112.112:853",
        "[2620:fe::fe]:853",
        "[2620:fe::9]:853",
    ] {
        writeln!(
            policy,
            r#"(allow network-outbound (remote tcp "{address}"))"#
        )
        .unwrap();
    }
    let policy = CString::new(policy).map_err(|error| error.to_string())?;
    set_limits(limits)?;
    let mut error = std::ptr::null_mut();
    // SAFETY: The policy lives through the call. Seatbelt owns the optional
    // returned diagnostic, which is read and freed below.
    let result = unsafe { sandbox_init(policy.as_ptr(), 0, &mut error) };
    let detail = if error.is_null() {
        None
    } else {
        // SAFETY: sandbox_init returns a terminated string on failure.
        let detail = unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned();
        unsafe { sandbox_free_error(error) };
        Some(detail)
    };
    if result != 0 {
        return Err(format!(
            "could not enter macOS Seatbelt: {}",
            detail.as_deref().unwrap_or("unknown error")
        ));
    }
    // Check a file open known to be available to the launcher. A configured
    // process must see a permission denial before handling any network input.
    require_denied(std::fs::File::open("/dev/null"), "opening /dev/null")
}

fn write_path_rule(
    policy: &mut String,
    rights: &str,
    filter: &str,
    path: &Path,
) -> Result<(), String> {
    let path = path
        .to_str()
        .ok_or("IMAP worker profile path is not UTF-8")?;
    if path.chars().any(char::is_control) {
        return Err("IMAP worker profile path contains control characters".into());
    }
    let quoted = path.replace('\\', "\\\\").replace('"', "\\\"");
    writeln!(
        policy,
        "({} {} ({} \"{}\"))",
        "allow", rights, filter, quoted
    )
    .unwrap();
    Ok(())
}

fn set_limits(limits: &WorkerLimits) -> Result<(), String> {
    // Darwin's shared cache and the executable are mapped before main. Limit
    // growth above that baseline, as for the macOS HTML renderer.
    let mut task = std::mem::MaybeUninit::<libc::mach_task_basic_info_data_t>::zeroed();
    let mut count = libc::MACH_TASK_BASIC_INFO_COUNT;
    // SAFETY: task points to an appropriately sized Mach info buffer.
    #[allow(deprecated)]
    let result = unsafe {
        libc::task_info(
            libc::mach_task_self(),
            libc::MACH_TASK_BASIC_INFO,
            task.as_mut_ptr().cast(),
            &mut count,
        )
    };
    if result != libc::KERN_SUCCESS || count != libc::MACH_TASK_BASIC_INFO_COUNT {
        return Err("could not measure IMAP worker address-space baseline".into());
    }
    // SAFETY: task_info succeeded and returned the full structure.
    let baseline = unsafe { task.assume_init() }.virtual_size;
    let memory = baseline
        .checked_add(limits.memory_bytes)
        .filter(|value| *value < libc::RLIM_INFINITY)
        .ok_or("IMAP worker address-space limit overflows")?;
    // SAFETY: getuid has no pointer arguments.
    if unsafe { libc::getuid() } == 0 {
        return Err("the macOS IMAP worker requires an unprivileged user".into());
    }
    for (resource, soft, hard) in [
        (libc::RLIMIT_AS, memory, memory),
        (
            libc::RLIMIT_CPU,
            limits.cpu_seconds,
            limits.cpu_seconds.saturating_add(1),
        ),
        (
            libc::RLIMIT_FSIZE,
            limits.file_size_bytes,
            limits.file_size_bytes,
        ),
        (libc::RLIMIT_CORE, 0, 0),
        (libc::RLIMIT_NOFILE, 128, 128),
        (libc::RLIMIT_NPROC, 0, 0),
    ] {
        let limit = libc::rlimit {
            rlim_cur: soft,
            rlim_max: hard,
        };
        // SAFETY: setrlimit only reads the initialized structure.
        if unsafe { libc::setrlimit(resource, &limit) } != 0 {
            return Err(format!(
                "could not set macOS IMAP worker resource limit {resource}: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

fn require_denied<T>(result: io::Result<T>, action: &str) -> Result<(), String> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(error) => Err(format!(
            "sandbox probe {action} did not return a permission denial: {error}"
        )),
        Ok(_) => Err(format!("sandbox unexpectedly allowed {action}")),
    }
}

pub(super) fn self_test(profile: &Path) -> Result<(), String> {
    use std::fs;
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::process::Command;
    use std::time::Duration;

    for dir in ["blobs", "downloads", "credentials"] {
        fs::create_dir_all(profile.join(dir)).map_err(|error| error.to_string())?;
    }
    fs::write(profile.join("credentials/secret"), b"synthetic credential")
        .map_err(|error| error.to_string())?;
    let profile = profile.canonicalize().map_err(|error| error.to_string())?;
    let allowed = TcpListener::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let address = allowed.local_addr().map_err(|error| error.to_string())?;
    let denied = TcpListener::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let other = denied.local_addr().map_err(|error| error.to_string())?;
    install(
        &profile,
        &[address],
        &WorkerLimits {
            memory_bytes: 512 * 1024 * 1024,
            cpu_seconds: 30,
            file_size_bytes: 64 * 1024 * 1024,
            tcp_ports: vec![address.port()],
        },
    )?;
    let blob = profile.join("blobs/sandbox-probe");
    fs::write(&blob, b"bounded worker")
        .map_err(|error| format!("write permitted blob: {error}"))?;
    fs::remove_file(blob).map_err(|error| format!("remove permitted blob: {error}"))?;
    require_denied(
        fs::read(profile.join("credentials/secret")),
        "reading profile credentials",
    )?;
    require_denied(
        fs::write(profile.join("sandbox-escape"), b"no"),
        "writing outside permitted profile paths",
    )?;
    require_denied(fs::read("/etc/passwd"), "reading an unrelated system file")?;
    if Command::new("/usr/bin/true").status().is_ok() {
        return Err("sandbox unexpectedly allowed a child process".into());
    }
    TcpStream::connect_timeout(&address, Duration::from_secs(2))
        .map_err(|error| format!("connect to the allowed IMAP endpoint: {error}"))?;
    require_denied(
        TcpStream::connect(other),
        "connecting to an unlisted TCP port",
    )?;
    require_denied(
        TcpStream::connect(([127, 0, 0, 2], address.port())),
        "connecting to an unlisted IP on the IMAP port",
    )?;
    require_denied(UdpSocket::bind("127.0.0.1:0"), "binding a UDP socket")?;
    println!("macOS IMAP sandbox verified");
    Ok(())
}
