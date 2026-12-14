use std::{
    ffi::OsString,
    io,
    net::{SocketAddr, TcpStream},
    os::fd::{AsRawFd, FromRawFd, RawFd},
};
use tokio::process::{Child, Command};

pub(super) async fn spawn(mut command: Command, addresses: &[SocketAddr]) -> io::Result<Child> {
    let stream = tokio::time::timeout(
        super::CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect(addresses),
    )
    .await
    .map_err(|_| io::ErrorKind::TimedOut)??
    .into_std()?;
    let descriptor = stream.as_raw_fd();
    command.arg(descriptor.to_string());
    crate::caldav_worker::prepare_worker_command(&mut command).map_err(io::Error::other)?;
    // SAFETY: The live stream is held while spawning. The first pre-exec
    // action marks descriptors >= 3 close-on-exec. Only the TCP endpoint is
    // then made inheritable by the child.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(descriptor, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn()
}

pub(super) fn inherited_stream(argument: Option<OsString>) -> Result<TcpStream, String> {
    let descriptor: RawFd = argument
        .as_deref()
        .and_then(|value| value.to_str())
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 2)
        .ok_or("missing inherited JMAP TCP connection")?;
    // SAFETY: The worker is called after exec, before opening other
    // descriptors. A successful fcntl confirms the descriptor is open.
    if unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err("invalid inherited JMAP TCP connection".into());
    }
    // SAFETY: The descriptor is owned exclusively by this process and is
    // checked against the expected TCP peer before use.
    Ok(unsafe { TcpStream::from_raw_fd(descriptor) })
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(super) fn restrict() -> Result<(), String> {
    const LOAD: u16 = 0x20;
    const EQUAL: u16 = 0x15;
    const RETURN: u16 = 0x06;
    const ALLOW: u32 = 0x7fff_0000;
    const KILL: u32 = 0x8000_0000;
    const DENY: u32 = 0x0005_0000 | libc::EPERM as u32;
    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7;
    let statement = |code, k| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let equals = |k, jt, jf| libc::sock_filter {
        code: EQUAL,
        jt,
        jf,
        k,
    };
    let mut filter = vec![
        statement(LOAD, 4),
        equals(AUDIT_ARCH, 1, 0),
        statement(RETURN, KILL),
        statement(LOAD, 0),
    ];
    let allowed = [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_shutdown,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_epoll_pwait2,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_epoll_wait,
        libc::SYS_clock_gettime,
        libc::SYS_getrandom,
        libc::SYS_futex,
        libc::SYS_sched_yield,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_sigaltstack,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    for syscall in allowed {
        filter.push(equals(syscall as u32, 0, 1));
        filter.push(statement(RETURN, ALLOW));
    }
    filter.push(statement(RETURN, DENY));
    // The default denial also covers every x32 syscall number. No syscall
    // can acquire another socket or file descriptor after the filter is set.
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: Both prctl operations consume initialized arguments
    // synchronously. The worker owns the only thread that handles input.
    if unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) != 0
    } {
        return Err(format!(
            "could not restrict JMAP syscalls: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(super) fn restrict() -> Result<(), String> {
    Err("the JMAP syscall filter is unavailable on this architecture".into())
}
