use crate::{
    core::{Error, Result},
    worker::{self, RenderCancellation, WorkerIo},
};
use lizard_macos_renderer::{Connection, WORKER_NAME};
use std::{
    ffi::{c_char, c_int, CStr},
    io::{PipeReader, PipeWriter},
    mem::{size_of, MaybeUninit},
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
    path::PathBuf,
    ptr,
    time::Instant,
};

pub(crate) const SERVICE: &str = "com.lizardmail.gui.renderer.xpc";

#[link(name = "sandbox")]
unsafe extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(error: *mut c_char);
}

fn bundle_contents() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    (macos.file_name()? == "MacOS" && contents.file_name()? == "Contents")
        .then(|| contents.to_owned())
}

pub(crate) fn font_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let contents = bundle_contents()?;
    let service = if exe.file_name()? == WORKER_NAME {
        contents
    } else {
        contents.join("XPCServices").join(SERVICE).join("Contents")
    };
    Some(service.join("Resources").join("Fonts"))
}

struct Worker {
    input: PipeWriter,
    output: PipeReader,
    status: PipeReader,
    cancel: PipeWriter,
    connection: Connection,
}

fn launch() -> Result<Worker> {
    if !bundle_contents().is_some_and(|path| path.join("XPCServices").join(SERVICE).is_dir()) {
        return Err(Error::Resource(
            "GUI renderer requires the macOS app bundle".into(),
        ));
    }

    let (worker_input, input) = std::io::pipe().map_err(pipe_error)?;
    let (output, worker_output) = std::io::pipe().map_err(pipe_error)?;
    let (status, worker_status) = std::io::pipe().map_err(pipe_error)?;
    let (worker_cancel, cancel) = std::io::pipe().map_err(pipe_error)?;
    let connection = Connection::connect(
        worker_input.as_fd(),
        worker_output.as_fd(),
        worker_status.as_fd(),
        worker_cancel.as_fd(),
    )
    .map_err(|error| Error::Resource(format!("cannot connect to GUI renderer service: {error}")))?;
    Ok(Worker {
        input,
        output,
        status,
        cancel,
        connection,
    })
}

pub(crate) fn render(
    job: &[u8],
    surface: worker::SurfaceRequest,
    cancellation: Option<&RenderCancellation>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    worker::check_cancelled(cancellation)?;
    let surface = surface.response(job)?;
    let io = WorkerIo::new(cancellation);
    let Worker {
        input,
        output,
        status,
        cancel: _cancel,
        connection: _connection,
    } = launch()?;
    let frame = worker::exchange(input, output, job, surface, &io)?;
    let mut exit_status = [0];
    worker::nonblocking(status.as_raw_fd())?;
    worker::read_exact(status.as_raw_fd(), &mut exit_status, &io)?;
    if exit_status != [1] {
        return Err(Error::Resource("GUI renderer failed".into()));
    }
    Ok(frame)
}

pub fn renderer_cancellation_probe() -> Result<()> {
    // Keep stdin open without a job so the bundled worker can only exit
    // promptly if the supervisor reacts to cancellation.
    let started = Instant::now();
    let Worker {
        input: _input,
        output: _output,
        status,
        cancel,
        connection: _connection,
    } = launch()?;
    drop(cancel);
    let mut exit_status = [1];
    worker::nonblocking(status.as_raw_fd())?;
    worker::read_exact(status.as_raw_fd(), &mut exit_status, &WorkerIo::new(None))?;
    if exit_status != [0] || started.elapsed() >= worker::WALL_LIMIT / 2 {
        return Err(Error::Resource(
            "cancelled renderer did not exit promptly".into(),
        ));
    }
    Ok(())
}

fn pipe_error(_: std::io::Error) -> Error {
    Error::Resource("GUI renderer pipes".into())
}

pub(crate) fn set_limits() -> Result<()> {
    // The shared cache and executable already occupy address space before
    // main. Budget 512 MiB of growth over the initial mapping.
    let mut task = MaybeUninit::<libc::mach_task_basic_info_data_t>::zeroed();
    let mut count = libc::MACH_TASK_BASIC_INFO_COUNT;
    // SAFETY: count describes the writable task info buffer, in Mach words.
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
        return Err(limits_error());
    }
    // SAFETY: task_info returned the complete basic info structure.
    let address_space = unsafe { task.assume_init() }
        .virtual_size
        .checked_add(512 * 1024 * 1024)
        .filter(|&size| size < libc::RLIM_INFINITY)
        .ok_or_else(limits_error)?;
    if unsafe { libc::getuid() } == 0 {
        return Err(limits_error());
    }
    for (resource, current, maximum) in [
        (libc::RLIMIT_AS, address_space, address_space),
        (libc::RLIMIT_CPU, 3, 4),
        (libc::RLIMIT_CORE, 0, 0),
        (libc::RLIMIT_NPROC, 0, 0),
    ] {
        let limit = libc::rlimit {
            rlim_cur: current,
            rlim_max: maximum,
        };
        // SAFETY: resource names a supported limit and limit is initialized.
        if unsafe { libc::setrlimit(resource, &limit) } != 0 {
            return Err(limits_error());
        }
    }
    Ok(())
}

fn limits_error() -> Error {
    Error::Resource("macOS renderer resource limits unavailable".into())
}

pub(crate) fn enter() -> Result<()> {
    // Seatbelt installs a process policy after approved fonts are loaded and
    // before the worker reads a render job.
    const PROFILE: &CStr = cr#"(version 1)
(deny default)
(allow sysctl-read
 (sysctl-name-prefix "hw.optional.")
 (sysctl-name "hw.activecpu")
 (sysctl-name "hw.ncpu")
 (sysctl-name "hw.logicalcpu")
 (sysctl-name "hw.logicalcpu_max")
 (sysctl-name "hw.physicalcpu")
 (sysctl-name "hw.pagesize"))"#;
    let mut diagnostic = ptr::null_mut();
    // SAFETY: PROFILE is NUL-terminated and diagnostic is valid for output.
    let result = unsafe { sandbox_init(PROFILE.as_ptr(), 0, &mut diagnostic) };
    if !diagnostic.is_null() {
        // SAFETY: sandbox_init allocated the diagnostic buffer.
        unsafe { sandbox_free_error(diagnostic) };
    }
    if result != 0 || !sandbox_is_enforced() {
        return Err(Error::Resource("macOS renderer sandbox unavailable".into()));
    }
    Ok(())
}

fn sandbox_is_enforced() -> bool {
    // /dev/null was available to the launcher. Require the worker's policy
    // to deny a fresh open as well as an outbound connection.
    let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd >= 0 {
        // SAFETY: open returned a live descriptor that we own.
        unsafe { libc::close(fd) };
        return false;
    }
    if !permission_denied() {
        return false;
    }
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return permission_denied();
    }
    // SAFETY: socket transferred ownership of this descriptor.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let address = libc::sockaddr_in {
        sin_len: size_of::<libc::sockaddr_in>() as u8,
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: libc::INADDR_LOOPBACK.to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: socket is live and address is an initialized IPv4 socket address.
    let result = unsafe {
        libc::connect(
            socket.as_raw_fd(),
            (&address as *const libc::sockaddr_in).cast(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    result < 0 && permission_denied()
}

fn permission_denied() -> bool {
    matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM | libc::EACCES)
    )
}
