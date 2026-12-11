use crate::xpc::{
    xpc_connection_resume, xpc_connection_set_event_handler, CANCEL, INPUT, OUTPUT, STATUS,
    WORKER_NAME,
};
use block2::RcBlock;
use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
    fs::File,
    io::{self, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
    time::{Duration, Instant},
};

const RENDER_DEADLINE: Duration = Duration::from_secs(8);

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *mut c_void) -> *mut c_void;
    fn xpc_main(handler: extern "C" fn(*mut c_void)) -> !;
    fn xpc_connection_set_target_queue(connection: *mut c_void, queue: *mut c_void);
    fn xpc_connection_get_euid(connection: *mut c_void) -> libc::uid_t;
    fn xpc_get_type(object: *mut c_void) -> *const c_void;
    static _xpc_type_dictionary: u8;
    fn xpc_dictionary_dup_fd(dictionary: *mut c_void, key: *const c_char) -> c_int;
}

// xpc_main takes a C function pointer. The serial queue is published before
// entering XPC and held for the lifetime of the supervisor.
static JOBS: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

/// Run the XPC supervisor from its macOS bundle executable.
pub fn run_service() -> io::Result<()> {
    // SAFETY: SIGPIPE is a valid signal. A closed GUI pipe must not abort the
    // supervisor while it is reaping the worker.
    if unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) } == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a null attribute creates a serial queue.
    let queue = unsafe {
        dispatch_queue_create(
            c"com.lizardmail.gui.renderer.jobs".as_ptr(),
            ptr::null_mut(),
        )
    };
    if queue.is_null() {
        return Err(io::Error::other("could not create the renderer job queue"));
    }
    JOBS.store(queue, Ordering::Release);
    // SAFETY: accept_peer is valid for the lifetime of the service.
    unsafe { xpc_main(accept_peer) }
}

extern "C" fn accept_peer(peer: *mut c_void) {
    let queue = JOBS.load(Ordering::Acquire);
    if peer.is_null() || queue.is_null() {
        return;
    }
    let handler = RcBlock::new(move |event: *mut c_void| {
        if event.is_null() {
            return;
        }
        // SAFETY: XPC keeps the peer and event alive for this callback.
        // XPC_TYPE_DICTIONARY is the address of the exported type descriptor.
        let accepted = unsafe {
            xpc_get_type(event) == ptr::addr_of!(_xpc_type_dictionary).cast()
                && xpc_connection_get_euid(peer) == libc::geteuid()
        };
        if accepted {
            render(event);
        }
    });
    // SAFETY: XPC supplied this live peer, and the published queue stays live.
    // The event handler block is copied by XPC.
    unsafe {
        xpc_connection_set_target_queue(peer, queue);
        xpc_connection_set_event_handler(peer, &handler);
        xpc_connection_resume(peer);
    }
}

fn pipe_end(request: *mut c_void, key: &CStr, mode: c_int) -> Option<OwnedFd> {
    // SAFETY: accept_peer verified that request is a live XPC dictionary.
    let fd = unsafe { xpc_dictionary_dup_fd(request, key.as_ptr()) };
    if fd < 0 {
        return None;
    }
    // SAFETY: xpc_dictionary_dup_fd transferred a new descriptor.
    let pipe = unsafe { OwnedFd::from_raw_fd(fd) };
    if fd <= libc::STDERR_FILENO {
        return None;
    }
    // SAFETY: pipe keeps fd live during these checks.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || flags & libc::O_ACCMODE != mode {
        return None;
    }
    let mut info = MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, info.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: fstat filled the output structure on success.
    (unsafe { info.assume_init() }.st_mode & libc::S_IFMT == libc::S_IFIFO).then_some(pipe)
}

fn render(request: *mut c_void) {
    let Some(status) = pipe_end(request, STATUS, libc::O_WRONLY) else {
        return;
    };
    let successful = match (
        pipe_end(request, INPUT, libc::O_RDONLY),
        pipe_end(request, OUTPUT, libc::O_WRONLY),
        pipe_end(request, CANCEL, libc::O_RDONLY),
    ) {
        (Some(input), Some(output), Some(cancel)) => {
            let child = start_renderer(&input, &output);
            drop(input);
            drop(output);
            child.is_ok_and(|pid| wait_for_renderer(pid, &cancel))
        }
        _ => false,
    };
    // Only the supervisor owns this pipe. Require a successful worker exit
    // and reap before the GUI accepts an otherwise valid frame.
    let _ = File::from(status).write_all(&[u8::from(successful)]);
}

struct SpawnActions(libc::posix_spawn_file_actions_t);

impl SpawnActions {
    fn new() -> io::Result<Self> {
        let mut actions = MaybeUninit::uninit();
        // SAFETY: init writes a new handle to actions on success.
        spawn_result(unsafe { libc::posix_spawn_file_actions_init(actions.as_mut_ptr()) })?;
        Ok(Self(unsafe { actions.assume_init() }))
    }
}

impl Drop for SpawnActions {
    fn drop(&mut self) {
        // SAFETY: this handle was initialized by posix_spawn_file_actions_init.
        unsafe { libc::posix_spawn_file_actions_destroy(&mut self.0) };
    }
}

struct SpawnAttributes(libc::posix_spawnattr_t);

impl SpawnAttributes {
    fn new() -> io::Result<Self> {
        let mut attributes = MaybeUninit::uninit();
        // SAFETY: init writes a new handle to attributes on success.
        spawn_result(unsafe { libc::posix_spawnattr_init(attributes.as_mut_ptr()) })?;
        Ok(Self(unsafe { attributes.assume_init() }))
    }
}

impl Drop for SpawnAttributes {
    fn drop(&mut self) {
        // SAFETY: this handle was initialized by posix_spawnattr_init.
        unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
    }
}

fn spawn_result(status: c_int) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status))
    }
}

fn start_renderer(input: &OwnedFd, output: &OwnedFd) -> io::Result<libc::pid_t> {
    let worker = std::env::current_exe()?.with_file_name(WORKER_NAME);
    let executable = CString::new(worker.as_os_str().as_bytes())?;
    let args = [executable.as_ptr().cast_mut(), ptr::null_mut()];
    let env = [c"LANG=C.UTF-8".as_ptr().cast_mut(), ptr::null_mut()];
    let mut actions = SpawnActions::new()?;
    let mut attributes = SpawnAttributes::new()?;
    let mut pid = 0;
    // SAFETY: both spawn handles, the referenced pipes, and the terminated
    // argument and environment lists are valid throughout the spawn.
    unsafe {
        spawn_result(libc::posix_spawnattr_setflags(
            &mut attributes.0,
            libc::POSIX_SPAWN_CLOEXEC_DEFAULT as libc::c_short,
        ))?;
        spawn_result(libc::posix_spawn_file_actions_adddup2(
            &mut actions.0,
            input.as_raw_fd(),
            libc::STDIN_FILENO,
        ))?;
        spawn_result(libc::posix_spawn_file_actions_adddup2(
            &mut actions.0,
            output.as_raw_fd(),
            libc::STDOUT_FILENO,
        ))?;
        spawn_result(libc::posix_spawn_file_actions_addopen(
            &mut actions.0,
            libc::STDERR_FILENO,
            c"/dev/null".as_ptr(),
            libc::O_WRONLY,
            0,
        ))?;
        spawn_result(libc::posix_spawn(
            &mut pid,
            executable.as_ptr(),
            &actions.0,
            &attributes.0,
            args.as_ptr(),
            env.as_ptr(),
        ))?;
    }
    Ok(pid)
}

fn interrupted() -> bool {
    io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
}

fn wait_for_renderer(pid: libc::pid_t, cancel: &OwnedFd) -> bool {
    let deadline = Instant::now() + RENDER_DEADLINE;
    let mut status = 0;
    let mut cancellation = libc::pollfd {
        fd: cancel.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: pid identifies our child and status is writable.
        let done = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if done == pid {
            return libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
        }
        if done < 0 && !interrupted() {
            return false;
        }
        if Instant::now() >= deadline {
            break;
        }
        // SAFETY: cancellation is one valid pollfd and cancel keeps its fd live.
        // A closed GUI writer makes poll return POLLHUP and cancels the job.
        let ready = unsafe { libc::poll(&mut cancellation, 1, 1) };
        if ready > 0 || (ready < 0 && !interrupted()) {
            break;
        }
    }
    // SAFETY: pid still refers to the child we have not yet reaped.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        while libc::waitpid(pid, &mut status, 0) < 0 && interrupted() {}
    }
    false
}
