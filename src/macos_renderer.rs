use crate::core::{Error, Result};
use std::{
    ffi::{c_int, c_void},
    os::fd::AsRawFd,
    path::PathBuf,
    ptr::NonNull,
    time::Instant,
};

pub(crate) const SERVICE: &str = "com.lizardmail.gui.renderer.xpc";
pub(crate) const WORKER: &str = "lizard-mail-render-worker";

unsafe extern "C" {
    fn lizard_renderer_start(input: c_int, output: c_int, status: c_int) -> *mut c_void;
    fn lizard_renderer_disconnect(connection: *mut c_void);
    fn lizard_renderer_worker_limits() -> c_int;
    fn lizard_renderer_enter_sandbox() -> c_int;
}

struct Connection(NonNull<c_void>);

impl Drop for Connection {
    fn drop(&mut self) {
        unsafe { lizard_renderer_disconnect(self.0.as_ptr()) };
    }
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
    let service = if exe.file_name()? == WORKER {
        contents
    } else {
        contents.join("XPCServices").join(SERVICE).join("Contents")
    };
    Some(service.join("Resources").join("Fonts"))
}

pub(crate) fn render(job: &[u8], width: u32, height: u32) -> Result<(Vec<u8>, Vec<u8>)> {
    let expected = crate::worker::render_surface_bytes(job, width, height)?;
    if !bundle_contents().is_some_and(|path| path.join("XPCServices").join(SERVICE).is_dir()) {
        return Err(Error::Resource(
            "GUI renderer requires the macOS app bundle".into(),
        ));
    }

    let (worker_input, input) = std::io::pipe().map_err(pipe_error)?;
    let (output, worker_output) = std::io::pipe().map_err(pipe_error)?;
    let (status, worker_status) = std::io::pipe().map_err(pipe_error)?;
    let deadline = Instant::now() + crate::worker::WALL_LIMIT;
    let _connection = unsafe {
        NonNull::new(lizard_renderer_start(
            worker_input.as_raw_fd(),
            worker_output.as_raw_fd(),
            worker_status.as_raw_fd(),
        ))
    }
    .map(Connection)
    .ok_or_else(|| Error::Resource("cannot connect to GUI renderer service".into()))?;
    drop((worker_input, worker_output, worker_status));

    let frame = crate::worker::exchange(input, output, job, expected, deadline)?;
    let mut exit_status = [0];
    crate::worker::nonblocking(status.as_raw_fd())?;
    crate::worker::read_exact(status.as_raw_fd(), &mut exit_status, deadline)?;
    if exit_status != [1] {
        return Err(Error::Resource("GUI renderer failed".into()));
    }
    Ok(frame)
}

fn pipe_error(_: std::io::Error) -> Error {
    Error::Resource("GUI renderer pipes".into())
}

pub(crate) fn set_limits() -> Result<()> {
    if unsafe { lizard_renderer_worker_limits() } != 0 {
        return Err(Error::Resource(
            "macOS renderer resource limits unavailable".into(),
        ));
    }
    Ok(())
}

pub(crate) fn enter() -> Result<()> {
    if unsafe { lizard_renderer_enter_sandbox() } != 0 {
        return Err(Error::Resource("macOS renderer sandbox unavailable".into()));
    }
    Ok(())
}
