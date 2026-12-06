use super::{
    check_cancelled, receive_frame, send_job, RenderCancellation, SurfaceRequest, SurfaceResponse,
    CANCEL_POLL_INTERVAL, WALL_LIMIT,
};
use crate::core::*;
use std::{
    io,
    os::fd::AsRawFd,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub(crate) struct WorkerIo<'a> {
    deadline: Instant,
    cancellation: Option<&'a RenderCancellation>,
}

impl<'a> WorkerIo<'a> {
    pub(crate) fn new(cancellation: Option<&'a RenderCancellation>) -> Self {
        Self {
            deadline: Instant::now() + WALL_LIMIT,
            cancellation,
        }
    }

    fn poll(&self, fd: i32, event: i16) -> Result<()> {
        loop {
            check_cancelled(self.cancellation)?;
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Budget("worker deadline"));
            }
            let interval = if self.cancellation.is_some() {
                left.min(CANCEL_POLL_INTERVAL)
            } else {
                left
            };
            let mut p = libc::pollfd {
                fd,
                events: event,
                revents: 0,
            };
            let n = unsafe {
                libc::poll(
                    &mut p,
                    1,
                    interval.as_millis().max(1).min(i32::MAX as u128) as i32,
                )
            };
            if n < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(Error::Resource("worker poll".into()));
            }
            if n == 0 {
                continue;
            }
            if p.revents & event != 0 {
                return Ok(());
            }
            if p.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Err(Error::Resource("worker pipe closed".into()));
            }
        }
    }
}
pub(crate) fn nonblocking(fd: i32) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(Error::Resource("worker pipe flags".into()));
    }
    Ok(())
}
fn write_all(fd: i32, bytes: &[u8], io: &WorkerIo<'_>) -> Result<()> {
    let mut at = 0;
    while at < bytes.len() {
        io.poll(fd, libc::POLLOUT)?;
        let n = unsafe { libc::write(fd, bytes[at..].as_ptr().cast(), bytes.len() - at) };
        if n > 0 {
            at += n as usize;
        } else if n < 0
            && matches!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            )
        {
            continue;
        } else {
            return Err(Error::Resource("worker write".into()));
        }
    }
    Ok(())
}
pub(crate) fn read_exact(fd: i32, bytes: &mut [u8], io: &WorkerIo<'_>) -> Result<()> {
    let mut at = 0;
    while at < bytes.len() {
        io.poll(fd, libc::POLLIN)?;
        let n = unsafe { libc::read(fd, bytes[at..].as_mut_ptr().cast(), bytes.len() - at) };
        if n > 0 {
            at += n as usize;
        } else if n < 0
            && matches!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            )
        {
            continue;
        } else {
            return Err(Error::Resource("worker truncated response".into()));
        }
    }
    Ok(())
}
pub(crate) fn exchange(
    stdin: impl AsRawFd,
    stdout: impl AsRawFd,
    job: &[u8],
    surface: SurfaceResponse,
    io: &WorkerIo<'_>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    nonblocking(stdin.as_raw_fd())?;
    nonblocking(stdout.as_raw_fd())?;
    send_job(job, |bytes| write_all(stdin.as_raw_fd(), bytes, io))?;
    drop(stdin);
    receive_frame(surface, |bytes| read_exact(stdout.as_raw_fd(), bytes, io))
}

pub(crate) fn render_surface(
    job: &[u8],
    surface: SurfaceRequest,
    cancellation: Option<&RenderCancellation>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    check_cancelled(cancellation)?;
    let surface = surface.response(job)?;
    let mut child = Command::new(
        std::env::current_exe().map_err(|_| Error::Resource("worker executable".into()))?,
    )
    .arg("worker-stdio")
    .env_clear()
    .env("LANG", "C.UTF-8")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .map_err(|_| Error::Resource("worker spawn".into()))?;
    let result = (|| {
        let stdin = child.stdin.take().ok_or(Error::Invalid("worker stdin"))?;
        let stdout = child.stdout.take().ok_or(Error::Invalid("worker stdout"))?;
        let io = WorkerIo::new(cancellation);
        let frame = exchange(stdin, stdout, job, surface, &io)?;
        loop {
            check_cancelled(cancellation)?;
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() {
                        return Err(Error::Resource("worker failed".into()));
                    }
                    break;
                }
                Ok(None) => {
                    if Instant::now() >= io.deadline {
                        return Err(Error::Budget("worker exit deadline"));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(_) => return Err(Error::Resource("worker wait".into())),
            }
        }
        Ok(frame)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_interrupts_a_reader_waiting_on_a_pipe() {
        let (input, _writer) = io::pipe().unwrap();
        let cancellation = RenderCancellation::default();
        let io = WorkerIo::new(Some(&cancellation));
        let cancel = cancellation.clone();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            cancel.cancel();
        });
        let result = read_exact(input.as_raw_fd(), &mut [0], &io);
        thread.join().unwrap();
        assert_eq!(result, Err(Error::Resource("renderer cancelled".into())));
    }
}
