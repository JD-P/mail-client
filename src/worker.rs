//! Host-side bounded one-job transport. The child has no authority over paths,
//! surface dimensions, deadlines, or which subsequent message it receives.
use crate::core::*;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::render;
#[cfg(target_os = "macos")]
pub(crate) use unix::{exchange, nonblocking, read_exact, WorkerIo};

#[cfg(not(unix))]
pub fn render(
    _: &[u8],
    _: u32,
    _: u32,
    _: Option<&RenderCancellation>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    Err(Error::Resource(
        "no standalone renderer sandbox for this platform".into(),
    ))
}

const MAX_JOB: usize = 20_000_000;
const MAX_TRACE: usize = 16_777_216;
pub(crate) const WALL_LIMIT: Duration = Duration::from_secs(8);

pub(crate) const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Cancels a single disposable renderer job.
#[derive(Clone, Debug, Default)]
pub struct RenderCancellation(Arc<AtomicBool>);

impl RenderCancellation {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

pub(crate) fn check_cancelled(cancellation: Option<&RenderCancellation>) -> Result<()> {
    if cancellation.is_some_and(RenderCancellation::is_cancelled) {
        return Err(Error::Resource("renderer cancelled".into()));
    }
    Ok(())
}

// Failure headers are outside the valid surface-size range. The host decodes
// only these fixed labels and never displays sender-controlled worker output.
#[derive(Clone, Copy)]
pub(crate) enum FailureStage {
    Limits = 1,
    Input,
    Fonts,
    Sandbox,
    Render,
    Metadata,
}

impl FailureStage {
    pub(crate) fn header(self) -> u64 {
        u64::MAX - self as u64
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Limits => "could not set renderer resource limits",
            Self::Input => "renderer rejected its input",
            Self::Fonts => "renderer could not load its required system fonts",
            Self::Sandbox => "renderer could not enter its sandbox",
            Self::Render => "sandboxed renderer could not render the message",
            Self::Metadata => "renderer could not encode its bounded metadata",
        }
    }

    fn decode(header: u64) -> Option<Self> {
        [
            Self::Limits,
            Self::Input,
            Self::Fonts,
            Self::Sandbox,
            Self::Render,
            Self::Metadata,
        ]
        .into_iter()
        .find(|stage| stage.header() == header)
    }
}

pub(crate) fn render_surface_bytes(job: &[u8], width: u32, height: u32) -> Result<usize> {
    if job.len() > MAX_JOB {
        return Err(Error::Budget("job bytes"));
    }
    image_len(
        width,
        height,
        width
            .checked_mul(4)
            .ok_or(Error::Budget("surface stride"))?,
        67_108_864,
    )
}

pub(crate) fn send_job(job: &[u8], mut write: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    write(&(job.len() as u64).to_le_bytes())?;
    write(job)
}

pub(crate) fn receive_frame(
    expected: usize,
    mut read: impl FnMut(&mut [u8]) -> Result<()>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut length = [0; 8];
    read(&mut length)?;
    let actual = u64::from_le_bytes(length);
    if let Some(stage) = FailureStage::decode(actual) {
        return Err(Error::Resource(stage.message().into()));
    }
    if actual != expected as u64 {
        return Err(Error::Invalid("worker surface length"));
    }
    let mut rgba = vec![0; expected];
    read(&mut rgba)?;
    read(&mut length)?;
    let trace_len = u64::from_le_bytes(length);
    if trace_len > MAX_TRACE as u64 {
        return Err(Error::Budget("worker metadata"));
    }
    let mut trace = vec![0; trace_len as usize];
    read(&mut trace)?;
    Ok((rgba, trace))
}
