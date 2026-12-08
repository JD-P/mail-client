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
pub(crate) use unix::render_surface;
#[cfg(target_os = "macos")]
pub(crate) use unix::{exchange, nonblocking, read_exact, WorkerIo};

pub fn render(
    job: &[u8],
    width: u32,
    height: u32,
    cancellation: Option<&RenderCancellation>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    render_surface(
        job,
        SurfaceRequest {
            width,
            height,
            compact: false,
        },
        cancellation,
    )
}

#[cfg(not(unix))]
pub(crate) fn render_surface(
    _: &[u8],
    _: SurfaceRequest,
    _: Option<&RenderCancellation>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    Err(Error::Resource(
        "no standalone renderer sandbox for this platform".into(),
    ))
}

const MAX_JOB: usize = 20_000_000;
const MAX_TRACE: usize = 16_777_216;
pub(crate) const MAX_SURFACE_BYTES: u64 = 67_108_864;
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

#[derive(Clone, Copy)]
pub(crate) struct SurfaceRequest {
    pub width: u32,
    pub height: u32,
    pub compact: bool,
}

pub(crate) struct SurfaceResponse {
    max_bytes: usize,
    row_bytes: usize,
    compact: bool,
}

impl SurfaceRequest {
    pub(crate) fn response(self, job: &[u8]) -> Result<SurfaceResponse> {
        if job.len() > MAX_JOB {
            return Err(Error::Budget("job bytes"));
        }
        let stride = self
            .width
            .checked_mul(4)
            .ok_or(Error::Budget("surface stride"))?;
        let max_bytes = image_len(self.width, self.height, stride, MAX_SURFACE_BYTES)?;
        Ok(SurfaceResponse {
            max_bytes,
            row_bytes: stride as usize,
            compact: self.compact,
        })
    }
}

pub(crate) fn send_job(job: &[u8], mut write: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    write(&(job.len() as u64).to_le_bytes())?;
    write(job)
}

pub(crate) fn receive_frame(
    surface: SurfaceResponse,
    mut read: impl FnMut(&mut [u8]) -> Result<()>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut length = [0; 8];
    read(&mut length)?;
    let actual = u64::from_le_bytes(length);
    if let Some(stage) = FailureStage::decode(actual) {
        return Err(Error::Resource(stage.message().into()));
    }
    if actual != surface.max_bytes as u64
        && (!surface.compact
            || actual == 0
            || actual > surface.max_bytes as u64
            || !actual.is_multiple_of(surface.row_bytes as u64))
    {
        return Err(Error::Invalid("worker surface length"));
    }
    let mut rgba = vec![0; actual as usize];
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read};

    #[test]
    fn compact_frames_must_contain_whole_rows_within_the_requested_surface() {
        let request = SurfaceRequest {
            width: 3,
            height: 4,
            compact: true,
        };
        for (compact, length, valid) in [
            (true, 12u64, true),
            (true, 0, false),
            (true, 11, false),
            (true, 60, false),
            (false, 12, false),
            (false, 48, true),
        ] {
            let surface = SurfaceRequest { compact, ..request }
                .response(b"{}")
                .unwrap();
            let mut packet = Cursor::new([length.to_le_bytes().as_slice(), &[0; 68]].concat());
            let result = receive_frame(surface, |bytes| {
                packet
                    .read_exact(bytes)
                    .map_err(|_| Error::Invalid("short frame"))
            });
            assert_eq!(result.is_ok(), valid, "compact={compact}, length={length}");
            if let Ok((rgba, _)) = result {
                assert_eq!(rgba.len(), length as usize);
            } else {
                assert_eq!(
                    packet.position(),
                    8,
                    "reject the length before reading pixels"
                );
            }
        }
    }
}
