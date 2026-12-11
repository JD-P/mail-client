//! The macOS renderer transport and supervisor share only the XPC pipe handoff.

#[cfg(all(target_os = "macos", feature = "service"))]
mod service;
#[cfg(target_os = "macos")]
mod xpc;

#[cfg(all(target_os = "macos", feature = "service"))]
pub use service::run_service;
#[cfg(target_os = "macos")]
pub use xpc::{Connection, WORKER_NAME};
