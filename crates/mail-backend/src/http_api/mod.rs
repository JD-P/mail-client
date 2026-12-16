//! Versioned HTTP transport for a single backend profile.

mod auth;
mod client;
mod command;
mod engines;
mod operations;
mod profile;
mod runtime;
mod server;
mod special;

pub use auth::{Access, Device, Devices, PairRequest, PairResponse, Token};
pub use client::{HttpClient, MailClient};
pub use command::run_command;
pub use engines::CalDavClient;
pub use profile::{pair_profile, pair_profile_from_invite, profile_connection, ProfileConnection};
pub use server::{run_local, run_server, ServerMode};

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Failure {
    code: crate::ErrorCode,
    message: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BuildIdentity {
    pub version: String,
    pub commit: String,
}

pub fn build_identity() -> BuildIdentity {
    BuildIdentity {
        version: env!("CARGO_PKG_VERSION").into(),
        commit: env!("LIZARD_GIT_COMMIT").into(),
    }
}
