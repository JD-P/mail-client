use super::{
    server::{outcome, reply},
    Access, MailClient,
};
use crate::*;
use http_body_util::Full;
use hyper::{body::Bytes, Response, StatusCode};
use std::path::{Path, PathBuf};

macro_rules! wire_type {
    ($ty:ty) => {
        $ty
    };
    ($ty:ty => $wire:ty) => {
        $wire
    };
}

macro_rules! wire_arg {
    ($arg:ident) => {
        $arg
    };
    ($arg:ident => $wire:ty) => {
        &$arg
    };
}

#[derive(Clone, Copy)]
pub(super) enum Permission {
    Read,
    Write,
    Local,
    Admin,
}

impl Permission {
    fn allowed(self, access: Access, local: bool) -> bool {
        match self {
            Self::Read => true,
            Self::Write => access != Access::ReadOnly,
            Self::Local => local,
            Self::Admin => access == Access::Admin,
        }
    }
}

macro_rules! mail_operations {
    ($($service:ident $proxy:ident {
        $($permission:ident $method:ident ($($arg:ident : $ty:ty $(=> $wire:ty)?),*) -> $result:ty;)*
    })*) => {
        impl MailClient {
            $(pub fn $service(&self) -> $proxy<'_> { $proxy(self) })*
        }
        $(pub struct $proxy<'a>(pub(super) &'a MailClient);
        impl $proxy<'_> {
            $(pub async fn $method(&self, $($arg: $ty),*) -> Result<$result> {
                match self.0 {
                    MailClient::Embedded(backend) => backend.$service().$method($($arg),*).await,
                    MailClient::Http(client) => client.call(
                        concat!(stringify!($service), "/", stringify!($method)),
                        &($($arg,)*),
                    ).await,
                }
            })*
        })*
        pub(super) async fn dispatch(
            backend: &Backend, operation: &str, access: Access, local: bool, args: &[u8],
        ) -> Response<Full<Bytes>> {
            match operation {
                $($(concat!(stringify!($service), "/", stringify!($method)) => {
                    if !Permission::$permission.allowed(access, local) {
                        return reply(StatusCode::FORBIDDEN, &"Operation not permitted");
                    }
                    let Ok(($($arg,)*)) = serde_json::from_slice::<($(wire_type!($ty $(=> $wire)?),)*)>(args) else {
                        return reply(StatusCode::BAD_REQUEST, &"Invalid operation arguments");
                    };
                    outcome(backend.$service().$method($(wire_arg!($arg $(=> $wire)?)),*).await)
                })*)*
                _ => super::special::dispatch(backend, operation, access, local, args).await,
            }
        }
    }
}

include!("catalog.rs");
