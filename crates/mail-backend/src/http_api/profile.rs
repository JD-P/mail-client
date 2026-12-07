use super::{client::transport, runtime::Runtime, Access, Device, HttpClient, MailClient, Token};
use crate::{BackendError, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const KEYRING_SERVICE: &str = "Lizard Mail remote backend";
const CONNECTION: &str = "remote-connection.json";
const PREFERENCES: &str = "frontend-preferences.json";

#[derive(Serialize, Deserialize)]
struct Connection {
    origin: String,
    key: String,
    access: Access,
}

impl MailClient {
    pub async fn connect_profile(profile: &Path) -> Result<Self> {
        let runtime = Runtime::prepare(profile).map_err(transport)?;
        let connection: Option<Connection> = runtime.read_setting(CONNECTION).map_err(transport)?;
        let Some(connection) = connection else {
            return Self::launch_local(profile).await;
        };
        let token = tokio::task::spawn_blocking(move || {
            let entry = entry(&connection.key)?;
            let encoded = Zeroizing::new(entry.get_password().map_err(credential_error)?);
            let token = Token::from_encoded(&encoded)
                .ok_or_else(|| credential_error("Invalid saved device credential"))?;
            Ok::<_, BackendError>((connection, token))
        })
        .await
        .map_err(transport)??;
        let mut http = HttpClient::remote(&token.0.origin, token.1)?;
        http.remote_profile = Some(RemoteProfile {
            path: profile.to_path_buf(),
            access: token.0.access,
        });
        Ok(Self::Http(http))
    }

    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Http(http) if http.remote_profile.is_some())
    }

    pub fn is_read_only(&self) -> bool {
        matches!(self, Self::Http(http) if http.remote_profile.as_ref().is_some_and(|profile| profile.access == Access::ReadOnly))
    }
}

pub async fn pair_profile(
    profile: &Path,
    origin: &str,
    code: String,
    label: String,
) -> Result<Device> {
    let runtime = Runtime::prepare(profile).map_err(transport)?;
    let old: Option<Connection> = runtime.read_setting(CONNECTION).map_err(transport)?;
    let origin = super::client::remote_origin(origin)?.to_string();
    let connection = Connection {
        origin,
        key: uuid::Uuid::new_v4().to_string(),
        access: Access::ReadOnly,
    };
    // Check that a native credential store is available before consuming the invite.
    let key = connection.key.clone();
    tokio::task::spawn_blocking(move || {
        let entry = entry(&key)?;
        entry
            .set_password("pending pairing")
            .map_err(credential_error)?;
        entry.delete_credential().map_err(credential_error)
    })
    .await
    .map_err(transport)??;
    let response = HttpClient::pair(&connection.origin, code, label).await?;
    let mut connection = connection;
    connection.access = response.device.access;
    let encoded = Zeroizing::new(response.token);
    if Token::from_encoded(&encoded).is_none() {
        return Err(credential_error(
            "The server returned an invalid device credential",
        ));
    }
    tokio::task::spawn_blocking(move || {
        let keyring = entry(&connection.key)?;
        keyring.set_password(&encoded).map_err(credential_error)?;
        if let Err(error) = runtime.write_setting(CONNECTION, &connection) {
            let _ = keyring.delete_credential();
            return Err(transport(error));
        }
        if let Some(old) = old {
            if let Ok(keyring) = entry(&old.key) {
                let _ = keyring.delete_credential();
            }
        }
        Ok::<_, BackendError>(response.device)
    })
    .await
    .map_err(transport)?
}

fn entry(key: &str) -> Result<keyring::Entry> {
    keyring::Entry::new(KEYRING_SERVICE, key).map_err(credential_error)
}

fn credential_error(error: impl std::fmt::Display) -> BackendError {
    BackendError::CredentialStore(error.to_string())
}

#[derive(Clone)]
pub(super) struct RemoteProfile {
    path: PathBuf,
    access: Access,
}

impl RemoteProfile {
    pub fn get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let runtime = Runtime::prepare(&self.path).map_err(transport)?;
        let values: Option<Map<String, Value>> =
            runtime.read_setting(PREFERENCES).map_err(transport)?;
        values
            .and_then(|mut values| values.remove(key))
            .map(serde_json::from_value)
            .transpose()
            .map_err(Into::into)
    }

    pub fn set(&self, key: &str, value: Option<Value>) -> Result<()> {
        let runtime = Runtime::prepare(&self.path).map_err(transport)?;
        runtime
            .update_settings(PREFERENCES, |values| match value {
                Some(value) => {
                    values.insert(key.into(), value);
                }
                None => {
                    values.remove(key);
                }
            })
            .map_err(transport)
    }
}
