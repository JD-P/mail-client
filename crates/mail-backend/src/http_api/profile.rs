use super::{client::transport, runtime::Runtime, Access, Device, HttpClient, MailClient, Token};
use crate::{BackendError, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

// OS credential lookup must survive the Parr Mail product rename.
const KEYRING_SERVICE: &str = "Lizard Mail remote backend";
const CONNECTION: &str = "remote-connection.json";
const PREFERENCES: &str = "frontend-preferences.json";

#[derive(Serialize, Deserialize)]
struct Connection {
    origin: String,
    key: String,
    access: Access,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileConnection {
    pub origin: String,
    pub access: Access,
}

pub fn profile_connection(profile: &Path) -> Result<Option<ProfileConnection>> {
    let runtime = Runtime::prepare(profile).map_err(transport)?;
    let connection: Option<Connection> = runtime.read_setting(CONNECTION).map_err(transport)?;
    Ok(connection.map(|connection| ProfileConnection {
        origin: connection.origin,
        access: connection.access,
    }))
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
        matches!(self, Self::Http(http) if !http.is_local())
    }

    pub fn is_read_only(&self) -> bool {
        self.access() == Access::ReadOnly
    }

    pub fn access(&self) -> Access {
        match self {
            Self::Embedded(_) => Access::Admin,
            Self::Http(http) if http.is_local() => Access::Admin,
            Self::Http(http) => http
                .remote_profile
                .as_ref()
                .map_or(Access::ReadOnly, |profile| profile.access),
        }
    }
}

pub async fn pair_profile(
    profile: &Path,
    origin: &str,
    code: String,
    label: String,
) -> Result<Device> {
    let runtime = Runtime::prepare(profile).map_err(transport)?;
    let _pairing = runtime.lock_pairing().map_err(transport)?;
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

/// Redeem a copied invite code or the complete link emitted by add-device.
pub async fn pair_profile_from_invite(
    profile: &Path,
    origin: Option<&str>,
    invite: &str,
    label: String,
) -> Result<Device> {
    let (origin, code) = parse_invite(origin, invite)?;
    pair_profile(profile, origin.as_str(), code, label).await
}

fn parse_invite(origin: Option<&str>, invite: &str) -> Result<(reqwest::Url, String)> {
    use super::client::remote_origin;
    let origin = origin
        .map(str::trim)
        .filter(|origin| !origin.is_empty())
        .map(remote_origin)
        .transpose()?;
    let invite = invite.trim();
    if invite.is_empty() {
        return Err(BackendError::InvalidInput(
            "paste a pairing code or invite link".into(),
        ));
    }
    if let Ok(mut link) = reqwest::Url::parse(invite) {
        let code = link
            .fragment()
            .and_then(|fragment| fragment.strip_prefix("lizard-pair="))
            .filter(|code| !code.is_empty())
            .ok_or_else(|| BackendError::InvalidInput("invalid pairing link".into()))?
            .to_owned();
        link.set_fragment(None);
        let backend = remote_origin(link.as_str())?;
        if origin.as_ref().is_some_and(|origin| *origin != backend) {
            return Err(BackendError::InvalidInput(
                "the invite link points to a different backend".into(),
            ));
        }
        Ok((backend, code))
    } else {
        let origin = origin.ok_or_else(|| {
            BackendError::InvalidInput("enter the backend HTTPS URL with a pairing code".into())
        })?;
        Ok((origin, invite.to_owned()))
    }
}

fn entry(key: &str) -> Result<keyring::Entry> {
    keyring::Entry::new(KEYRING_SERVICE, key).map_err(credential_error)
}

fn credential_error(error: impl std::fmt::Display) -> BackendError {
    BackendError::CredentialStore(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_codes_and_invite_links_bound_to_the_right_https_origin() {
        let origin = "https://mail.example.test:7443/backend/";
        let link = format!("{origin}#lizard-pair=TEST-INVITE");
        let (url, code) = parse_invite(None, &link).unwrap();
        assert_eq!(url.as_str(), origin);
        assert_eq!(code, "TEST-INVITE");
        assert_eq!(parse_invite(Some(origin), " TEST-INVITE ").unwrap().1, code);
        assert!(parse_invite(None, "TEST-INVITE").is_err());
        assert!(parse_invite(Some("https://different.example.test/"), &link).is_err());
        assert!(parse_invite(None, "http://mail.example.test/#lizard-pair=INVITE").is_err());
    }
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
