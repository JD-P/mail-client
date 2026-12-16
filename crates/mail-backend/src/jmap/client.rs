use super::{
    protocol_error,
    transport::{Exchange, Response, Transport},
    JmapEngineConfig,
};
use crate::{BackendError, ImapCredential, JmapSettings, Result};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use url::Url;

pub(super) const CORE: &str = "urn:ietf:params:jmap:core";
pub(super) const MAIL: &str = "urn:ietf:params:jmap:mail";
pub(super) const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
const MAX_JSON_BYTES: usize = 8 * 1024 * 1024;
const MAX_SESSION_BYTES: usize = 256 * 1024;
const MAX_URL_BYTES: usize = 4096;
const MAX_REDIRECTS: usize = 4;

pub(crate) fn validate_settings(settings: &JmapSettings) -> Result<()> {
    let url = Url::parse(&settings.session_url)
        .map_err(|_| BackendError::InvalidInput("enter an HTTPS JMAP session URL".into()))?;
    if !safe_url(&url)
        || settings.username.is_empty()
        || settings.username.len() > 1024
        || settings.username.trim() != settings.username
        || settings.username.chars().any(char::is_control)
    {
        return Err(BackendError::InvalidInput(
            "JMAP requires a valid HTTPS session URL and username".into(),
        ));
    }
    Ok(())
}

pub(super) fn safe_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && url.as_str().len() <= MAX_URL_BYTES
}

pub(super) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

// Cyrus uses the full login address for virtual-domain account and identity
// IDs. Accept that spelling without accepting characters that may change a URL.
pub(super) fn valid_principal_id(id: &str) -> bool {
    valid_id(id)
        || (id.len() <= 255
            && id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.+@".contains(&c))
            && crate::identity::normalize_address(id).is_ok())
}

pub(super) fn valid_state(state: &str) -> bool {
    !state.is_empty() && state.len() <= 512 && !state.chars().any(char::is_control)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionDocument {
    capabilities: BTreeMap<String, Value>,
    accounts: BTreeMap<String, SessionAccount>,
    primary_accounts: BTreeMap<String, String>,
    api_url: String,
    download_url: String,
    upload_url: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionAccount {
    account_capabilities: BTreeMap<String, Value>,
    is_read_only: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MethodDocument {
    method_responses: Vec<(String, Value, String)>,
}

pub(super) struct Session {
    transport: Transport,
    username: String,
    credential: ImapCredential,
    origin: Url,
    api_url: Url,
    download_template: String,
    upload_template: String,
    pub account_id: String,
    pub max_objects_in_get: usize,
    max_size_request: usize,
    max_size_upload: u64,
    pub can_submit: bool,
    pub read_only: bool,
}

pub(super) enum Call<T> {
    Result(T),
    Error(String),
}

impl Session {
    pub fn into_registration(self) -> (String, bool, ImapCredential) {
        (self.account_id, self.can_submit, self.credential)
    }

    pub async fn discover(
        settings: &JmapSettings,
        credential: ImapCredential,
        profile: &Path,
        config: &JmapEngineConfig,
    ) -> Result<Self> {
        validate_settings(settings)?;
        let origin =
            Url::parse(&settings.session_url).map_err(|_| protocol_error("invalid session URL"))?;
        let mut transport = Transport::new(origin.clone(), profile, config).await?;
        let mut url = origin.clone();
        let mut response = transport
            .exchange(
                &url,
                Exchange::Discover,
                &settings.username,
                &credential,
                Vec::new(),
                MAX_SESSION_BYTES,
            )
            .await?;
        for _ in 0..MAX_REDIRECTS {
            if !matches!(response.status.as_u16(), 301 | 302 | 303 | 307 | 308) {
                break;
            }
            let location = response
                .location
                .as_deref()
                .ok_or_else(|| protocol_error("session redirect was missing a location"))?;
            url = discovery_endpoint(&origin, &url, location)?;
            response = transport
                .exchange(
                    &url,
                    Exchange::Discover,
                    &settings.username,
                    &credential,
                    Vec::new(),
                    MAX_SESSION_BYTES,
                )
                .await?;
        }
        let document: SessionDocument = decode(response)?;
        let core = document
            .capabilities
            .get(CORE)
            .ok_or_else(|| protocol_error("server does not advertise JMAP Core"))?;
        if !document.capabilities.contains_key(MAIL) {
            return Err(protocol_error("server does not advertise JMAP Mail"));
        }
        let account_id = document
            .primary_accounts
            .get(MAIL)
            .filter(|id| valid_principal_id(id))
            .ok_or_else(|| protocol_error("server did not select a primary mail account"))?;
        let account = document
            .accounts
            .get(account_id)
            .filter(|account| account.account_capabilities.contains_key(MAIL))
            .ok_or_else(|| protocol_error("primary account has no mail capability"))?;
        let can_submit = !account.is_read_only
            && document.capabilities.contains_key(SUBMISSION)
            && account.account_capabilities.contains_key(SUBMISSION);
        // The authenticated Session resource may delegate API and blob work to
        // other HTTPS origins. Authorize only those exact origins; redirects
        // used to fetch the Session itself remain confined to the configured
        // origin above.
        let api_url = session_endpoint(&url, &document.api_url)?;
        let (upload_template, upload_url) = absolute_template(&url, &document.upload_url)?;
        let (download_template, download_url) = absolute_template(&url, &document.download_url)?;
        transport.allow_session_destination(&api_url)?;
        transport.allow_session_destination(&upload_url)?;
        transport.allow_session_destination(&download_url)?;
        let session = Self {
            transport,
            username: settings.username.clone(),
            credential,
            origin: origin.clone(),
            api_url,
            download_template,
            upload_template,
            account_id: account_id.clone(),
            max_objects_in_get: limit(core, "maxObjectsInGet", 32).min(64) as usize,
            max_size_request: limit(core, "maxSizeRequest", MAX_JSON_BYTES as u64)
                .min(MAX_JSON_BYTES as u64) as usize,
            max_size_upload: limit(core, "maxSizeUpload", 0),
            can_submit,
            read_only: account.is_read_only,
        };
        session.blob_url(&session.upload_template, "upload")?;
        session.blob_url(&session.download_template, "download")?;
        if session.max_objects_in_get == 0 || session.max_size_request == 0 {
            return Err(protocol_error("server advertised unusable request limits"));
        }
        Ok(session)
    }

    pub async fn call<T: DeserializeOwned>(&self, method: &str, args: Value) -> Result<Call<T>> {
        let using = if method.starts_with("EmailSubmission/") || method.starts_with("Identity/") {
            vec![CORE, MAIL, SUBMISSION]
        } else {
            vec![CORE, MAIL]
        };
        let document = serde_json::to_vec(&json!({
            "using": using,
            "methodCalls": [[method, args, "mail"]]
        }))?;
        if document.len() > self.max_size_request {
            return Err(protocol_error("JMAP request exceeds the negotiated limit"));
        }
        let response = self
            .transport
            .exchange(
                &self.api_url,
                Exchange::Method,
                &self.username,
                &self.credential,
                document,
                MAX_JSON_BYTES,
            )
            .await?;
        let mut replies = decode::<MethodDocument>(response)?.method_responses;
        if replies.is_empty() || replies.len() > 2 {
            return Err(protocol_error("unexpected number of JMAP method responses"));
        }
        let (name, args, call_id) = replies.remove(0);
        // A successful EmailSubmission/set can also return its implicit Email/set.
        if call_id != "mail"
            || (!replies.is_empty()
                && (method != "EmailSubmission/set"
                    || replies[0].0 != "Email/set"
                    || replies[0].2 != "mail"))
        {
            return Err(protocol_error("JMAP response did not match the request"));
        }
        if name == "error" {
            let kind = args
                .get("type")
                .and_then(Value::as_str)
                .filter(|kind| valid_id(kind))
                .ok_or_else(|| protocol_error("invalid JMAP method error"))?;
            return Ok(Call::Error(kind.to_owned()));
        }
        if name != method || args.get("accountId").and_then(Value::as_str) != Some(&self.account_id)
        {
            return Err(protocol_error(
                "JMAP response had the wrong method or account",
            ));
        }
        let result = serde_json::from_value(args)
            .map_err(|_| protocol_error("invalid JMAP method response"))?;
        Ok(Call::Result(result))
    }

    pub async fn method<T: DeserializeOwned>(&self, method: &str, args: Value) -> Result<T> {
        match self.call(method, args).await? {
            Call::Result(result) => Ok(result),
            Call::Error(kind) => Err(protocol_error(format!("{method} returned {kind}"))),
        }
    }

    pub async fn download(&self, blob_id: &str, max_bytes: usize) -> Result<Vec<u8>> {
        if !valid_id(blob_id) {
            return Err(protocol_error("invalid JMAP blob ID"));
        }
        let url = self.blob_url(&self.download_template, blob_id)?;
        let response = self
            .transport
            .exchange(
                &url,
                Exchange::Download,
                &self.username,
                &self.credential,
                Vec::new(),
                max_bytes,
            )
            .await?;
        successful_body(response)
    }

    pub async fn upload(&self, raw: Vec<u8>) -> Result<String> {
        if self.read_only || (self.max_size_upload > 0 && raw.len() as u64 > self.max_size_upload) {
            return Err(protocol_error(
                "message upload exceeds the permitted limits",
            ));
        }
        let expected = raw.len() as u64;
        let url = self.blob_url(&self.upload_template, "upload")?;
        let response = self
            .transport
            .exchange(
                &url,
                Exchange::Upload,
                &self.username,
                &self.credential,
                raw,
                MAX_SESSION_BYTES,
            )
            .await?;
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Upload {
            account_id: String,
            blob_id: String,
            size: u64,
        }
        let upload: Upload = decode(response)?;
        if upload.account_id != self.account_id
            || !valid_id(&upload.blob_id)
            || upload.size != expected
        {
            return Err(protocol_error(
                "JMAP upload did not identify the transferred blob",
            ));
        }
        Ok(upload.blob_id)
    }

    fn blob_url(&self, template: &str, blob_id: &str) -> Result<Url> {
        let expanded = template
            .replace("{accountId}", &self.account_id)
            .replace("{blobId}", blob_id)
            .replace("{name}", "message.eml")
            .replace("{type}", "message%2Frfc822");
        if expanded.contains(['{', '}']) {
            return Err(protocol_error("unsupported JMAP blob URL template"));
        }
        session_endpoint(&self.origin, &expanded)
    }
}

fn parse_endpoint(base: &Url, target: &str) -> Result<Url> {
    if target.len() > MAX_URL_BYTES || target.chars().any(char::is_control) {
        return Err(protocol_error("invalid URL in JMAP session"));
    }
    let url = base
        .join(target)
        .map_err(|_| protocol_error("invalid URL in JMAP session"))?;
    if !safe_url(&url) {
        return Err(protocol_error("invalid URL in JMAP session"));
    }
    Ok(url)
}

fn discovery_endpoint(origin: &Url, base: &Url, target: &str) -> Result<Url> {
    let url = parse_endpoint(base, target)?;
    if url.origin() != origin.origin() {
        return Err(protocol_error(
            "JMAP session redirect is outside the configured HTTPS origin",
        ));
    }
    Ok(url)
}

fn session_endpoint(base: &Url, target: &str) -> Result<Url> {
    parse_endpoint(base, target)
}

fn absolute_template(base: &Url, template: &str) -> Result<(String, Url)> {
    // URL serialization may percent-encode the braces in a path. Expand only
    // these RFC 8620 variables, even in that representation.
    if !template.contains("{accountId}") {
        return Err(protocol_error(
            "JMAP blob URL is missing its account variable",
        ));
    }
    let url = session_endpoint(base, template)?;
    let expanded = url.as_str().replace("%7B", "{").replace("%7D", "}");
    Ok((expanded, url))
}

fn limit(limits: &Value, name: &str, default: u64) -> u64 {
    limits.get(name).and_then(Value::as_u64).unwrap_or(default)
}

fn decode<T: DeserializeOwned>(response: Response) -> Result<T> {
    serde_json::from_slice(&successful_body(response)?)
        .map_err(|_| protocol_error("invalid JMAP JSON response"))
}

fn successful_body(response: Response) -> Result<Vec<u8>> {
    if !response.status.is_success() {
        return Err(protocol_error(format!(
            "server returned HTTP {}",
            response.status.as_u16()
        )));
    }
    Ok(response.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fastmail_session_can_delegate_to_regional_https_origins() {
        let configured = Url::parse("https://api.fastmail.com/jmap/session").unwrap();
        let api = session_endpoint(&configured, "https://phl.api.fastmail.com/jmap/api/").unwrap();
        let (upload, upload_url) = absolute_template(
            &configured,
            "https://phl.api.fastmail.com/jmap/upload/{accountId}/",
        )
        .unwrap();
        let (download, download_url) = absolute_template(
            &configured,
            "https://phl-www.fastmailusercontent.com/jmap/download/{accountId}/{blobId}/{name}?type={type}",
        )
        .unwrap();

        assert_eq!(api.host_str(), Some("phl.api.fastmail.com"));
        assert_eq!(upload_url.host_str(), Some("phl.api.fastmail.com"));
        assert_eq!(
            download_url.host_str(),
            Some("phl-www.fastmailusercontent.com")
        );
        assert!(upload.contains("/{accountId}/"));
        assert!(download.contains("/{accountId}/{blobId}/{name}"));
        assert!(download.ends_with("?type={type}"));
    }

    #[test]
    fn discovery_redirects_cannot_leave_configured_origin() {
        let configured = Url::parse("https://api.fastmail.com/jmap/session").unwrap();
        assert!(discovery_endpoint(
            &configured,
            &configured,
            "https://phl.api.fastmail.com/jmap/session"
        )
        .is_err());
        assert!(discovery_endpoint(&configured, &configured, "/another/session").is_ok());
    }

    #[test]
    fn delegated_session_destinations_still_require_safe_https_urls() {
        let configured = Url::parse("https://api.fastmail.com/jmap/session").unwrap();
        for target in [
            "http://phl.api.fastmail.com/jmap/api/",
            "https://user:secret@phl.api.fastmail.com/jmap/api/",
            "https://phl.api.fastmail.com/jmap/api/#fragment",
        ] {
            assert!(session_endpoint(&configured, target).is_err(), "{target}");
        }
    }
}
