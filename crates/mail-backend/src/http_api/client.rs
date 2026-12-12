use super::{Failure, PairRequest, PairResponse, Token};
use crate::{Backend, BackendConfig, BackendError, ErrorCode, Result};
use reqwest::{redirect::Policy, Client, Response, StatusCode, Url};
use serde::{de::DeserializeOwned, Serialize};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use zeroize::Zeroizing;

const MAX_RESPONSE_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone)]
pub struct HttpClient {
    client: Client,
    origin: Url,
    token: Token,
    pub(super) remote_profile: Option<super::profile::RemoteProfile>,
}

impl HttpClient {
    pub(super) fn is_local(&self) -> bool {
        self.origin.scheme() == "http"
    }

    pub fn remote(origin: &str, token: Token) -> Result<Self> {
        Ok(Self {
            client: client(false)?,
            origin: remote_origin(origin)?,
            token,
            remote_profile: None,
        })
    }

    pub async fn pair(origin: &str, code: String, label: String) -> Result<PairResponse> {
        let origin = remote_origin(origin)?;
        let reply = client(false)?
            .post(endpoint(&origin, "v1/pairing/redeem")?)
            .timeout(Duration::from_secs(20))
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&PairRequest { code, label })?)
            .send()
            .await
            .map_err(transport)?;
        decode_reply(reply).await
    }

    pub async fn local(executable: &Path, profile: &Path) -> Result<Self> {
        let runtime = super::runtime::Runtime::prepare(profile).map_err(transport)?;
        if let Some(http) = Self::running_local(&runtime).await? {
            return Ok(http);
        }
        let token = Token::generate().map_err(transport)?;
        let mut child = Command::new(executable)
            .arg("--backend-local")
            .arg(profile)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(transport)?;
        let launch = async {
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| transport("Missing private input pipe"))?;
            stdin.write_all(token.bytes()).await.map_err(transport)?;
            drop(stdin);
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| transport("Missing private ready pipe"))?;
            let mut ready = BufReader::new(stdout).take(16);
            let mut result = String::new();
            ready.read_line(&mut result).await.map_err(transport)?;
            let port = result
                .trim_end()
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| transport("The local backend did not report a valid port"))?;
            Self::verify_local(port, token).await
        };
        match tokio::time::timeout(Duration::from_secs(90), launch).await {
            Ok(Ok(http)) => {
                tokio::spawn(async move {
                    let _ = child.wait().await;
                });
                Ok(http)
            }
            result => {
                let _ = child.kill().await;
                // Another frontend may have acquired the profile between
                // discovery and trying to start our own child.
                for _ in 0..30 {
                    if let Some(http) = Self::running_local(&runtime).await? {
                        return Ok(http);
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                match result {
                    Ok(Err(error)) => Err(error),
                    _ => Err(transport("The local backend did not start in time")),
                }
            }
        }
    }

    async fn running_local(runtime: &super::runtime::Runtime) -> Result<Option<Self>> {
        let Some((port, token)) = runtime.lookup().map_err(transport)? else {
            return Ok(None);
        };
        Ok(Self::verify_local(port, token).await.ok())
    }

    async fn verify_local(port: u16, token: Token) -> Result<Self> {
        let client = client(true)?;
        let origin = Url::parse(&format!("http://127.0.0.1:{port}/")).map_err(transport)?;
        let challenge = Token::generate().map_err(transport)?;
        let route = format!("v1/local/proof/{}", challenge.encode().as_str());
        let reply = client
            .get(endpoint(&origin, &route)?)
            .timeout(Duration::from_secs(1))
            .send()
            .await
            .map_err(transport)?;
        let signature: String = decode_reply(reply).await?;
        if !Token::from_encoded(&signature)
            .is_some_and(|actual| actual.matches(&token.proof(&challenge)))
        {
            return Err(transport("Could not verify the local backend"));
        }
        Ok(Self {
            client,
            origin,
            token,
            remote_profile: None,
        })
    }

    pub async fn call<R: DeserializeOwned>(
        &self,
        operation: &str,
        arguments: &impl Serialize,
    ) -> Result<R> {
        decode_reply(self.rpc_response(operation, arguments).await?).await
    }

    pub(super) async fn call_if_supported<R: DeserializeOwned>(
        &self,
        operation: &str,
        arguments: &impl Serialize,
    ) -> Result<Option<R>> {
        let response = self.rpc_response(operation, arguments).await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        decode_reply(response).await.map(Some)
    }

    async fn rpc_response(&self, operation: &str, arguments: &impl Serialize) -> Result<Response> {
        let route = format!("v1/rpc/{operation}");
        let url = endpoint(&self.origin, &route)?;
        let token = self.token.encode();
        self.client
            .post(url)
            .bearer_auth(&*token)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(arguments)?)
            .send()
            .await
            .map_err(transport)
    }
}

/// Frontend transport. Embedded mode allows embedders and existing tests to
/// supply an already-open backend. Desktop entry points use HTTP.
#[derive(Clone)]
pub enum MailClient {
    Embedded(Backend),
    Http(HttpClient),
}

impl MailClient {
    pub async fn open(config: BackendConfig) -> Result<Self> {
        Ok(Self::Embedded(Backend::open(config).await?))
    }

    pub async fn launch_local(profile: &Path) -> Result<Self> {
        let executable = std::env::current_exe().map_err(transport)?;
        Ok(Self::Http(HttpClient::local(&executable, profile).await?))
    }
}

impl From<Backend> for MailClient {
    fn from(backend: Backend) -> Self {
        Self::Embedded(backend)
    }
}

fn client(local: bool) -> Result<Client> {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let mut builder = Client::builder()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(10));
    if local {
        builder = builder.no_proxy();
    }
    builder.build().map_err(transport)
}

pub(super) fn remote_origin(origin: &str) -> Result<Url> {
    let url = Url::parse(origin).map_err(transport)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.path().ends_with('/')
    {
        return Err(BackendError::InvalidInput(
            "Enter an HTTPS backend URL ending in /".into(),
        ));
    }
    Ok(url)
}

fn endpoint(origin: &Url, route: &str) -> Result<Url> {
    let endpoint = origin.join(route).map_err(transport)?;
    if endpoint.origin() != origin.origin() || !endpoint.path().starts_with(origin.path()) {
        return Err(BackendError::InvalidInput("Invalid backend route".into()));
    }
    Ok(endpoint)
}

async fn decode_reply<T: DeserializeOwned>(mut reply: Response) -> Result<T> {
    let status = reply.status();
    if status == StatusCode::UNAUTHORIZED {
        return Err(BackendError::CredentialStore(
            "The server rejected the credential".into(),
        ));
    }
    if status == StatusCode::FORBIDDEN {
        return Err(BackendError::CredentialStore(
            "The device is not allowed to perform this operation".into(),
        ));
    }
    if status != StatusCode::OK && status != StatusCode::UNPROCESSABLE_ENTITY {
        return Err(transport(format!("HTTP backend returned {status}")));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = reply.chunk().await.map_err(transport)? {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(transport("HTTP backend response exceeded its size limit"));
        }
        bytes.extend_from_slice(&chunk);
    }
    if status == StatusCode::OK {
        Ok(serde_json::from_slice(&bytes)?)
    } else {
        let failure: Failure = serde_json::from_slice(&bytes)?;
        Err(match failure.code {
            ErrorCode::NotFound => BackendError::NotFound {
                entity: "Mail resource",
                id: failure.message,
            },
            ErrorCode::Conflict => BackendError::Conflict(failure.message),
            ErrorCode::InvalidInput => BackendError::InvalidInput(failure.message),
            code => BackendError::Transport {
                code,
                message: failure.message,
            },
        })
    }
}

pub(super) fn transport(error: impl std::fmt::Display) -> BackendError {
    BackendError::Transport {
        code: ErrorCode::Io,
        message: error.to_string(),
    }
}
