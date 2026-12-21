//! The mail worker handles TLS and HTTP. Each invocation receives one
//! authenticated Session destination, a pinned address set and one credential,
//! and has no grant to open the mail profile.

use super::{client, protocol_error, JmapEngineConfig};
use crate::{imap_worker::WorkerLimits, ImapCredential, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, header, Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    rustls::{
        pki_types::{CertificateDer, ServerName},
        ClientConfig, RootCertStore,
    },
    TlsConnector,
};
use url::{Position, Url};
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_os = "linux")]
mod linux;

pub(crate) const WORKER_MODE: &str = "--jmap-http-v1";
const MAX_METADATA: usize = 256 * 1024;
const MAX_BODY: usize = 128 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) enum Exchange {
    Discover,
    Method,
    Download,
    Upload,
}

pub(super) struct Transport {
    allowed_origins: Vec<url::Origin>,
    executable: PathBuf,
    #[cfg(windows)]
    profile: PathBuf,
    roots: Vec<Vec<u8>>,
    deadline: Duration,
}

#[derive(Serialize, Deserialize)]
struct RequestHead {
    origin: String,
    url: String,
    operation: Exchange,
    authorization: String,
    addresses: Vec<SocketAddr>,
    roots: Vec<Vec<u8>>,
    max_bytes: usize,
}

impl Drop for RequestHead {
    fn drop(&mut self) {
        self.authorization.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct ResponseHead {
    status: u16,
    location: Option<String>,
}

pub(super) struct Response {
    pub status: StatusCode,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
enum Failure {
    Configuration,
    Sandbox,
    Connect,
    Tls,
    Http,
    Limit,
}

impl Failure {
    fn detail(&self) -> &'static str {
        match self {
            Self::Configuration => "invalid HTTP worker request",
            Self::Sandbox => "could not isolate the mail worker",
            Self::Connect => "could not connect to the configured HTTPS server",
            Self::Tls => "could not establish and verify the HTTPS connection",
            Self::Http => "invalid or interrupted HTTPS response",
            Self::Limit => "HTTPS response exceeds its byte limit",
        }
    }
}

impl Transport {
    pub async fn new(origin: Url, _profile: &Path, config: &JmapEngineConfig) -> Result<Self> {
        let executable = config
            .worker_path
            .canonicalize()
            .map_err(|_| protocol_error("could not find lizard-mail-sync-worker"))?;
        Ok(Self {
            allowed_origins: vec![origin.origin()],
            executable,
            #[cfg(windows)]
            profile: dunce::canonicalize(_profile)
                .map_err(|_| protocol_error("could not locate the mail profile"))?,
            roots: config.additional_root_certificates_der.clone(),
            deadline: config.request_timeout,
        })
    }

    /// Trust an HTTPS destination explicitly advertised by the authenticated
    /// JMAP Session resource. Discovery redirects are checked before this is
    /// called and remain confined to the configured origin.
    pub fn allow_session_destination(&mut self, url: &Url) -> Result<()> {
        if !client::safe_url(url) {
            return Err(protocol_error("invalid URL in JMAP session"));
        }
        let origin = url.origin();
        if !self.allowed_origins.contains(&origin) {
            self.allowed_origins.push(origin);
        }
        Ok(())
    }

    pub async fn exchange(
        &self,
        url: &Url,
        operation: Exchange,
        username: &str,
        credential: &ImapCredential,
        body: Vec<u8>,
        max_bytes: usize,
    ) -> Result<Response> {
        if !client::safe_url(url)
            || !self.allowed_origins.contains(&url.origin())
            || body.len() > MAX_BODY
        {
            return Err(protocol_error("invalid or oversized JMAP HTTP request"));
        }
        let addresses = resolve(url).await?;
        let max_bytes = max_bytes.min(MAX_BODY);
        let authorization = match credential {
            ImapCredential::Password(password) => {
                let basic = Zeroizing::new(format!("{username}:{}", password.expose()));
                format!("Basic {}", STANDARD.encode(basic.as_bytes()))
            }
            ImapCredential::OAuth2 { access_token } => format!("Bearer {}", access_token.expose()),
        };
        let head = RequestHead {
            origin: url.origin().ascii_serialization(),
            url: url.to_string(),
            operation,
            authorization,
            addresses: addresses.clone(),
            roots: self.roots.clone(),
            max_bytes,
        };
        let payload = packet(&head, &body)
            .map_err(|_| protocol_error("JMAP worker request exceeds its limits"))?;
        drop(head);
        drop(body);
        let reply_limit = max_bytes + MAX_METADATA + 4;
        let mut reply = self
            .run(payload, reply_limit, &addresses)
            .await
            .map_err(|error| {
                if error.kind() == io::ErrorKind::TimedOut {
                    protocol_error("JMAP request timed out")
                } else {
                    protocol_error("could not complete the isolated JMAP HTTP exchange")
                }
            })?;
        let (head, offset) = packet_head::<std::result::Result<ResponseHead, Failure>>(&reply)
            .map_err(|_| protocol_error("invalid JMAP worker response"))?;
        let head = head.map_err(|failure| protocol_error(failure.detail()))?;
        let status = StatusCode::from_u16(head.status)
            .map_err(|_| protocol_error("invalid JMAP HTTP status"))?;
        if reply.len() - offset > max_bytes {
            return Err(protocol_error(
                "JMAP worker response exceeds its byte limit",
            ));
        }
        reply.drain(..offset);
        Ok(Response {
            status,
            location: head.location,
            body: reply,
        })
    }

    #[cfg(windows)]
    async fn run(
        &self,
        payload: Zeroizing<Vec<u8>>,
        reply_limit: usize,
        addresses: &[SocketAddr],
    ) -> io::Result<Vec<u8>> {
        use crate::imap_worker::windows::{exchange, LaunchPolicy, Purpose};
        let limits = limits(addresses[0].port());
        exchange(
            &self.executable,
            LaunchPolicy {
                purpose: Purpose::Jmap,
                profile: &self.profile,
                limits: &limits,
                addresses,
                connect_timeout: CONNECT_TIMEOUT,
                mode: WORKER_MODE,
                response_limit: reply_limit,
            },
            payload,
            self.deadline,
        )
        .await
    }

    #[cfg(not(windows))]
    async fn run(
        &self,
        mut payload: Zeroizing<Vec<u8>>,
        reply_limit: usize,
        addresses: &[SocketAddr],
    ) -> io::Result<Vec<u8>> {
        use std::process::Stdio;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            process::Command,
        };
        let mut command = Command::new(&self.executable);
        command
            .arg(WORKER_MODE)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(target_os = "linux")]
        let mut child = linux::spawn(command, addresses).await?;
        #[cfg(not(target_os = "linux"))]
        let mut child = command.spawn()?;
        let mut input = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing worker input"))?;
        let mut output = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing worker output"))?;
        let result = tokio::time::timeout(self.deadline, async {
            input.write_u32(payload.len() as u32).await?;
            input.write_all(&payload).await?;
            input.shutdown().await?;
            payload.zeroize();
            let size = output.read_u32().await? as usize;
            if size > reply_limit {
                return Err(io::Error::other("oversized JMAP worker response"));
            }
            let mut reply = vec![0; size];
            output.read_exact(&mut reply).await?;
            if output.read(&mut [0]).await? != 0 || !child.wait().await?.success() {
                return Err(io::Error::other("incomplete JMAP worker exchange"));
            }
            Ok(reply)
        })
        .await;
        match result {
            Ok(Ok(reply)) => Ok(reply),
            result => {
                let _ = child.kill().await;
                result.unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut)))
            }
        }
    }
}

async fn resolve(url: &Url) -> Result<Vec<SocketAddr>> {
    let port = url
        .port_or_known_default()
        .ok_or_else(|| protocol_error("missing HTTPS port"))?;
    let mut addresses = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::lookup_host((hostname(url), port)),
    )
    .await
    .map_err(|_| protocol_error("JMAP hostname resolution timed out"))?
    .map_err(|_| protocol_error("could not resolve a JMAP destination hostname"))?
    .take(16)
    .collect::<Vec<_>>();
    addresses.sort_unstable();
    addresses.dedup();
    if addresses.is_empty() {
        return Err(protocol_error("JMAP destination hostname has no addresses"));
    }
    Ok(addresses)
}

fn limits(port: u16) -> WorkerLimits {
    WorkerLimits {
        memory_bytes: 768 * 1024 * 1024,
        cpu_seconds: 30,
        file_size_bytes: 0,
        tcp_ports: vec![port],
    }
}

fn packet(head: &impl Serialize, body: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let meta = Zeroizing::new(serde_json::to_vec(head)?);
    if meta.len() > MAX_METADATA || body.len() > MAX_BODY {
        return Err(io::Error::other("oversized mail worker packet"));
    }
    let mut result = Zeroizing::new(Vec::with_capacity(4 + meta.len() + body.len()));
    result.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    result.extend_from_slice(&meta);
    result.extend_from_slice(body);
    Ok(result)
}

fn packet_head<T: DeserializeOwned>(packet: &[u8]) -> io::Result<(T, usize)> {
    let size = packet
        .get(..4)
        .ok_or_else(|| io::Error::other("short mail worker packet"))?;
    let size = u32::from_be_bytes(size.try_into().unwrap()) as usize;
    if size > MAX_METADATA || size > packet.len() - 4 {
        return Err(io::Error::other("invalid mail worker packet length"));
    }
    let offset = 4 + size;
    Ok((serde_json::from_slice(&packet[4..offset])?, offset))
}

pub(crate) fn run_worker_process(
    _broker_argument: Option<std::ffi::OsString>,
) -> std::result::Result<(), String> {
    use std::io::{Read, Write};

    #[cfg(target_os = "linux")]
    let inherited = linux::inherited_stream(_broker_argument)?;
    #[cfg(windows)]
    let broker = {
        use crate::imap_worker::windows;
        windows::verify(None, windows::Purpose::Jmap)?;
        windows::broker_handle(_broker_argument)?
    };
    let mut input = std::io::stdin().lock();
    let mut length = [0; 4];
    input
        .read_exact(&mut length)
        .map_err(|error| error.to_string())?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_METADATA + MAX_BODY + 4 {
        return Err("oversized JMAP worker request".into());
    }
    let mut bytes = Zeroizing::new(vec![0; length]);
    input
        .read_exact(&mut bytes)
        .map_err(|error| error.to_string())?;
    drop(input);
    let (request, offset) =
        packet_head::<RequestHead>(&bytes).map_err(|error| error.to_string())?;
    let body = bytes.split_off(offset);
    bytes.zeroize();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    let result = runtime.block_on(async {
        let (url, port) = validate_request(&request)?;
        let tls = tls_connector(&request.roots)?;
        #[cfg(target_os = "linux")]
        let stream = {
            let peer = inherited.peer_addr().map_err(|_| Failure::Configuration)?;
            if !request.addresses.contains(&peer) {
                return Err(Failure::Configuration);
            }
            tokio::net::TcpStream::from_std(inherited).map_err(|_| Failure::Configuration)?
        };
        install_sandbox(port).map_err(|_| Failure::Sandbox)?;
        #[cfg(windows)]
        let stream = {
            let broker = crate::imap_worker::windows::open_broker(broker)
                .await
                .map_err(|_| Failure::Sandbox)?;
            broker.connect_account().await.map_err(|_| Failure::Connect)?
        };
        #[cfg(not(any(windows, target_os = "linux")))]
        let stream = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::TcpStream::connect(request.addresses.as_slice()),
        )
        .await
        .map_err(|_| Failure::Connect)?
        .map_err(|_| Failure::Connect)?;
        transfer(stream, tls, url, request, body).await
    });
    let frame = match result {
        Ok((head, body)) => packet(&Ok::<_, Failure>(head), &body),
        Err(error) => packet(&Err::<ResponseHead, _>(error), &[]),
    }
    .map_err(|error| error.to_string())?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&(frame.len() as u32).to_be_bytes())
        .and_then(|()| stdout.write_all(&frame))
        .and_then(|()| stdout.flush())
        .map_err(|error| error.to_string())
}

fn validate_request(request: &RequestHead) -> std::result::Result<(Url, u16), Failure> {
    let origin = Url::parse(&request.origin).map_err(|_| Failure::Configuration)?;
    let url = Url::parse(&request.url).map_err(|_| Failure::Configuration)?;
    let port = origin
        .port_or_known_default()
        .ok_or(Failure::Configuration)?;
    if !client::safe_url(&origin)
        || !client::safe_url(&url)
        || url.origin() != origin.origin()
        || request.addresses.is_empty()
        || request.addresses.len() > 16
        || request
            .addresses
            .iter()
            .any(|address| address.port() != port)
        || request.max_bytes > MAX_BODY
    {
        return Err(Failure::Configuration);
    }
    Ok((url, port))
}

fn hostname(url: &Url) -> &str {
    url.host_str().unwrap_or_default().trim_matches(['[', ']'])
}

fn tls_connector(extra_roots: &[Vec<u8>]) -> std::result::Result<TlsConnector, Failure> {
    use tokio_rustls::rustls::crypto::ring;
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in extra_roots {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|_| Failure::Configuration)?;
    }
    let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| Failure::Configuration)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config).into())
}

async fn transfer<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    tls: TlsConnector,
    url: Url,
    request: RequestHead,
    body: Vec<u8>,
) -> std::result::Result<(ResponseHead, Vec<u8>), Failure> {
    let name =
        ServerName::try_from(hostname(&url).to_owned()).map_err(|_| Failure::Configuration)?;
    let stream = tls.connect(name, stream).await.map_err(|_| Failure::Tls)?;
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(32 * 1024)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Failure::Http)?;
    tokio::spawn(connection);
    let builder = Request::builder()
        .uri(&url[Position::BeforePath..])
        .header(
            header::HOST,
            &url[Position::BeforeHost..Position::AfterPort],
        )
        .header(header::AUTHORIZATION, request.authorization.as_str())
        .header(header::CONNECTION, "close");
    let builder = match request.operation {
        Exchange::Discover => builder.header(header::ACCEPT, "application/json"),
        Exchange::Method => builder
            .method("POST")
            .header(header::CONTENT_TYPE, "application/json"),
        Exchange::Download => builder.header(header::ACCEPT, "message/rfc822"),
        Exchange::Upload => builder
            .method("POST")
            .header(header::CONTENT_TYPE, "message/rfc822"),
    };
    let mut response = sender
        .send_request(
            builder
                .body(Full::new(Bytes::from(body)))
                .map_err(|_| Failure::Configuration)?,
        )
        .await
        .map_err(|_| Failure::Http)?;
    let head = ResponseHead {
        status: response.status().as_u16(),
        location: response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
    };
    let mut data = Vec::new();
    if response.status().is_success() {
        while let Some(frame) = response.body_mut().frame().await {
            if let Ok(chunk) = frame.map_err(|_| Failure::Http)?.into_data() {
                if chunk.len() > request.max_bytes - data.len() {
                    return Err(Failure::Limit);
                }
                data.extend_from_slice(&chunk);
            }
        }
    }
    Ok((head, data))
}

#[cfg(target_os = "linux")]
fn install_sandbox(port: u16) -> std::result::Result<(), String> {
    crate::imap_worker::set_worker_limits(&limits(port))?;
    linux::restrict()
}

#[cfg(target_os = "macos")]
fn install_sandbox(port: u16) -> std::result::Result<(), String> {
    crate::imap_worker::macos::install_http(&limits(port))
}

#[cfg(windows)]
fn install_sandbox(_port: u16) -> std::result::Result<(), String> {
    // The supervisor launches the worker in a capability-free LPAC and
    // the worker verifies it before reading its input.
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn install_sandbox(_port: u16) -> std::result::Result<(), String> {
    Err("JMAP HTTP sandbox is unavailable on this platform".into())
}
