use super::{auth::TOKEN_BYTES, operations, Access, Devices, Failure, PairRequest, Token};
use crate::{Backend, BackendConfig, ErrorCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use std::convert::Infallible;
use std::error::Error;
use std::io::{self, IsTerminal, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};
use zeroize::Zeroizing;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PAIRING_BYTES: usize = 1024;
const MAX_RPC_BYTES: usize = 64 * 1024 * 1024;
type Reply = Response<Full<Bytes>>;
type StartupResult = Result<(), Box<dyn Error + Send + Sync>>;

pub enum ServerMode {
    Local(Token),
    Remote,
}

enum Auth {
    Local(Token),
    Remote(Devices),
}

struct Server {
    backend: Backend,
    auth: Auth,
    sync_gate: Arc<tokio::sync::Mutex<()>>,
    last_local_request: std::sync::Mutex<std::time::Instant>,
}

pub async fn run_local(profile: PathBuf) -> StartupResult {
    if io::stdin().is_terminal() {
        return Err(
            "Local mode is started by the frontend. To run the server directly, use --remote."
                .into(),
        );
    }
    let (send, receive) = oneshot::channel();
    std::thread::spawn(move || {
        let mut input = Zeroizing::new(Vec::new());
        let result = io::stdin()
            .lock()
            .take((TOKEN_BYTES + 1) as u64)
            .read_to_end(&mut input);
        let _ = send.send(result.map(|_| input));
    });
    let input = tokio::time::timeout(STARTUP_TIMEOUT, receive).await.map_err(|_| {
        "Timed out waiting for the frontend's startup token. To run the server directly, use --remote."
    })???;
    let bytes = input.as_slice().try_into().map_err(|_| {
        "Local mode requires a 32-byte startup token on the private pipe. To run the server directly, use --remote."
    })?;
    run_server(
        profile,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        ServerMode::Local(Token::from_bytes(Zeroizing::new(bytes))),
    )
    .await
}

pub async fn run_server(profile: PathBuf, address: SocketAddr, mode: ServerMode) -> StartupResult {
    if !address.ip().is_loopback() {
        return Err("The HTTP listener must use loopback. Publish the remote mode through an HTTPS reverse proxy.".into());
    }
    let runtime = super::runtime::Runtime::prepare(&profile)?;
    let owner = runtime
        .claim()
        .map_err(|error| format!("Could not claim the backend profile: {error}"))?;
    let backend = Backend::open(BackendConfig::new(&profile)).await?;
    let auth = match mode {
        ServerMode::Local(token) => Auth::Local(token),
        ServerMode::Remote => Auth::Remote(Devices::open(&profile).await?),
    };
    let listener = TcpListener::bind(address).await?;
    let address = listener.local_addr()?;
    let local = matches!(auth, Auth::Local(_));
    match &auth {
        Auth::Local(token) => {
            owner.publish(address.port(), token)?;
            println!("{}", address.port());
            io::stdout().flush()?;
        }
        Auth::Remote(_) => eprintln!("Lizard Mail server listening on {address}"),
    }
    let smtp = backend
        .managed_smtp_engine(crate::SmtpEngineConfig {
            polling_interval: Duration::from_secs(2),
            ..Default::default()
        })
        .await?;
    tokio::spawn(async move {
        let _ = smtp.run(tokio_util::sync::CancellationToken::new()).await;
    });
    let sync_gate = Arc::new(tokio::sync::Mutex::new(()));
    if !local {
        tokio::spawn(sync_remote_profile(backend.clone(), sync_gate.clone()));
    }
    let server = Arc::new(Server {
        backend,
        auth,
        sync_gate,
        last_local_request: std::sync::Mutex::new(std::time::Instant::now()),
    });
    let mut idle_check = tokio::time::interval(Duration::from_secs(60));
    let connections = Arc::new(Semaphore::new(256));
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => accepted?,
            _ = idle_check.tick(), if local => {
                if server.last_local_request.lock().is_ok_and(|last| last.elapsed() >= Duration::from_secs(15 * 60)) {
                    return Ok(());
                }
                continue;
            }
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        stream.set_nodelay(true)?;
        let server = server.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |request| {
                let server = server.clone();
                async move { Ok::<_, Infallible>(server.handle(request).await) }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_buf_size(32 * 1024)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

impl Server {
    async fn handle(&self, request: Request<Incoming>) -> Reply {
        if let (&Method::GET, Auth::Local(token)) = (request.method(), &self.auth) {
            if let Some(challenge) = request
                .uri()
                .path()
                .strip_prefix("/v1/local/proof/")
                .and_then(Token::from_encoded)
            {
                return reply(StatusCode::OK, &token.proof(&challenge).encode().as_str());
            }
        }
        if request.method() == Method::POST && request.uri().path() == "/v1/pairing/redeem" {
            if let Auth::Remote(devices) = &self.auth {
                return self.redeem(devices, request).await;
            }
        }
        let (access, local) = match self.authorize(&request).await {
            Ok(Some(grant)) => grant,
            Ok(None) => return unauthorized(),
            Err(_) => return unavailable(),
        };
        if local {
            if let Ok(mut last) = self.last_local_request.lock() {
                *last = std::time::Instant::now();
            }
        }
        if request.method() != Method::POST {
            return reply(StatusCode::METHOD_NOT_ALLOWED, &"Use POST");
        }
        let Some(operation) = request
            .uri()
            .path()
            .strip_prefix("/v1/rpc/")
            .map(str::to_owned)
        else {
            return reply(StatusCode::NOT_FOUND, &"Unknown endpoint");
        };
        if operation.starts_with("devices/") {
            let Auth::Remote(devices) = &self.auth else {
                return reply(StatusCode::NOT_FOUND, &"Unknown endpoint");
            };
            if access != Access::Admin {
                return reply(
                    StatusCode::FORBIDDEN,
                    &"Device management permission required",
                );
            }
            let Ok(bytes) = body(request, MAX_PAIRING_BYTES).await else {
                return reply(StatusCode::BAD_REQUEST, &"Invalid device request");
            };
            return match operation.as_str() {
                "devices/invite" => match serde_json::from_slice::<Access>(&bytes) {
                    Ok(access) => outcome(devices.invite(access).await),
                    Err(_) => reply(StatusCode::BAD_REQUEST, &"Invalid device permission"),
                },
                "devices/list" => outcome(devices.list().await),
                "devices/revoke" => match serde_json::from_slice::<String>(&bytes) {
                    Ok(id) => outcome(devices.revoke(&id).await),
                    Err(_) => reply(StatusCode::BAD_REQUEST, &"Invalid device ID"),
                },
                _ => reply(StatusCode::NOT_FOUND, &"Unknown endpoint"),
            };
        }
        let limit = match operation.as_str() {
            "drafts/add_attachment"
            | "local/import_secret_key"
            | "messages/ingest"
            | "messages/ingest_batch" => MAX_RPC_BYTES,
            _ => 1024 * 1024,
        };
        let Ok(bytes) = body(request, limit).await else {
            return reply(StatusCode::BAD_REQUEST, &"Invalid or oversized request");
        };
        let _sync = if access != Access::ReadOnly
            && matches!(operation.as_str(), "imap/sync_once" | "imap/initial_import")
        {
            Some(self.sync_gate.lock().await)
        } else {
            None
        };
        operations::dispatch(&self.backend, &operation, access, local, &bytes).await
    }

    async fn authorize(
        &self,
        request: &Request<Incoming>,
    ) -> crate::Result<Option<(Access, bool)>> {
        let mut authorization = request.headers().get_all(AUTHORIZATION).iter();
        let token = authorization
            .next()
            .and_then(|header| header.to_str().ok())
            .and_then(|header| {
                let (scheme, credential) = header.split_once(' ')?;
                scheme
                    .eq_ignore_ascii_case("Bearer")
                    .then(|| Token::from_encoded(credential))
                    .flatten()
            });
        if authorization.next().is_some() {
            return Ok(None);
        }
        let Some(token) = token else {
            return Ok(None);
        };
        match &self.auth {
            Auth::Local(expected) => Ok(expected.matches(&token).then_some((Access::Admin, true))),
            Auth::Remote(devices) => Ok(devices
                .authenticate(&token)
                .await?
                .map(|access| (access, false))),
        }
    }

    async fn redeem(&self, devices: &Devices, request: Request<Incoming>) -> Reply {
        let Ok(bytes) = body(request, MAX_PAIRING_BYTES).await else {
            return reply(StatusCode::BAD_REQUEST, &"Invalid pairing request");
        };
        let Ok(request) = serde_json::from_slice::<PairRequest>(&bytes) else {
            return reply(StatusCode::BAD_REQUEST, &"Invalid pairing request");
        };
        match devices.redeem(&request).await {
            Ok(Some(response)) => reply(StatusCode::OK, &response),
            Ok(None) => unauthorized(),
            Err(error) if error.code() == ErrorCode::InvalidInput => {
                reply(StatusCode::BAD_REQUEST, &"Invalid pairing request")
            }
            Err(_) => unavailable(),
        }
    }
}

async fn body(request: Request<Incoming>, max: usize) -> Result<Bytes, ()> {
    let bytes = tokio::time::timeout(
        BODY_TIMEOUT,
        Limited::new(request.into_body(), max).collect(),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    Ok(bytes.to_bytes())
}

fn unauthorized() -> Reply {
    let mut response = reply(StatusCode::UNAUTHORIZED, &"Authentication required");
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, "Bearer".parse().expect("static header"));
    response
}

fn unavailable() -> Reply {
    reply(
        StatusCode::SERVICE_UNAVAILABLE,
        &"Authentication temporarily unavailable",
    )
}

pub(super) fn reply(status: StatusCode, value: &impl Serialize) -> Reply {
    let (status, body) = match serde_json::to_vec(value) {
        Ok(body) => (status, body),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            b"\"Could not encode response\"".to_vec(),
        ),
    };
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(body)))
        .expect("static response headers")
}

pub(super) fn outcome<T: Serialize>(result: crate::Result<T>) -> Reply {
    match result {
        Ok(value) => reply(StatusCode::OK, &value),
        Err(error) => reply(
            StatusCode::UNPROCESSABLE_ENTITY,
            &Failure {
                code: error.code(),
                message: error.to_string(),
            },
        ),
    }
}

async fn sync_remote_profile(backend: Backend, sync_gate: Arc<tokio::sync::Mutex<()>>) {
    let mut interval = tokio::time::interval(Duration::from_secs(5 * 60));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let _ = backend.threads().finish_due_waits().await;
        let Ok(engine) = backend.managed_imap_account_engine(Default::default()) else {
            continue;
        };
        let Ok(accounts) = backend.accounts().list().await else {
            continue;
        };
        for account in accounts
            .into_iter()
            .filter(|account| account.imap.is_some())
        {
            let _guard = sync_gate.lock().await;
            let _ = engine.sync_once(account.id).await;
        }
    }
}
