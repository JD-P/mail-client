use super::{auth::TOKEN_BYTES, operations, Access, Devices, Failure, PairRequest, Token};
use crate::{Backend, BackendConfig, ErrorCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body as _, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, WWW_AUTHENTICATE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use lizard_http1_kernel::parse_request_head;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::error::Error;
use std::io::{self, IsTerminal, Read as _, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PAIRING_BYTES: usize = 1024;
const MAX_RPC_BYTES: usize = 64 * 1024 * 1024;
const MAX_REQUEST_HEAD_BYTES: usize = 32 * 1024;
const MAX_REQUEST_LINE_BYTES: usize = 8_190;
const MAX_REQUEST_FIELDS: usize = 100;
const MAX_REQUEST_FIELD_BYTES: usize = 8_190;
const MAX_PENDING_CONNECTIONS: usize = 256;
const MAX_ESTABLISHED_CONNECTIONS: usize = 128;
const MAX_AUTHENTICATION_REQUESTS: usize = 32;
const MAX_INFLIGHT_REQUESTS: usize = 64;
const MAX_BODY_READERS: usize = 16;
const MAX_REQUEST_RESIDENT_BYTES: usize = 128 * 1024 * 1024;
const MAX_DEVICE_INFLIGHT_REQUESTS: usize = 8;
const MAX_DEVICE_BODY_READERS: usize = 4;
const MAX_DEVICE_REQUEST_RESIDENT_BYTES: usize = 64 * 1024 * 1024;
const MAX_DEVICE_ADMIN_REQUESTS: usize = 2;
const MAX_DEVICE_ADMIN_BODY_READERS: usize = 2;
const MAX_DEVICE_ADMIN_RESIDENT_BYTES: usize = MAX_DEVICE_ADMIN_REQUESTS * MAX_PAIRING_BYTES;
const MAX_ADMIN_REQUESTS: usize = 4;
const MAX_ADMIN_BODY_READERS: usize = 4;
const MAX_ADMIN_RESIDENT_BYTES: usize = MAX_ADMIN_REQUESTS * MAX_PAIRING_BYTES;
const MAX_PAIRING_REQUESTS: usize = 8;
const MAX_PAIRING_BODY_READERS: usize = 8;
const MAX_PAIRING_RESIDENT_BYTES: usize = MAX_PAIRING_REQUESTS * MAX_PAIRING_BYTES;
const MAX_RESPONSE_BYTES: usize = 128 * 1024 * 1024;
const MAX_RESPONSE_RESIDENT_BYTES: usize = 256 * 1024 * 1024;
const MAX_EXPENSIVE_OPERATIONS: usize = 4;
const RESPONSE_CHUNK_BYTES: usize = 64 * 1024;
const BAD_REQUEST_RESPONSE: &[u8] = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n";
const REQUEST_TIMEOUT_RESPONSE: &[u8] = b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n";
const REQUEST_HEAD_TOO_LARGE_RESPONSE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n";
pub(super) type Reply = Response<ReplyBody>;
type StartupResult = Result<(), Box<dyn Error + Send + Sync>>;

static RESPONSE_BYTES: std::sync::LazyLock<Arc<Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(Semaphore::new(MAX_RESPONSE_RESIDENT_BYTES)));

pub enum ServerMode {
    Local(Token),
    Remote { allow_unreserved_listener: bool },
}

impl ServerMode {
    fn is_remote(&self) -> bool {
        matches!(self, Self::Remote { .. })
    }

    fn allows_unreserved_listener(&self) -> bool {
        matches!(
            self,
            Self::Remote {
                allow_unreserved_listener: true
            }
        )
    }
}

enum Auth {
    Local(Token),
    Remote(Devices),
}

struct Grant {
    token: Token,
    access: Access,
    local: bool,
}

struct Server {
    backend: Backend,
    auth: Auth,
    budgets: Arc<HttpBudgets>,
    device_budgets: std::sync::Mutex<HashMap<[u8; 32], Weak<DeviceBudgets>>>,
    sync_gate: Arc<tokio::sync::Mutex<()>>,
    last_local_request: std::sync::Mutex<std::time::Instant>,
}

struct HttpBudgets {
    pending_connections: Arc<Semaphore>,
    established_connections: Arc<Semaphore>,
    authentication_requests: Arc<Semaphore>,
    requests: Arc<Semaphore>,
    body_readers: Arc<Semaphore>,
    request_bytes: Arc<Semaphore>,
    admin_requests: Arc<Semaphore>,
    admin_body_readers: Arc<Semaphore>,
    admin_request_bytes: Arc<Semaphore>,
    pairing_requests: Arc<Semaphore>,
    pairing_body_readers: Arc<Semaphore>,
    pairing_request_bytes: Arc<Semaphore>,
    expensive_operations: Arc<Semaphore>,
}

impl HttpBudgets {
    fn new() -> Self {
        Self {
            pending_connections: Arc::new(Semaphore::new(MAX_PENDING_CONNECTIONS)),
            established_connections: Arc::new(Semaphore::new(MAX_ESTABLISHED_CONNECTIONS)),
            authentication_requests: Arc::new(Semaphore::new(MAX_AUTHENTICATION_REQUESTS)),
            requests: Arc::new(Semaphore::new(MAX_INFLIGHT_REQUESTS)),
            body_readers: Arc::new(Semaphore::new(MAX_BODY_READERS)),
            request_bytes: Arc::new(Semaphore::new(MAX_REQUEST_RESIDENT_BYTES)),
            admin_requests: Arc::new(Semaphore::new(MAX_ADMIN_REQUESTS)),
            admin_body_readers: Arc::new(Semaphore::new(MAX_ADMIN_BODY_READERS)),
            admin_request_bytes: Arc::new(Semaphore::new(MAX_ADMIN_RESIDENT_BYTES)),
            pairing_requests: Arc::new(Semaphore::new(MAX_PAIRING_REQUESTS)),
            pairing_body_readers: Arc::new(Semaphore::new(MAX_PAIRING_BODY_READERS)),
            pairing_request_bytes: Arc::new(Semaphore::new(MAX_PAIRING_RESIDENT_BYTES)),
            expensive_operations: Arc::new(Semaphore::new(MAX_EXPENSIVE_OPERATIONS)),
        }
    }
}

struct DeviceBudgets {
    requests: Arc<Semaphore>,
    body_readers: Arc<Semaphore>,
    request_bytes: Arc<Semaphore>,
    admin_requests: Arc<Semaphore>,
    admin_body_readers: Arc<Semaphore>,
    admin_request_bytes: Arc<Semaphore>,
}

impl DeviceBudgets {
    fn new() -> Self {
        Self {
            requests: Arc::new(Semaphore::new(MAX_DEVICE_INFLIGHT_REQUESTS)),
            body_readers: Arc::new(Semaphore::new(MAX_DEVICE_BODY_READERS)),
            request_bytes: Arc::new(Semaphore::new(MAX_DEVICE_REQUEST_RESIDENT_BYTES)),
            admin_requests: Arc::new(Semaphore::new(MAX_DEVICE_ADMIN_REQUESTS)),
            admin_body_readers: Arc::new(Semaphore::new(MAX_DEVICE_ADMIN_BODY_READERS)),
            admin_request_bytes: Arc::new(Semaphore::new(MAX_DEVICE_ADMIN_RESIDENT_BYTES)),
        }
    }
}

struct ConnectionAdmission {
    pending: std::sync::Mutex<Option<OwnedSemaphorePermit>>,
    established: std::sync::Mutex<Option<OwnedSemaphorePermit>>,
    budgets: Arc<HttpBudgets>,
}

impl ConnectionAdmission {
    fn new(pending: OwnedSemaphorePermit, budgets: Arc<HttpBudgets>) -> Self {
        Self {
            pending: std::sync::Mutex::new(Some(pending)),
            established: std::sync::Mutex::new(None),
            budgets,
        }
    }

    /// Move a socket out of the cheap pre-header population only after Hyper
    /// has produced a complete request head. The established lease then lives
    /// until the connection task drops this object.
    fn admit(&self) -> bool {
        let Ok(mut established) = self.established.lock() else {
            return false;
        };
        if established.is_some() {
            return true;
        }
        let Ok(permit) = self
            .budgets
            .established_connections
            .clone()
            .try_acquire_owned()
        else {
            return false;
        };
        *established = Some(permit);
        if let Ok(mut pending) = self.pending.lock() {
            pending.take();
        }
        true
    }
}

struct BudgetedRequestBody {
    bytes: Bytes,
    _readers: Vec<OwnedSemaphorePermit>,
    _resident: Vec<OwnedSemaphorePermit>,
}

struct StrictHttp1Io {
    stream: tokio::net::TcpStream,
    prefix: Bytes,
    offset: usize,
}

impl StrictHttp1Io {
    fn new(stream: tokio::net::TcpStream, prefix: Vec<u8>) -> Self {
        Self {
            stream,
            prefix: Bytes::from(prefix),
            offset: 0,
        }
    }
}

impl AsyncRead for StrictHttp1Io {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() && output.remaining() > 0 {
            let count = output.remaining().min(self.prefix.len() - self.offset);
            output.put_slice(&self.prefix[self.offset..self.offset + count]);
            self.offset += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(context, output)
    }
}

impl AsyncWrite for StrictHttp1Io {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(context, buffers)
    }
}

#[derive(Debug)]
enum HeadReadError {
    Closed,
    Invalid,
    TooLarge,
    Io,
}

impl From<io::Error> for HeadReadError {
    fn from(_error: io::Error) -> Self {
        Self::Io
    }
}

fn request_head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|offset| offset + 4)
}

fn invalid_incomplete_head(bytes: &[u8]) -> bool {
    bytes.iter().enumerate().any(|(index, byte)| match *byte {
        0 => true,
        b'\n' => index == 0 || bytes[index - 1] != b'\r',
        b'\r' => index + 1 < bytes.len() && bytes[index + 1] != b'\n',
        _ => false,
    })
}

async fn read_strict_request_head(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<Vec<u8>, HeadReadError> {
    let mut buffered = Vec::with_capacity(4096);
    let mut input = [0_u8; 4096];
    loop {
        let count = stream.read(&mut input).await?;
        if count == 0 {
            return Err(HeadReadError::Closed);
        }
        buffered.extend_from_slice(&input[..count]);
        if let Some(end) = request_head_end(&buffered) {
            if end > MAX_REQUEST_HEAD_BYTES {
                return Err(HeadReadError::TooLarge);
            }
            parse_request_head(
                &buffered[..end],
                MAX_REQUEST_LINE_BYTES,
                MAX_REQUEST_FIELDS,
                MAX_REQUEST_FIELD_BYTES,
            )
            .map_err(|_| HeadReadError::Invalid)?;
            return Ok(buffered);
        }
        if invalid_incomplete_head(&buffered) {
            return Err(HeadReadError::Invalid);
        }
        if buffered.len() >= MAX_REQUEST_HEAD_BYTES {
            return Err(HeadReadError::TooLarge);
        }
    }
}

async fn reject_preflight(stream: &mut tokio::net::TcpStream, status: &'static [u8]) {
    let _ = stream.write_all(status).await;
    let _ = stream.shutdown().await;
}

pub(super) struct ReplyBody {
    chunks: VecDeque<Bytes>,
    remaining: usize,
    _resident: Vec<OwnedSemaphorePermit>,
}

impl hyper::body::Body for ReplyBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let frame = self.chunks.pop_front();
        if let Some(bytes) = &frame {
            self.remaining -= bytes.len();
        }
        Poll::Ready(frame.map(|bytes| Ok(Frame::data(bytes))))
    }

    fn is_end_stream(&self) -> bool {
        self.chunks.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining as u64)
    }
}

struct BoundedJson {
    chunks: Vec<Vec<u8>>,
    resident: Vec<OwnedSemaphorePermit>,
    bytes: usize,
    limit: usize,
    budget: Arc<Semaphore>,
    capacity_exhausted: bool,
}

impl BoundedJson {
    fn new(limit: usize, budget: Arc<Semaphore>) -> Self {
        Self {
            chunks: Vec::new(),
            resident: Vec::new(),
            bytes: 0,
            limit,
            budget,
            capacity_exhausted: false,
        }
    }

    fn into_body(self) -> ReplyBody {
        ReplyBody {
            chunks: self.chunks.into_iter().map(Bytes::from).collect(),
            remaining: self.bytes,
            _resident: self.resident,
        }
    }

    fn add_chunk(&mut self) -> io::Result<()> {
        let capacity = RESPONSE_CHUNK_BYTES.min(self.limit.saturating_sub(self.bytes));
        if capacity == 0 {
            return Err(io::Error::other("HTTP response exceeded its size limit"));
        }
        let permit = self
            .budget
            .clone()
            .try_acquire_many_owned(u32::try_from(capacity).expect("chunk size fits u32"));
        let Ok(permit) = permit else {
            self.capacity_exhausted = true;
            return Err(io::Error::other("HTTP response budget exhausted"));
        };
        self.resident.push(permit);
        self.chunks.push(Vec::with_capacity(capacity));
        Ok(())
    }
}

impl Write for BoundedJson {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes) {
            return Err(io::Error::other("HTTP response exceeded its size limit"));
        }
        let mut rest = bytes;
        while !rest.is_empty() {
            if self
                .chunks
                .last()
                .is_none_or(|chunk| chunk.len() == chunk.capacity())
            {
                self.add_chunk()?;
            }
            let chunk = self.chunks.last_mut().expect("chunk was added");
            let count = rest.len().min(chunk.capacity() - chunk.len());
            chunk.extend_from_slice(&rest[..count]);
            self.bytes += count;
            rest = &rest[count..];
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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
    let listener = remote_listener(address, mode.is_remote(), mode.allows_unreserved_listener())?;
    run_server_with_listener(profile, listener, mode).await
}

fn remote_listener(
    address: SocketAddr,
    allow_inherited: bool,
    allow_unreserved: bool,
) -> io::Result<TcpListener> {
    #[cfg(target_os = "linux")]
    if allow_inherited {
        if let Some(listener) = inherited_listener()? {
            let inherited_address = listener.local_addr()?;
            if inherited_address.ip().is_loopback()
                && (address.port() == 0 || inherited_address.port() == address.port())
            {
                listener.set_nonblocking(true)?;
                return TcpListener::from_std(listener);
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the inherited HTTP listener must use loopback and the configured port",
            ));
        }
    }
    if allow_inherited && !allow_unreserved {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "remote mode requires a service-manager-reserved loopback listener (systemd socket activation on Linux); use --allow-unreserved-loopback only when local port takeover is outside the threat model",
        ));
    }
    std::net::TcpListener::bind(address).and_then(|listener| {
        listener.set_nonblocking(true)?;
        TcpListener::from_std(listener)
    })
}

#[cfg(target_os = "linux")]
fn inherited_listener() -> io::Result<Option<std::net::TcpListener>> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let fds = std::env::var_os("LISTEN_FDS");
    let pid = std::env::var_os("LISTEN_PID");
    if !single_systemd_listener(fds.as_deref(), pid.as_deref(), std::process::id())? {
        return Ok(None);
    }
    // systemd's sd_listen_fds(3) contract starts descriptors at 3. Taking
    // ownership prevents a duplicate close and makes all later validation use
    // the same descriptor that the service manager reserved across restarts.
    let fd = unsafe { OwnedFd::from_raw_fd(3) };
    let socket_type = socket_option(fd.as_raw_fd(), libc::SO_TYPE)?;
    let accepting = socket_option(fd.as_raw_fd(), libc::SO_ACCEPTCONN)?;
    if socket_type != libc::SOCK_STREAM || accepting != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the inherited descriptor must be a listening TCP socket",
        ));
    }
    set_close_on_exec(fd.as_raw_fd())?;
    let listener = std::net::TcpListener::from(fd);
    let address = listener.local_addr()?;
    if !address.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the inherited HTTP listener must use loopback",
        ));
    }
    Ok(Some(listener))
}

#[cfg(target_os = "linux")]
fn single_systemd_listener(
    fds: Option<&std::ffi::OsStr>,
    pid: Option<&std::ffi::OsStr>,
    current_pid: u32,
) -> io::Result<bool> {
    let Some(fds) = fds else {
        return Ok(false);
    };
    let count = fds
        .to_str()
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid LISTEN_FDS"))?;
    let pid = pid
        .and_then(std::ffi::OsStr::to_str)
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing LISTEN_PID"))?;
    if pid != current_pid || count != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket activation requires exactly one listener for this process",
        ));
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
fn socket_option(fd: std::os::fd::RawFd, option: libc::c_int) -> io::Result<libc::c_int> {
    let mut value = 0;
    let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            option,
            std::ptr::addr_of_mut!(value).cast(),
            std::ptr::addr_of_mut!(length),
        )
    };
    if status == 0 {
        Ok(value)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn set_close_on_exec(fd: std::os::fd::RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

async fn run_server_with_listener(
    profile: PathBuf,
    listener: TcpListener,
    mode: ServerMode,
) -> StartupResult {
    let runtime = super::runtime::Runtime::prepare(&profile)?;
    let owner = runtime
        .claim()
        .map_err(|error| format!("Could not claim the backend profile: {error}"))?;
    let backend = Backend::open(BackendConfig::new(&profile)).await?;
    let auth = match mode {
        ServerMode::Local(token) => Auth::Local(token),
        ServerMode::Remote { .. } => Auth::Remote(Devices::open(&profile).await?),
    };
    let address = listener.local_addr()?;
    let local = matches!(auth, Auth::Local(_));
    match &auth {
        Auth::Local(token) => {
            owner.publish(address.port(), token)?;
            println!("{}", address.port());
            io::stdout().flush()?;
        }
        Auth::Remote(_) => eprintln!("Parr Mail server listening on {address}"),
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
    let directory = backend.carddav();
    tokio::spawn(async move { directory.poll().await });
    if !local {
        tokio::spawn(sync_remote_profile(backend.clone(), sync_gate.clone()));
    }
    let budgets = Arc::new(HttpBudgets::new());
    let server = Arc::new(Server {
        backend,
        auth,
        budgets: budgets.clone(),
        device_budgets: std::sync::Mutex::new(HashMap::new()),
        sync_gate,
        last_local_request: std::sync::Mutex::new(std::time::Instant::now()),
    });
    let mut idle_check = tokio::time::interval(Duration::from_secs(60));
    loop {
        let (mut stream, peer) = tokio::select! {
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
        let Ok(pending) = budgets.pending_connections.clone().try_acquire_owned() else {
            continue;
        };
        stream.set_nodelay(true)?;
        let server = server.clone();
        tokio::spawn(async move {
            let admission = Arc::new(ConnectionAdmission::new(pending, server.budgets.clone()));
            let prefix =
                match tokio::time::timeout(HEADER_TIMEOUT, read_strict_request_head(&mut stream))
                    .await
                {
                    Ok(Ok(prefix)) => prefix,
                    Ok(Err(HeadReadError::Invalid)) => {
                        reject_preflight(&mut stream, BAD_REQUEST_RESPONSE).await;
                        return;
                    }
                    Ok(Err(HeadReadError::TooLarge)) => {
                        reject_preflight(&mut stream, REQUEST_HEAD_TOO_LARGE_RESPONSE).await;
                        return;
                    }
                    Ok(Err(HeadReadError::Closed)) => return,
                    Ok(Err(HeadReadError::Io)) => return,
                    Err(_) => {
                        reject_preflight(&mut stream, REQUEST_TIMEOUT_RESPONSE).await;
                        return;
                    }
                };
            let service = service_fn(move |request| {
                let server = server.clone();
                let admission = admission.clone();
                async move { Ok::<_, Infallible>(server.handle(request, &admission).await) }
            });
            // The raw preflight above covers exactly one request head. Closing
            // after its response ensures a keep-alive successor cannot enter
            // Hyper without crossing the same verified boundary.
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .max_buf_size(32 * 1024)
                .keep_alive(false)
                .serve_connection(TokioIo::new(StrictHttp1Io::new(stream, prefix)), service)
                .await;
        });
    }
}

impl Server {
    async fn handle(&self, request: Request<Incoming>, connection: &ConnectionAdmission) -> Reply {
        if !connection.admit() {
            return overloaded();
        }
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
                let Ok(_pairing_request) =
                    self.budgets.pairing_requests.clone().try_acquire_owned()
                else {
                    return overloaded();
                };
                return self.redeem(devices, request).await;
            }
        }
        let Ok(authentication) = self
            .budgets
            .authentication_requests
            .clone()
            .try_acquire_owned()
        else {
            return overloaded();
        };
        let grant = match self.authorize(&request).await {
            Ok(Some(grant)) => grant,
            Ok(None) => return unauthorized(),
            Err(_) => return unavailable(),
        };
        drop(authentication);
        let access = grant.access;
        let local = grant.local;
        let device_admin = access == Access::Admin
            && request.method() == Method::POST
            && request.uri().path().starts_with("/v1/rpc/devices/");
        let request_budget = if device_admin {
            &self.budgets.admin_requests
        } else {
            &self.budgets.requests
        };
        let Ok(_request) = request_budget.clone().try_acquire_owned() else {
            return overloaded();
        };
        let device_budgets = (!local).then(|| self.device_budgets(&grant.token));
        let _device_request = if let Some(device_budgets) = &device_budgets {
            let device_request_budget = if device_admin {
                &device_budgets.admin_requests
            } else {
                &device_budgets.requests
            };
            match device_request_budget.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => return overloaded(),
            }
        } else {
            None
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
            let bytes = match body(
                request,
                MAX_PAIRING_BYTES,
                &self.budgets,
                BodyClass::Admin(device_budgets.as_deref().expect("remote administration")),
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(BodyError::Invalid) => {
                    return reply(StatusCode::BAD_REQUEST, &"Invalid device request")
                }
                Err(BodyError::Overloaded) => return overloaded(),
            };
            match self.grant_is_current(&grant).await {
                Ok(true) => {}
                Ok(false) => return unauthorized(),
                Err(_) => return unavailable(),
            }
            return match operation.as_str() {
                "devices/invite" => match serde_json::from_slice::<Access>(&bytes.bytes) {
                    Ok(access) => outcome(devices.invite(access).await),
                    Err(_) => reply(StatusCode::BAD_REQUEST, &"Invalid device permission"),
                },
                "devices/list" => outcome(devices.list().await),
                "devices/revoke" => match serde_json::from_slice::<String>(&bytes.bytes) {
                    Ok(id) => outcome(devices.revoke(&id).await),
                    Err(_) => reply(StatusCode::BAD_REQUEST, &"Invalid device ID"),
                },
                _ => reply(StatusCode::NOT_FOUND, &"Unknown endpoint"),
            };
        }
        let limit = match operation.as_str() {
            "oauth/begin" | "oauth/finish" | "oauth/cancel" | "oauth/status" => 64 * 1024,
            "drafts/add_attachment"
            | "local/import_secret_key"
            | "messages/ingest"
            | "messages/ingest_batch" => MAX_RPC_BYTES,
            _ => 1024 * 1024,
        };
        let bytes = match body(
            request,
            limit,
            &self.budgets,
            BodyClass::Authenticated(device_budgets.as_deref()),
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(BodyError::Invalid) => {
                return reply(StatusCode::BAD_REQUEST, &"Invalid or oversized request")
            }
            Err(BodyError::Overloaded) => return overloaded(),
        };
        match self.grant_is_current(&grant).await {
            Ok(true) => {}
            Ok(false) => return unauthorized(),
            Err(_) => return unavailable(),
        }
        let _sync = if access != Access::ReadOnly
            && matches!(operation.as_str(), "imap/sync_once" | "imap/initial_import")
        {
            match self.sync_gate.try_lock() {
                Ok(guard) => Some(guard),
                Err(_) => {
                    return reply(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &"Mailbox synchronization is already in progress",
                    )
                }
            }
        } else {
            None
        };
        let _expensive = if expensive_operation(&operation) {
            match self
                .budgets
                .expensive_operations
                .clone()
                .try_acquire_owned()
            {
                Ok(permit) => Some(permit),
                Err(_) => {
                    return reply(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &"Expensive backend work is temporarily at capacity",
                    )
                }
            }
        } else {
            None
        };
        operations::dispatch(
            &self.backend,
            &operation,
            access,
            local,
            &grant.token,
            &bytes.bytes,
        )
        .await
    }

    async fn authorize(&self, request: &Request<Incoming>) -> crate::Result<Option<Grant>> {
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
            Auth::Local(expected) => Ok(expected.matches(&token).then_some(Grant {
                token,
                access: Access::Admin,
                local: true,
            })),
            Auth::Remote(devices) => Ok(devices.authenticate(&token).await?.map(|access| Grant {
                token,
                access,
                local: false,
            })),
        }
    }

    fn device_budgets(&self, token: &Token) -> Arc<DeviceBudgets> {
        let key = token.owner_tag();
        let mut budgets = self
            .device_budgets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(active) = budgets.get(&key).and_then(Weak::upgrade) {
            return active;
        }
        budgets.retain(|_, budget| budget.strong_count() != 0);
        let active = Arc::new(DeviceBudgets::new());
        budgets.insert(key, Arc::downgrade(&active));
        active
    }

    /// A revoked device must not be able to pre-authorize an incomplete body,
    /// hold it open, and commit it after revocation. This deliberately checks
    /// again only after the bounded body is complete: requests already being
    /// dispatched retain ordinary in-flight request semantics.
    async fn grant_is_current(&self, grant: &Grant) -> crate::Result<bool> {
        match &self.auth {
            Auth::Local(expected) => {
                Ok(grant.local && grant.access == Access::Admin && expected.matches(&grant.token))
            }
            Auth::Remote(devices) if !grant.local => Ok(devices
                .authenticate(&grant.token)
                .await?
                .is_some_and(|access| access == grant.access)),
            Auth::Remote(_) => Ok(false),
        }
    }

    async fn redeem(&self, devices: &Devices, request: Request<Incoming>) -> Reply {
        let bytes = match body(
            request,
            MAX_PAIRING_BYTES,
            &self.budgets,
            BodyClass::Pairing,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(BodyError::Invalid) => {
                return reply(StatusCode::BAD_REQUEST, &"Invalid pairing request")
            }
            Err(BodyError::Overloaded) => return overloaded(),
        };
        let Ok(request) = serde_json::from_slice::<PairRequest>(&bytes.bytes) else {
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

fn expensive_operation(operation: &str) -> bool {
    (operation.starts_with("imap/") && !matches!(operation, "imap/state" | "imap/mailbox_states"))
        || operation.starts_with("caldav/")
        || operation.starts_with("carddav/")
        || operation == "contacts/similar_addresses"
        || matches!(
            operation,
            "filter_rules/preview"
                | "filter_rules/replay"
                | "filter_rules/reevaluate_stale"
                | "heuristics/preview"
                | "heuristics/reevaluate_stale"
                | "similarity_rules/preview"
                | "similarity_rules/create_from_preview"
                | "storage/usage"
                | "storage/audit"
        )
}

enum BodyError {
    Invalid,
    Overloaded,
}

enum BodyClass<'a> {
    Authenticated(Option<&'a DeviceBudgets>),
    Admin(&'a DeviceBudgets),
    Pairing,
}

async fn body(
    request: Request<Incoming>,
    max: usize,
    budgets: &HttpBudgets,
    class: BodyClass<'_>,
) -> Result<BudgetedRequestBody, BodyError> {
    let exact = request.body().size_hint().exact();
    if exact.is_some_and(|length| length > max as u64) {
        return Err(BodyError::Invalid);
    }
    let reserved = exact.unwrap_or(max as u64) as usize;
    let (readers, request_bytes, device) = match class {
        BodyClass::Authenticated(device) => (
            &budgets.body_readers,
            &budgets.request_bytes,
            device.map(|device| (&device.body_readers, &device.request_bytes)),
        ),
        BodyClass::Admin(device) => (
            &budgets.admin_body_readers,
            &budgets.admin_request_bytes,
            Some((&device.admin_body_readers, &device.admin_request_bytes)),
        ),
        BodyClass::Pairing => (
            &budgets.pairing_body_readers,
            &budgets.pairing_request_bytes,
            None,
        ),
    };
    let reader = readers
        .clone()
        .try_acquire_owned()
        .map_err(|_| BodyError::Overloaded)?;
    let mut held_readers = vec![reader];
    if let Some(device) = device {
        held_readers.push(
            device
                .0
                .clone()
                .try_acquire_owned()
                .map_err(|_| BodyError::Overloaded)?,
        );
    }
    let mut held_resident = Vec::new();
    if reserved != 0 {
        let count = u32::try_from(reserved).map_err(|_| BodyError::Invalid)?;
        held_resident.push(
            request_bytes
                .clone()
                .try_acquire_many_owned(count)
                .map_err(|_| BodyError::Overloaded)?,
        );
        if let Some(device) = device {
            held_resident.push(
                device
                    .1
                    .clone()
                    .try_acquire_many_owned(count)
                    .map_err(|_| BodyError::Overloaded)?,
            );
        }
    }
    let bytes = tokio::time::timeout(
        BODY_TIMEOUT,
        Limited::new(request.into_body(), max).collect(),
    )
    .await
    .map_err(|_| BodyError::Invalid)?
    .map_err(|_| BodyError::Invalid)?;
    Ok(BudgetedRequestBody {
        bytes: bytes.to_bytes(),
        _readers: held_readers,
        _resident: held_resident,
    })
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

fn overloaded() -> Reply {
    let mut response = reply(
        StatusCode::SERVICE_UNAVAILABLE,
        &"HTTP service is temporarily at capacity",
    );
    response
        .headers_mut()
        .insert(CONNECTION, "close".parse().expect("static header"));
    response
}

pub(super) fn reply(status: StatusCode, value: &impl Serialize) -> Reply {
    let mut encoded = BoundedJson::new(MAX_RESPONSE_BYTES, RESPONSE_BYTES.clone());
    let status = match serde_json::to_writer(&mut encoded, value) {
        Ok(()) => status,
        Err(_) if encoded.capacity_exhausted => {
            return unbudgeted_reply(
                StatusCode::SERVICE_UNAVAILABLE,
                b"\"HTTP response budget exhausted\"",
            )
        }
        Err(_) => {
            return unbudgeted_reply(
                StatusCode::INTERNAL_SERVER_ERROR,
                b"\"Could not encode bounded response\"",
            )
        }
    };
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .body(encoded.into_body())
        .expect("static response headers")
}

fn unbudgeted_reply(status: StatusCode, body: &'static [u8]) -> Reply {
    let mut response = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .body(ReplyBody {
            chunks: VecDeque::from([Bytes::from_static(body)]),
            remaining: body.len(),
            _resident: Vec::new(),
        })
        .expect("static response headers");
    if status == StatusCode::SERVICE_UNAVAILABLE {
        response
            .headers_mut()
            .insert(CONNECTION, "close".parse().expect("static header"));
    }
    response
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
        let imap = backend.managed_imap_account_engine(Default::default()).ok();
        let Ok(accounts) = backend.accounts().list().await else {
            continue;
        };
        for account in accounts {
            let _guard = sync_gate.lock().await;
            if account.jmap.is_some() {
                let _ = backend.jmap().sync_once(account.id).await;
            } else if let Some(engine) = imap.as_ref().filter(|_| account.imap.is_some()) {
                let _ = engine.sync_once(account.id).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn preflight(raw: &[u8]) -> Result<Vec<u8>, HeadReadError> {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client.write_all(raw).await.unwrap();
        drop(client);
        read_strict_request_head(&mut server).await
    }

    #[tokio::test]
    async fn live_preflight_preserves_body_bytes_read_with_a_valid_head() {
        let raw = b"POST /v1/rpc/accounts/list HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nnull";
        assert_eq!(preflight(raw).await.unwrap(), raw);
    }

    #[test]
    fn connection_admission_transfers_its_lease_once() {
        let budgets = Arc::new(HttpBudgets::new());
        let pending = budgets
            .pending_connections
            .clone()
            .try_acquire_owned()
            .unwrap();
        assert_eq!(
            budgets.pending_connections.available_permits(),
            MAX_PENDING_CONNECTIONS - 1
        );
        let admission = ConnectionAdmission::new(pending, budgets.clone());
        assert!(admission.admit());
        assert_eq!(
            budgets.pending_connections.available_permits(),
            MAX_PENDING_CONNECTIONS
        );
        assert_eq!(
            budgets.established_connections.available_permits(),
            MAX_ESTABLISHED_CONNECTIONS - 1
        );
        assert!(admission.admit());
        assert_eq!(
            budgets.established_connections.available_permits(),
            MAX_ESTABLISHED_CONNECTIONS - 1
        );
        drop(admission);
        assert_eq!(
            budgets.established_connections.available_permits(),
            MAX_ESTABLISHED_CONNECTIONS
        );
    }

    #[test]
    fn pairing_and_authenticated_admission_are_independent() {
        let budgets = HttpBudgets::new();
        let _pairing_requests = (0..MAX_PAIRING_REQUESTS)
            .map(|_| budgets.pairing_requests.try_acquire().unwrap())
            .collect::<Vec<_>>();
        let _pairing_readers = (0..MAX_PAIRING_BODY_READERS)
            .map(|_| budgets.pairing_body_readers.try_acquire().unwrap())
            .collect::<Vec<_>>();
        let _pairing_bytes = budgets
            .pairing_request_bytes
            .try_acquire_many(MAX_PAIRING_RESIDENT_BYTES as u32)
            .unwrap();
        assert_eq!(budgets.pairing_requests.available_permits(), 0);
        assert_eq!(budgets.pairing_body_readers.available_permits(), 0);
        assert_eq!(budgets.pairing_request_bytes.available_permits(), 0);
        assert_eq!(budgets.requests.available_permits(), MAX_INFLIGHT_REQUESTS);
        assert_eq!(budgets.body_readers.available_permits(), MAX_BODY_READERS);
        assert_eq!(
            budgets.request_bytes.available_permits(),
            MAX_REQUEST_RESIDENT_BYTES
        );
    }

    #[test]
    fn device_and_admin_admission_are_independent() {
        let budgets = HttpBudgets::new();
        let device = DeviceBudgets::new();
        let _requests = (0..MAX_DEVICE_INFLIGHT_REQUESTS)
            .map(|_| device.requests.try_acquire().unwrap())
            .collect::<Vec<_>>();
        let _readers = (0..MAX_DEVICE_BODY_READERS)
            .map(|_| device.body_readers.try_acquire().unwrap())
            .collect::<Vec<_>>();
        let _bytes = device
            .request_bytes
            .try_acquire_many(MAX_DEVICE_REQUEST_RESIDENT_BYTES as u32)
            .unwrap();
        assert_eq!(device.requests.available_permits(), 0);
        assert_eq!(device.body_readers.available_permits(), 0);
        assert_eq!(device.request_bytes.available_permits(), 0);
        assert_eq!(
            device.admin_requests.available_permits(),
            MAX_DEVICE_ADMIN_REQUESTS
        );
        assert_eq!(
            device.admin_body_readers.available_permits(),
            MAX_DEVICE_ADMIN_BODY_READERS
        );
        assert_eq!(
            device.admin_request_bytes.available_permits(),
            MAX_DEVICE_ADMIN_RESIDENT_BYTES
        );
        assert_eq!(
            budgets.admin_requests.available_permits(),
            MAX_ADMIN_REQUESTS
        );
        assert_eq!(
            budgets.admin_body_readers.available_permits(),
            MAX_ADMIN_BODY_READERS
        );
        assert_eq!(
            budgets.admin_request_bytes.available_permits(),
            MAX_ADMIN_RESIDENT_BYTES
        );
    }

    #[tokio::test]
    async fn duplicate_synchronization_admission_never_queues() {
        let gate = tokio::sync::Mutex::new(());
        let active = gate.lock().await;
        assert!(gate.try_lock().is_err());
        drop(active);
        assert!(gate.try_lock().is_ok());
    }

    #[test]
    fn expensive_operation_inventory_covers_corpus_wide_work() {
        for operation in [
            "imap/sync_once",
            "imap/fetch_message_content",
            "caldav/discover",
            "filter_rules/preview",
            "filter_rules/replay",
            "filter_rules/reevaluate_stale",
            "heuristics/preview",
            "heuristics/reevaluate_stale",
            "similarity_rules/preview",
            "similarity_rules/create_from_preview",
            "storage/usage",
            "storage/audit",
        ] {
            assert!(expensive_operation(operation), "{operation}");
        }
        assert!(!expensive_operation("events/cursor"));
        assert!(!expensive_operation("imap/state"));
        assert!(!expensive_operation("imap/mailbox_states"));
        assert!(!expensive_operation("devices/revoke"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inherited_listener_requires_the_systemd_single_socket_contract() {
        use std::ffi::OsStr;

        assert!(!single_systemd_listener(None, None, 41).unwrap());
        assert!(
            single_systemd_listener(Some(OsStr::new("1")), Some(OsStr::new("41")), 41).unwrap()
        );
        let error =
            single_systemd_listener(Some(OsStr::new("2")), Some(OsStr::new("41")), 41).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inherited_socket_type_check_distinguishes_listeners() {
        use std::os::fd::AsRawFd;

        let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert_eq!(
            socket_option(tcp.as_raw_fd(), libc::SO_TYPE).unwrap(),
            libc::SOCK_STREAM
        );
        assert_eq!(
            socket_option(tcp.as_raw_fd(), libc::SO_ACCEPTCONN).unwrap(),
            1
        );
        let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert_eq!(
            socket_option(udp.as_raw_fd(), libc::SO_TYPE).unwrap(),
            libc::SOCK_DGRAM
        );
        assert_eq!(
            socket_option(udp.as_raw_fd(), libc::SO_ACCEPTCONN).unwrap(),
            0
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inherited_listener_is_never_passed_to_workers() {
        use std::os::fd::AsRawFd;

        let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fd = tcp.as_raw_fd();
        let original = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert_ne!(original, -1);
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_SETFD, original & !libc::FD_CLOEXEC) },
            -1
        );
        set_close_on_exec(fd).unwrap();
        let updated = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert_ne!(updated & libc::FD_CLOEXEC, 0);
    }

    #[test]
    fn response_encoder_stops_at_its_complete_byte_limit() {
        let budget = Arc::new(Semaphore::new(4));
        let mut output = BoundedJson::new(4, budget.clone());
        output.write_all(b"1234").unwrap();
        assert_eq!(output.chunks.concat(), b"1234");
        assert_eq!(budget.available_permits(), 0);
        assert!(output.write_all(b"5").is_err());
        assert_eq!(output.chunks.concat(), b"1234");
        drop(output);
        assert_eq!(budget.available_permits(), 4);
    }

    #[test]
    fn response_encoder_fails_closed_when_process_budget_is_exhausted() {
        let budget = Arc::new(Semaphore::new(3));
        let mut output = BoundedJson::new(4, budget);
        assert!(output.write_all(b"1234").is_err());
        assert!(output.capacity_exhausted);
        assert!(output.chunks.is_empty());
    }

    #[test]
    fn response_encoder_preserves_bytes_across_budgeted_chunks() {
        let length = RESPONSE_CHUNK_BYTES + 3;
        let budget = Arc::new(Semaphore::new(length));
        let mut output = BoundedJson::new(length, budget.clone());
        let input = vec![b'x'; length];
        output.write_all(&input).unwrap();
        assert_eq!(output.chunks.len(), 2);
        assert_eq!(output.chunks.concat(), input);
        assert_eq!(budget.available_permits(), 0);
        drop(output);
        assert_eq!(budget.available_permits(), length);
    }
}
