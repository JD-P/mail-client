//! A disposable worker requests one of five fixed routes over an inherited
//! control pipe. The supervisor chooses the endpoint and returns a connected
//! pipe, keeping TLS and all IMAP and DNS parsing in the worker.

use super::{
    acl,
    launch::{native_error, wide},
};
use hickory_resolver::{
    config::QUAD9,
    net::runtime::{iocompat::AsyncIoTokioAsStd, RuntimeProvider, TokioRuntimeProvider},
};
use std::{
    future::Future,
    io,
    net::SocketAddr,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    pin::Pin,
    ptr::{null, null_mut},
    time::Duration,
};
use tokio::{
    io::{self as async_io, AsyncReadExt, AsyncWriteExt},
    net::{
        windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions},
        TcpStream,
    },
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};
use windows_sys::Win32::{
    Foundation::{
        DuplicateHandle, DUPLICATE_SAME_ACCESS, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    },
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    },
    System::Threading::GetCurrentProcess,
};

const IMAP_ROUTE: u8 = 0;
const MAX_CONNECTIONS: usize = 8;
const DNS_TIMEOUT: Duration = Duration::from_secs(2);

type Connect<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;

pub(super) async fn pipe_pair() -> io::Result<(NamedPipeServer, OwnedHandle)> {
    let path = format!(r"\\.\pipe\Lizard.Mail.Imap.{}", uuid::Uuid::new_v4());
    let server = {
        let descriptor = acl::owner_dacl()?;
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        // SAFETY: This security descriptor stays live through CreateNamedPipeW.
        // Only the supervisor opens a pipe by name. The worker receives handles.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .max_instances(1)
                .create_with_security_attributes_raw(
                    &path,
                    std::ptr::from_mut(&mut attributes).cast(),
                )?
        }
    };
    // The client endpoint belongs to the worker. Opening it with Tokio here
    // would associate its file object with the supervisor's completion port,
    // which Windows cannot change after inheritance or handle duplication.
    // SAFETY: The name is NUL terminated and the new handle is owned below.
    let client = unsafe {
        CreateFileW(
            wide(&path).as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    if client == INVALID_HANDLE_VALUE {
        return Err(native_error("open IMAP worker relay endpoint"));
    }
    let client = unsafe { OwnedHandle::from_raw_handle(client) };
    server.connect().await?;
    Ok((server, client))
}

pub(super) async fn serve(
    mut control: NamedPipeServer,
    worker: &OwnedHandle,
    imap_addresses: &[SocketAddr],
    imap_timeout: Duration,
    allow_dkim: bool,
) -> io::Result<()> {
    let mut streams = JoinSet::new();
    loop {
        let route = match control.read_u8().await {
            Ok(route) => route,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
                ) =>
            {
                return Ok(())
            }
            Err(error) => return Err(error),
        };
        while streams.try_join_next().is_some() {}
        if streams.len() >= MAX_CONNECTIONS {
            control.write_u64_le(0).await?;
            continue;
        }
        let connection = if route == IMAP_ROUTE {
            timeout(imap_timeout, TcpStream::connect(imap_addresses)).await
        } else if let Some(address) = QUAD9.ips.get(usize::from(route) - 1).filter(|_| allow_dkim) {
            timeout(
                DNS_TIMEOUT,
                TcpStream::connect(SocketAddr::new(*address, 853)),
            )
            .await
        } else {
            control.write_u64_le(0).await?;
            continue;
        };
        let Ok(Ok(socket)) = connection else {
            control.write_u64_le(0).await?;
            continue;
        };
        socket.set_nodelay(true)?;
        let (pipe, peer) = pipe_pair().await?;
        let child_handle = duplicate_pipe(peer, worker)?;
        control.write_u64_le(child_handle).await?;
        streams.spawn(relay(pipe, socket));
    }
}

fn duplicate_pipe(peer: OwnedHandle, worker: &OwnedHandle) -> io::Result<u64> {
    let mut duplicate = null_mut();
    // SAFETY: The process and named-pipe handles are live. The duplicate
    // belongs to this worker only, with the same pipe rights and no inheritance.
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            peer.as_raw_handle(),
            worker.as_raw_handle(),
            &mut duplicate,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(native_error("pass connected IMAP relay pipe to worker"));
    }
    Ok(duplicate as usize as u64)
}

async fn relay(pipe: NamedPipeServer, socket: TcpStream) {
    let (mut from_worker, mut to_worker) = async_io::split(pipe);
    let (mut from_network, mut to_network) = socket.into_split();
    // Named pipes have no TCP half-close. Close both endpoints on either EOF
    // so the other party sees EOF instead of hanging on a closed server.
    tokio::select! {
        _ = async_io::copy(&mut from_worker, &mut to_network) => {},
        _ = async_io::copy(&mut from_network, &mut to_worker) => {},
    }
}

struct Dial {
    route: u8,
    reply: oneshot::Sender<io::Result<NamedPipeClient>>,
}

#[derive(Clone)]
pub(crate) struct ConnectionBroker {
    requests: mpsc::Sender<Dial>,
    runtime: TokioRuntimeProvider,
}

impl ConnectionBroker {
    /// Take ownership of the pre-connected handle passed in the launcher's
    /// explicit handle list. This is called only after checking the sandbox.
    pub(super) unsafe fn from_inherited(handle: RawHandle) -> io::Result<Self> {
        // SAFETY: The caller supplies the owned overlapped client endpoint.
        let mut control = unsafe { NamedPipeClient::from_raw_handle(handle) }?;
        let (requests, mut pending) = mpsc::channel::<Dial>(MAX_CONNECTIONS);
        // The actor completes an exchange even if the caller times out. A
        // cancelled DNS lookup must never leave the next requester reading its handle.
        tokio::spawn(async move {
            while let Some(dial) = pending.recv().await {
                if dial.reply.is_closed() {
                    continue;
                }
                let handle = async {
                    control.write_u8(dial.route).await?;
                    control.read_u64_le().await
                }
                .await;
                let pipe = match handle {
                    Ok(0) => Err(io::Error::other(
                        "IMAP worker TCP route refused or unavailable",
                    )),
                    Ok(handle) => {
                        // SAFETY: A nonzero handle was duplicated into this process by the supervisor.
                        unsafe { NamedPipeClient::from_raw_handle(handle as usize as RawHandle) }
                    }
                    Err(error) => {
                        let _ = dial.reply.send(Err(error));
                        break;
                    }
                };
                let _ = dial.reply.send(pipe);
            }
        });
        Ok(Self {
            requests,
            runtime: TokioRuntimeProvider::default(),
        })
    }

    pub(crate) async fn connect_imap(&self) -> io::Result<NamedPipeClient> {
        self.dial(IMAP_ROUTE).await
    }

    pub(super) async fn dial(&self, route: u8) -> io::Result<NamedPipeClient> {
        let (reply, response) = oneshot::channel();
        self.requests
            .send(Dial { route, reply })
            .await
            .map_err(|_| io::Error::other("IMAP TCP broker closed"))?;
        response
            .await
            .map_err(|_| io::Error::other("IMAP TCP broker closed"))?
    }
}

impl RuntimeProvider for ConnectionBroker {
    type Handle = <TokioRuntimeProvider as RuntimeProvider>::Handle;
    type Timer = <TokioRuntimeProvider as RuntimeProvider>::Timer;
    type Udp = <TokioRuntimeProvider as RuntimeProvider>::Udp;
    type Tcp = AsyncIoTokioAsStd<NamedPipeClient>;

    fn create_handle(&self) -> Self::Handle {
        self.runtime.create_handle()
    }

    fn connect_tcp(
        &self,
        address: SocketAddr,
        bind: Option<SocketAddr>,
        deadline: Option<Duration>,
    ) -> Connect<Self::Tcp> {
        let broker = self.clone();
        Box::pin(async move {
            let route = QUAD9
                .ips
                .iter()
                .position(|ip| SocketAddr::new(*ip, 853) == address && bind.is_none())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "DNS requires a Quad9 TLS route",
                    )
                })?;
            let pipe = timeout(
                deadline.unwrap_or(DNS_TIMEOUT),
                broker.dial((route + 1) as u8),
            )
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Quad9 TCP broker request timed out",
                )
            })??;
            Ok(AsyncIoTokioAsStd(pipe))
        })
    }

    fn bind_udp(&self, _local: SocketAddr, _server: SocketAddr) -> Connect<Self::Udp> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "IMAP worker DNS requires TLS over TCP",
            ))
        })
    }
}
