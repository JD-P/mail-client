//! Windows mail worker supervisor and entry checks. File grants are tied to
//! the profile's LPAC SID. Only the supervisor creates network sockets.
mod acl;
mod broker;
mod launch;

use super::WorkerLimits;
pub(crate) use broker::ConnectionBroker;
use std::{
    io,
    net::{SocketAddr, SocketAddrV4},
    os::windows::io::{AsRawHandle, RawHandle},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

/// Distinct per-profile identities prevent a calendar process inheriting
/// the persistent mail-file permissions of an earlier IMAP worker.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    Imap,
    Jmap,
    CalDav,
}

impl Purpose {
    fn name(self) -> &'static str {
        match self {
            Self::Imap => "Imap",
            Self::Jmap => "Jmap",
            Self::CalDav => "CalDav",
        }
    }
}

pub(crate) struct LaunchPolicy<'a> {
    pub purpose: Purpose,
    pub profile: &'a Path,
    pub limits: &'a WorkerLimits,
    pub addresses: &'a [SocketAddr],
    pub connect_timeout: Duration,
    pub mode: &'a str,
    pub response_limit: usize,
}

pub(crate) async fn exchange(
    executable: &Path,
    policy: LaunchPolicy<'_>,
    mut payload: Zeroizing<Vec<u8>>,
    wall_timeout: Duration,
) -> io::Result<Vec<u8>> {
    let (control, client) = broker::pipe_pair().await?;
    let (child, input, output, diagnostics) = launch::spawn(
        executable,
        policy.profile,
        policy.limits,
        policy.purpose,
        policy.mode,
        client.as_raw_handle(),
    )?;
    drop(client);
    let mut input = tokio::fs::File::from_std(input);
    let mut output = tokio::fs::File::from_std(output);
    let exchange = async {
        input.write_u32(payload.len() as u32).await?;
        input.write_all(&payload).await?;
        input.flush().await?;
        drop(input);
        payload.zeroize();
        let length = match output.read_u32().await {
            Ok(length) => length as usize,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                child.success().await?;
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        if length > policy.response_limit {
            return Err(io::Error::other(
                "mail worker response exceeds its protocol limit",
            ));
        }
        let mut response = vec![0; length];
        output.read_exact(&mut response).await?;
        child.success().await?;
        match output.read(&mut [0; 1]).await {
            Ok(0) => {}
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(io::Error::other("worker sent trailing protocol data")),
        }
        Ok(response)
    };
    let broker = async {
        broker::serve(
            control,
            &child.process,
            policy.addresses,
            policy.connect_timeout,
            policy.purpose == Purpose::Imap,
        )
        .await?;
        // The child may shut down its control pipe just before its reply or
        // exit status is collected. Continue waiting for the bounded reply.
        std::future::pending::<io::Result<Vec<u8>>>().await
    };
    tokio::time::timeout(wall_timeout, async {
        let reply = async {
            tokio::select! {
                reply = exchange => reply,
                error = broker => error,
            }
        };
        let Some(diagnostics) = diagnostics else {
            return reply.await;
        };
        let read_diagnostics = async {
            let mut file = tokio::fs::File::from_std(diagnostics);
            let mut retained = Vec::new();
            let mut chunk = [0; 1024];
            while let Ok(size @ 1..) = file.read(&mut chunk).await {
                let keep = size.min(4096 - retained.len());
                retained.extend_from_slice(&chunk[..keep]);
            }
            retained
        };
        let (result, diagnostics) = tokio::join!(reply, read_diagnostics);
        match result {
            Err(error) if !diagnostics.is_empty() => Err(io::Error::new(
                error.kind(),
                format!("{error}: {}", String::from_utf8_lossy(&diagnostics).trim()),
            )),
            result => result,
        }
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "isolated worker exceeded its wall-clock limit",
        )
    })?
}

pub(crate) fn verify(profile: Option<&Path>, purpose: Purpose) -> Result<(), String> {
    launch::verify(profile, purpose).map_err(|error| error.to_string())
}

pub(crate) fn broker_handle(argument: Option<std::ffi::OsString>) -> Result<usize, String> {
    let value = argument
        .as_deref()
        .and_then(std::ffi::OsStr::to_str)
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value != 0 && *value != usize::MAX);
    value.ok_or_else(|| "missing inherited TCP broker handle".into())
}

pub(crate) async fn open_broker(handle: usize) -> io::Result<ConnectionBroker> {
    // SAFETY: This is the dedicated overlapped client handle passed in the
    // supervisor's process handle list, after verifying process isolation.
    unsafe { ConnectionBroker::from_inherited(handle as RawHandle) }
}

pub(crate) fn self_test(profile: &Path, purpose: Purpose) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime
        .block_on(async {
            let backend = crate::Backend::open(crate::BackendConfig::new(profile))
                .await
                .map_err(io::Error::other)?;
            let profile = profile.canonicalize()?;
            let private = profile.join("credentials");
            std::fs::create_dir_all(&private)?;
            let private = private.join("windows-sandbox-probe");
            std::fs::write(&private, b"synthetic supervisor-only data")?;
            if purpose == Purpose::CalDav {
                for dir in ["blobs", "downloads"] {
                    std::fs::write(profile.join(dir).join("probe-input"), b"synthetic mail")?;
                }
            }
            let listener =
                tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
            let address = listener.local_addr()?;
            let limits = WorkerLimits {
                memory_bytes: 1024 * 1024 * 1024,
                cpu_seconds: 30,
                file_size_bytes: 64 * 1024 * 1024,
                tcp_ports: vec![address.port()],
            };
            let executable = std::env::current_exe()?.canonicalize()?;
            let bytes = Zeroizing::new(serde_json::to_vec(&(profile.as_path(), address))?);
            let addresses = [address];
            let worker = async {
                let evidence = exchange(
                    &executable,
                    LaunchPolicy {
                        purpose,
                        profile: &profile,
                        limits: &limits,
                        addresses: &addresses,
                        connect_timeout: Duration::from_secs(2),
                        mode: "--windows-sandbox-probe",
                        response_limit: super::MAX_WORKER_RESPONSE_BYTES,
                    },
                    bytes,
                    Duration::from_secs(30),
                )
                .await?;
                if evidence != b"ok" {
                    return Err(io::Error::other(format!(
                        "Windows worker isolation probe failed: {}",
                        String::from_utf8_lossy(&evidence)
                    )));
                }
                Ok(())
            };
            let echo = async {
                let (mut socket, _) = listener.accept().await?;
                if socket.read_u8().await? != 42 {
                    return Err(io::Error::other("unexpected relay byte"));
                }
                socket.write_u8(23).await
            };
            tokio::try_join!(worker, echo)?;
            drop(backend);
            println!(
                "Windows {} AppContainer, file restrictions, shared WAL and TCP relay verified",
                purpose.name()
            );
            Ok::<(), io::Error>(())
        })
        .map_err(|error| error.to_string())
}

pub(crate) fn probe(argument: Option<std::ffi::OsString>, purpose: Purpose) -> Result<(), String> {
    use std::io::Write;
    // This mode receives only synthetic probe data. Report which check failed
    // through its reply instead of relying on the discarded worker stderr.
    let result = probe_access(argument, purpose);
    let evidence = result.as_ref().err().map_or("ok", String::as_str);
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&(evidence.len() as u32).to_be_bytes())
        .and_then(|()| stdout.write_all(evidence.as_bytes()))
        .and_then(|()| stdout.flush())
        .map_err(|error| error.to_string())
}

fn probe_access(argument: Option<std::ffi::OsString>, purpose: Purpose) -> Result<(), String> {
    eprintln!("Worker probe: inspect sandbox token");
    verify(None, purpose)?;
    let handle = broker_handle(argument)?;
    use std::io::Read;
    let mut header = [0; 4];
    let mut input = io::stdin().lock();
    input
        .read_exact(&mut header)
        .map_err(|error| error.to_string())?;
    let length = u32::from_be_bytes(header) as usize;
    if length > 16 * 1024 {
        return Err("Worker isolation probe input is oversized".into());
    }
    let mut bytes = vec![0; length];
    input
        .read_exact(&mut bytes)
        .map_err(|error| error.to_string())?;
    drop(input);
    let (profile, address): (PathBuf, SocketAddrV4) =
        serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    eprintln!("Worker probe: check profile identity and ACLs");
    verify(Some(&profile), purpose)?;
    if purpose == Purpose::CalDav {
        for dir in ["blobs", "downloads"] {
            require_denied(
                std::fs::read(profile.join(dir).join("probe-input")),
                "read mail data",
            )?;
            require_denied(
                std::fs::write(profile.join(dir).join("probe-output"), b"no"),
                "write mail data",
            )?;
        }
    } else {
        let data = profile.join("blobs/windows-sandbox-probe");
        std::fs::write(&data, b"bounded worker")
            .map_err(|error| format!("write permitted mail data: {error}"))?;
        std::fs::remove_file(data)
            .map_err(|error| format!("remove permitted mail data: {error}"))?;
    }
    require_denied(
        std::fs::read(profile.join("credentials/windows-sandbox-probe")),
        "read supervisor credentials",
    )?;
    require_denied(
        std::fs::write(profile.join("windows-sandbox-probe"), b"denied"),
        "write profile root",
    )?;
    eprintln!("Worker probe: check direct Winsock denial");
    require_winsock_denied(address)?;
    eprintln!("Worker probe: check the TCP relay");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime
        .block_on(async {
            let broker = open_broker(handle).await?;
            if broker.dial(u8::MAX).await.is_ok() {
                return Err(io::Error::other("TCP broker accepted an unknown route"));
            }
            let mut stream = broker.connect_account().await?;
            stream.write_u8(42).await?;
            if stream.read_u8().await? != 23 {
                return Err(io::Error::other("TCP relay returned the wrong bytes"));
            }
            eprintln!("Worker probe: open the shared WAL database");
            let database_path = profile.join("mail.db");
            let database = crate::backend::profile_database_builder(
                database_path
                    .to_str()
                    .ok_or_else(|| io::Error::other("non-UTF-8 database path"))?,
            )
            .build()
            .await
            .map_err(io::Error::other)?;
            database.connect().map_err(io::Error::other)?;
            eprintln!("Worker probe: reserve space for a message");
            let budget = crate::storage::StorageBudget::from_observed(
                profile,
                crate::StorageLimits::default(),
                crate::StorageUsage::default(),
            );
            let mut reservation = budget.start_reservation().await.map_err(io::Error::other)?;
            reservation.grow(1).map_err(io::Error::other)?;
            Ok::<(), io::Error>(())
        })
        .map_err(|error| error.to_string())
}

fn require_winsock_denied(address: SocketAddrV4) -> Result<(), String> {
    use windows_sys::Win32::Networking::WinSock::{
        closesocket, connect, socket, WSACleanup, WSAGetLastError, WSAStartup, AF_INET,
        INVALID_SOCKET, IN_ADDR, IN_ADDR_0, IPPROTO_TCP, SOCKADDR_IN, SOCKET_ERROR, SOCK_STREAM,
        WSADATA, WSAEACCES, WSASYSCALLFAILURE,
    };

    // A capability-free worker can be denied as early as WSAStartup. The
    // Rust standard library asserts that startup succeeds, so check the
    // native status here. Real sync uses the broker pipe and never needs Winsock.
    let mut data = WSADATA::default();
    // SAFETY: WSADATA and the IPv4 address buffer are initialized and correctly
    // sized. Clean up each Winsock resource only after it was acquired.
    let status = unsafe {
        let startup = WSAStartup(0x0202, &mut data);
        if startup != 0 {
            startup
        } else {
            let socket = socket(i32::from(AF_INET), SOCK_STREAM, IPPROTO_TCP);
            let status = if socket == INVALID_SOCKET {
                WSAGetLastError()
            } else {
                let address = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: address.port().to_be(),
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(address.ip().octets()),
                        },
                    },
                    ..Default::default()
                };
                let result = connect(
                    socket,
                    std::ptr::from_ref(&address).cast(),
                    std::mem::size_of_val(&address) as i32,
                );
                let status = if result == SOCKET_ERROR {
                    WSAGetLastError()
                } else {
                    0
                };
                closesocket(socket);
                status
            };
            WSACleanup();
            status
        }
    };
    match status {
        WSAEACCES | WSASYSCALLFAILURE => Ok(()),
        0 => Err("Windows worker was allowed to connect directly".into()),
        status => Err(format!("expected a Winsock access denial, got {status}")),
    }
}

fn require_denied<T>(result: io::Result<T>, operation: &str) -> Result<(), String> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(error) => Err(format!(
            "sandbox probe {operation} unexpectedly failed: {error}"
        )),
        Ok(_) => Err(format!("sandbox probe allowed {operation}")),
    }
}
