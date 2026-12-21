//! Disposable process boundary for hostile IMAP protocol and message input.
//!
//! The supervisor retains the live Tantivy writer and event subscribers.  A
//! worker receives one resolved credential, operates on the durable profile,
//! and exits.  On Linux the worker fails closed unless Landlock, no-new-privs,
//! resource limits, signal scoping, TCP port restrictions, and the small
//! seccomp adapter below are all installed. On macOS it requires resource
//! limits and a deny-by-default Seatbelt profile. On Windows it requires a
//! capability-free LPAC, a bounded Job Object and a supervisor-owned TCP relay.

use crate::{
    backend::DownloadAttemptGuard, AccountId, Backend, BackendConfig, BackendError,
    CredentialProvider, DkimDnsResolver, ErrorCode, Folder, FolderDeleteDisposition, FolderId,
    ImapAccountEngine, ImapAccountEngineConfig, ImapAccountSyncReport, ImapAccountSyncState,
    ImapAccountSyncStatus, ImapCredential, ImapMailboxSyncState, ImapSettings, InitialImportReport,
    InitialImportStep, MessageContentStatus, MessageId, Result, SecretValue, StorageUsage,
};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
#[cfg(not(windows))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::lookup_host;
#[cfg(not(windows))]
use tokio::process::Command;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_os = "macos")]
pub(crate) mod macos;
#[cfg(windows)]
pub(crate) mod windows;

const WORKER_PROTOCOL_VERSION: u32 = 5;
const MAX_WORKER_REQUEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_WORKER_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_WORKER_ERROR_CHARS: usize = 4 * 1024;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

#[derive(Clone, Debug)]
pub struct ImapSyncIsolationConfig {
    /// Absolute path to the separately installed worker executable.
    pub worker_path: PathBuf,
    /// Hard virtual-address-space ceiling for each disposable worker.
    pub memory_limit_bytes: u64,
    /// Hard CPU-time ceiling for each disposable worker.
    pub cpu_time_seconds: u64,
    /// Maximum size of any file the worker may create.
    pub file_size_limit_bytes: u64,
    /// Wall-clock ceiling for a complete synchronization operation.
    pub operation_timeout: Duration,
}

impl Default for ImapSyncIsolationConfig {
    fn default() -> Self {
        Self {
            worker_path: default_worker_path(),
            memory_limit_bytes: 1024 * 1024 * 1024,
            cpu_time_seconds: 5 * 60,
            file_size_limit_bytes: 64 * 1024 * 1024 * 1024,
            operation_timeout: Duration::from_secs(2 * 60 * 60),
        }
    }
}

pub(crate) fn default_worker_path() -> PathBuf {
    let name = if cfg!(windows) {
        "lizard-mail-sync-worker.exe"
    } else {
        "lizard-mail-sync-worker"
    };
    crate::worker_path::discover(name)
}

#[derive(Clone)]
pub struct IsolatedImapAccountEngine {
    backend: Backend,
    credentials: Arc<dyn CredentialProvider>,
    engine: ImapAccountEngine,
    engine_config: ImapAccountEngineConfig,
    isolation: ImapSyncIsolationConfig,
}

impl IsolatedImapAccountEngine {
    pub fn new(
        backend: Backend,
        credentials: Arc<dyn CredentialProvider>,
        engine_config: ImapAccountEngineConfig,
        isolation: ImapSyncIsolationConfig,
    ) -> Result<Self> {
        if isolation.memory_limit_bytes < 256 * 1024 * 1024
            || isolation.cpu_time_seconds == 0
            || isolation.file_size_limit_bytes < 64 * 1024 * 1024
            || isolation.operation_timeout.is_zero()
        {
            return Err(BackendError::InvalidInput(
                "isolated IMAP worker limits are too small or zero".into(),
            ));
        }
        if backend.inner.config.dkim_dns != DkimDnsResolver::Quad9Tls {
            return Err(BackendError::InvalidInput(
                "isolated IMAP synchronization requires the encrypted TCP DKIM resolver".into(),
            ));
        }
        let engine = ImapAccountEngine::new(
            backend.clone(),
            Arc::clone(&credentials),
            engine_config.clone(),
        )?;
        Ok(Self {
            backend,
            credentials,
            engine,
            engine_config,
            isolation,
        })
    }

    pub async fn state(&self, account_id: AccountId) -> Result<ImapAccountSyncState> {
        self.engine.state(account_id).await
    }

    pub async fn mailbox_states(&self, account_id: AccountId) -> Result<Vec<ImapMailboxSyncState>> {
        self.engine.mailbox_states(account_id).await
    }

    pub(crate) async fn check_connection(
        &self,
        account_id: AccountId,
        settings: &ImapSettings,
        credential: &ImapCredential,
    ) -> Result<()> {
        let budget = self.engine_config.connect_timeout.saturating_add(
            self.engine_config.command_timeout.saturating_mul(5),
        );
        match self.execute_for_settings(
            account_id, settings, "connection-check", credential,
            WorkerOperation::CheckConnection, budget.min(self.isolation.operation_timeout),
        ).await.map_err(WorkerFailure::into_backend_error)? {
            WorkerResult::Done => Ok(()),
            _ => Err(BackendError::Imap("isolated IMAP worker returned the wrong result type".into())),
        }
    }

    pub async fn create_mailbox(
        &self,
        account_id: AccountId,
        remote_name: String,
    ) -> Result<Folder> {
        let cursor = self.backend.current_change_cursor().await?;
        let outcome = self
            .execute(account_id, WorkerOperation::CreateMailbox { remote_name })
            .await;
        self.backend.publish_worker_changes(cursor).await?;
        match outcome {
            Ok(WorkerResult::Folder(folder)) => Ok(folder),
            Ok(_) => Err(BackendError::Imap(
                "isolated IMAP worker returned the wrong result type".into(),
            )),
            Err(error) => Err(error.into_backend_error()),
        }
    }

    pub async fn rename_mailbox(
        &self,
        account_id: AccountId,
        folder_id: FolderId,
        new_remote_name: String,
    ) -> Result<Folder> {
        let cursor = self.backend.current_change_cursor().await?;
        let outcome = self
            .execute(
                account_id,
                WorkerOperation::RenameMailbox {
                    folder_id,
                    new_remote_name,
                },
            )
            .await;
        self.backend.publish_worker_changes(cursor).await?;
        match outcome {
            Ok(WorkerResult::Folder(folder)) => Ok(folder),
            Ok(_) => Err(BackendError::Imap(
                "isolated IMAP worker returned the wrong result type".into(),
            )),
            Err(error) => Err(error.into_backend_error()),
        }
    }

    pub async fn delete_mailbox(&self, account_id: AccountId, folder_id: FolderId) -> Result<()> {
        let cursor = self.backend.current_change_cursor().await?;
        let outcome = self
            .execute(
                account_id,
                WorkerOperation::DeleteMailbox {
                    folder_id,
                    disposition: None,
                },
            )
            .await;
        self.backend.publish_worker_changes(cursor).await?;
        match outcome {
            Ok(WorkerResult::Done) => Ok(()),
            Ok(_) => Err(BackendError::Imap(
                "isolated IMAP worker returned the wrong result type".into(),
            )),
            Err(error) => Err(error.into_backend_error()),
        }
    }

    pub async fn delete_mailbox_with_disposition(
        &self,
        account_id: AccountId,
        folder_id: FolderId,
        disposition: FolderDeleteDisposition,
    ) -> Result<()> {
        let cursor = self.backend.current_change_cursor().await?;
        let outcome = self
            .execute(
                account_id,
                WorkerOperation::DeleteMailbox {
                    folder_id,
                    disposition: Some(disposition),
                },
            )
            .await;
        self.backend.publish_worker_changes(cursor).await?;
        match outcome {
            Ok(WorkerResult::Done) => Ok(()),
            Ok(_) => Err(BackendError::Imap(
                "isolated IMAP worker returned the wrong result type".into(),
            )),
            Err(error) => Err(error.into_backend_error()),
        }
    }

    pub async fn set_mailbox_subscription(
        &self,
        account_id: AccountId,
        folder_id: FolderId,
        subscribed: bool,
    ) -> Result<()> {
        let cursor = self.backend.current_change_cursor().await?;
        let outcome = self
            .execute(
                account_id,
                WorkerOperation::SetMailboxSubscription {
                    folder_id,
                    subscribed,
                },
            )
            .await;
        self.backend.publish_worker_changes(cursor).await?;
        match outcome {
            Ok(WorkerResult::Done) => Ok(()),
            Ok(_) => Err(BackendError::Imap(
                "isolated IMAP worker returned the wrong result type".into(),
            )),
            Err(error) => Err(error.into_backend_error()),
        }
    }

    pub async fn sync_once(&self, account_id: AccountId) -> Result<ImapAccountSyncReport> {
        let cursor = self.backend.current_change_cursor().await?;
        let outcome = self.execute(account_id, WorkerOperation::SyncOnce).await;
        self.backend
            .data_lifecycle()
            .release_imported_bodies(account_id)
            .await?;
        let publish = self.backend.publish_worker_changes(cursor).await;
        match (outcome, publish) {
            (Ok(WorkerResult::Sync(report)), Ok(())) => Ok(report),
            (Ok(_), _) => Err(BackendError::Imap(
                "isolated IMAP worker returned the wrong result type".into(),
            )),
            (Err(error), Ok(())) => {
                if error.infrastructure {
                    self.record_infrastructure_failure(account_id, &error.detail)
                        .await?;
                }
                Err(error.into_backend_error())
            }
            (_, Err(error)) => Err(error),
        }
    }

    pub async fn initial_import(
        &self,
        account_id: AccountId,
        step: InitialImportStep,
    ) -> Result<InitialImportReport> {
        let cursor = self.backend.current_change_cursor().await?;
        match self
            .execute(account_id, WorkerOperation::InitialImport(step))
            .await
        {
            Ok(WorkerResult::InitialImport(report)) => {
                if !matches!(step, InitialImportStep::RecentHeaders { .. }) {
                    self.backend
                        .data_lifecycle()
                        .release_imported_bodies(account_id)
                        .await?;
                    self.backend.publish_worker_changes(cursor).await?;
                }
                Ok(report)
            }
            Ok(_) => Err(BackendError::Imap(
                "isolated IMAP worker returned the wrong import result".into(),
            )),
            Err(error) => {
                if error.infrastructure {
                    self.record_infrastructure_failure(account_id, &error.detail)
                        .await?;
                }
                Err(error.into_backend_error())
            }
        }
    }

    pub async fn fetch_message_content(
        &self,
        message_id: MessageId,
    ) -> Result<MessageContentStatus> {
        let account_id = self.remote_account_for_message(message_id).await?;
        let mut attempt = DownloadAttemptGuard::new(self.backend.clone(), message_id);
        let cursor = self.backend.current_change_cursor().await?;
        let outcome = self
            .execute(
                account_id,
                WorkerOperation::FetchMessageContent { message_id },
            )
            .await;
        self.backend.publish_worker_changes(cursor).await?;
        match outcome {
            Ok(WorkerResult::Content(status)) => {
                attempt.disarm();
                Ok(status)
            }
            Ok(_) => Err(BackendError::Imap(
                "isolated IMAP worker returned the wrong result type".into(),
            )),
            Err(error) => {
                if error.infrastructure {
                    let current = self.backend.messages().content_status(message_id).await?;
                    self.backend
                        .store_download_failure(message_id, current.downloaded_bytes, &error.detail)
                        .await?;
                    self.record_infrastructure_failure(account_id, &error.detail)
                        .await?;
                }
                attempt.disarm();
                Err(error.into_backend_error())
            }
        }
    }

    /// Continuously synchronize in short-lived workers.  IDLE itself runs in
    /// a separate disposable worker, so every notification cycle receives a
    /// fresh resource budget and a parser crash cannot terminate the parent.
    pub async fn run(&self, account_id: AccountId, cancellation: CancellationToken) -> Result<()> {
        let mut consecutive_failures = 0_u32;
        while !cancellation.is_cancelled() {
            let sync = tokio::select! {
                _ = cancellation.cancelled() => break,
                result = self.sync_once(account_id) => result,
            };
            match sync {
                Ok(report) => {
                    consecutive_failures = 0;
                    self.engine
                        .store_account_state(
                            account_id,
                            ImapAccountSyncStatus::Waiting,
                            Some(&report.capabilities),
                            None,
                            None,
                            false,
                        )
                        .await?;
                    let wait_timeout = self
                        .engine_config
                        .idle_refresh
                        .saturating_add(self.engine_config.connect_timeout)
                        .saturating_add(self.engine_config.command_timeout.saturating_mul(4));
                    let wait = tokio::select! {
                        _ = cancellation.cancelled() => break,
                        result = self.execute_with_timeout(account_id, WorkerOperation::WaitForChange, wait_timeout) => result,
                    };
                    if let Err(error) = wait {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        self.engine
                            .wait_backoff(
                                account_id,
                                consecutive_failures,
                                &error.into_backend_error(),
                                true,
                                &cancellation,
                            )
                            .await?;
                    }
                }
                Err(error) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    self.engine
                        .wait_backoff(
                            account_id,
                            consecutive_failures,
                            &error,
                            false,
                            &cancellation,
                        )
                        .await?;
                }
            }
        }
        self.engine
            .store_account_state(
                account_id,
                ImapAccountSyncStatus::Stopped,
                None,
                None,
                None,
                false,
            )
            .await
    }

    async fn execute(
        &self,
        account_id: AccountId,
        operation: WorkerOperation,
    ) -> std::result::Result<WorkerResult, WorkerFailure> {
        self.execute_with_timeout(account_id, operation, self.isolation.operation_timeout)
            .await
    }

    async fn execute_with_timeout(
        &self,
        account_id: AccountId,
        operation: WorkerOperation,
        wall_timeout: Duration,
    ) -> std::result::Result<WorkerResult, WorkerFailure> {
        let _connection = if matches!(operation, WorkerOperation::WaitForChange) {
            None
        } else {
            Some(self.backend.read_mail_connection(account_id).await)
        };
        let account = self
            .engine
            .load_imap_account(account_id)
            .await
            .map_err(WorkerFailure::operation)?;
        let settings = account.imap.as_ref().ok_or_else(|| {
            WorkerFailure::operation(BackendError::InvalidInput(
                "IMAP account has no connection settings".into(),
            ))
        })?;
        let reference = account.credential_ref.as_deref().ok_or_else(|| {
            WorkerFailure::operation(BackendError::InvalidInput(
                "IMAP account has no credential reference".into(),
            ))
        })?;
        let credential = timeout(
            self.engine_config.command_timeout,
            self.credentials.resolve_for_imap(reference, settings),
        )
        .await
        .map_err(|_| WorkerFailure::infrastructure("credential lookup timed out"))?;
        let credential = match credential {
            Ok(credential) => credential,
            Err(error) => {
                if matches!(
                    error.code(),
                    ErrorCode::OAuthReconnectRequired | ErrorCode::OAuthUnavailable
                ) {
                    self.record_infrastructure_failure(account_id, &error.to_string())
                        .await
                        .map_err(WorkerFailure::operation)?;
                }
                return Err(WorkerFailure::operation(error));
            }
        };
        self.execute_for_settings(account_id, settings, reference, &credential, operation, wall_timeout).await
    }

    async fn execute_for_settings(
        &self,
        account_id: AccountId,
        settings: &ImapSettings,
        reference: &str,
        credential: &ImapCredential,
        operation: WorkerOperation,
        wall_timeout: Duration,
    ) -> std::result::Result<WorkerResult, WorkerFailure> {
        let worker_path = std::fs::canonicalize(&self.isolation.worker_path).map_err(|error| {
            WorkerFailure::infrastructure(format!(
                "IMAP sync worker is unavailable. Install a complete Lizard Mail build ({error})."
            ))
        })?;
        let mut addresses = timeout(
            self.engine_config.connect_timeout,
            lookup_host((settings.host.as_str(), settings.port)),
        )
        .await
        .map_err(|_| WorkerFailure::infrastructure("IMAP hostname lookup timed out"))?
        .map_err(|error| {
            WorkerFailure::infrastructure(format!("IMAP hostname lookup failed: {error}"))
        })?
        .take(16)
        .collect::<Vec<_>>();
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() {
            return Err(WorkerFailure::infrastructure(
                "IMAP hostname resolved to no addresses",
            ));
        }
        let mut tcp_ports = vec![settings.port, 853];
        tcp_ports.sort_unstable();
        tcp_ports.dedup();
        let mut backend_config = self.backend.inner.config.clone();
        backend_config.profile_dir =
            std::fs::canonicalize(&backend_config.profile_dir).map_err(|error| {
                WorkerFailure::infrastructure(format!(
                    "could not resolve the mail profile directory: {error}"
                ))
            })?;
        let observed_storage = if self
            .backend
            .inner
            .config
            .storage_limits
            .max_profile_bytes
            .is_some()
        {
            // An explicit profile quota requires an exact baseline, but this
            // runs in the already-background synchronization task rather than
            // delaying application startup.
            self.backend
                .storage()
                .usage()
                .await
                .map_err(WorkerFailure::operation)?
        } else {
            self.backend
                .inner
                .storage
                .cached_usage()
                .map_err(WorkerFailure::operation)?
        };
        let request = WorkerRequest {
            protocol: WORKER_PROTOCOL_VERSION,
            backend: backend_config,
            engine: self.engine_config.clone(),
            account_id,
            credential_reference: reference.to_owned(),
            credential: WireCredential::from(credential),
            imap_settings: settings.clone(),
            resolved_addresses: addresses,
            operation,
            limits: WorkerLimits {
                memory_bytes: self.isolation.memory_limit_bytes,
                cpu_seconds: self.isolation.cpu_time_seconds,
                file_size_bytes: self.isolation.file_size_limit_bytes,
                tcp_ports,
            },
            observed_storage,
        };
        let result = self.spawn_worker(&worker_path, request, wall_timeout).await;
        if let (Err(error), ImapCredential::OAuth2 { access_token }) = (&result, credential) {
            if error.oauth_error == Some(ErrorCode::OAuthAccessRejected) {
                self.credentials
                    .invalidate_oauth_access(reference, access_token)
                    .await;
            }
        }
        result
    }

    async fn spawn_worker(
        &self,
        worker_path: &Path,
        request: WorkerRequest,
        wall_timeout: Duration,
    ) -> std::result::Result<WorkerResult, WorkerFailure> {
        #[cfg(windows)]
        let response = {
            let payload = encode_worker_request(&request)?;
            let WorkerRequest {
                backend,
                limits,
                engine,
                resolved_addresses,
                ..
            } = request;
            windows::exchange(
                worker_path,
                windows::LaunchPolicy {
                    purpose: windows::Purpose::Imap,
                    profile: &backend.profile_dir,
                    limits: &limits,
                    addresses: &resolved_addresses,
                    connect_timeout: engine.connect_timeout,
                    mode: "--worker-v1",
                    response_limit: MAX_WORKER_RESPONSE_BYTES,
                },
                payload,
                wall_timeout,
            )
            .await
            .map_err(|error| {
                WorkerFailure::infrastructure(format!("Windows IMAP worker: {error}"))
            })?
        };
        #[cfg(not(windows))]
        let response = spawn_stdio_worker(worker_path, request, wall_timeout).await?;
        let response: WorkerResponse = serde_json::from_slice(&response).map_err(|error| {
            WorkerFailure::infrastructure(format!("invalid IMAP worker response: {error}"))
        })?;
        if response.protocol != WORKER_PROTOCOL_VERSION {
            return Err(WorkerFailure::infrastructure(
                "IMAP worker protocol version mismatch",
            ));
        }
        response.result.map_err(WorkerFailure::operation_wire)
    }

    async fn remote_account_for_message(&self, message_id: MessageId) -> Result<AccountId> {
        let connection = self.backend.inner.connection.lock().await;
        let mut rows = connection
            .query(
                r#"SELECT mi.account_id
                FROM message_instances mi
                JOIN folders f ON f.id = mi.folder_id
                LEFT JOIN imap_mailbox_state ims ON ims.folder_id = f.id
                WHERE mi.message_id = ?1 AND f.kind = 'remote'
                    AND f.remote_name IS NOT NULL
                    AND COALESCE(ims.remote_present, 1) = 1
                    AND COALESCE(ims.selectable, 1) = 1
                ORDER BY mi.account_id, mi.folder_id, mi.imap_uid
                LIMIT 1"#,
                (message_id.to_string(),),
            )
            .await?;
        let row = rows.next().await?.ok_or_else(|| {
            BackendError::InvalidInput("message has no remote account to download from".into())
        })?;
        row.get::<String>(0)?.parse().map_err(|_| {
            BackendError::InvalidInput("database contains an invalid account identifier".into())
        })
    }

    async fn record_infrastructure_failure(
        &self,
        account_id: AccountId,
        detail: &str,
    ) -> Result<()> {
        self.engine
            .store_account_state(
                account_id,
                ImapAccountSyncStatus::Error,
                None,
                Some(&bounded_error(detail)),
                None,
                false,
            )
            .await
    }
}

fn encode_worker_request(
    request: &WorkerRequest,
) -> std::result::Result<Zeroizing<Vec<u8>>, WorkerFailure> {
    let payload = Zeroizing::new(
        serde_json::to_vec(request)
            .map_err(|error| WorkerFailure::operation_detail(error.to_string()))?,
    );
    if payload.len() > MAX_WORKER_REQUEST_BYTES {
        return Err(WorkerFailure::infrastructure(
            "isolated IMAP worker request exceeds its protocol limit",
        ));
    }
    Ok(payload)
}

#[cfg(not(windows))]
async fn spawn_stdio_worker(
    worker_path: &Path,
    request: WorkerRequest,
    wall_timeout: Duration,
) -> std::result::Result<Vec<u8>, WorkerFailure> {
    let worker_current_dir = request.backend.profile_dir.clone();
    let mut payload = encode_worker_request(&request)?;
    drop(request);
    let length = payload.len() as u32;
    let mut child = Command::new(worker_path)
        .arg("--worker-v1")
        .env_clear()
        .env("RUST_BACKTRACE", "0")
        .current_dir(worker_current_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| {
            WorkerFailure::infrastructure(format!("could not start IMAP worker: {error}"))
        })?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| WorkerFailure::infrastructure("IMAP worker stdin was unavailable"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| WorkerFailure::infrastructure("IMAP worker stdout was unavailable"))?;
    let exchange = async {
        stdin.write_all(&length.to_be_bytes()).await?;
        stdin.write_all(payload.as_slice()).await?;
        stdin.shutdown().await?;
        payload.zeroize();

        let mut response_length = [0_u8; 4];
        stdout.read_exact(&mut response_length).await?;
        let response_length = u32::from_be_bytes(response_length) as usize;
        if response_length > MAX_WORKER_RESPONSE_BYTES {
            return Err(std::io::Error::other(
                "IMAP worker response exceeds its protocol limit",
            ));
        }
        let mut response = vec![0_u8; response_length];
        stdout.read_exact(&mut response).await?;
        let status = child.wait().await?;
        if !status.success() {
            return Err(std::io::Error::other(format!(
                "IMAP worker exited unsuccessfully: {status}"
            )));
        }
        Ok::<_, std::io::Error>(response)
    };
    match timeout(wall_timeout, exchange).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(error)) => {
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err(WorkerFailure::infrastructure(format!(
                "isolated IMAP worker protocol failed: {error}"
            )));
        }
        Err(_) => {
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err(WorkerFailure::infrastructure(
                "isolated IMAP worker exceeded its wall-clock limit",
            ));
        }
    }
}

struct WorkerFailure {
    detail: String,
    infrastructure: bool,
    database_error: Option<WireDatabaseError>,
    oauth_error: Option<ErrorCode>,
}

impl WorkerFailure {
    fn infrastructure(detail: impl Into<String>) -> Self {
        Self {
            detail: bounded_error(&detail.into()),
            infrastructure: true,
            database_error: None,
            oauth_error: None,
        }
    }

    fn operation(error: BackendError) -> Self {
        Self::operation_wire(WireWorkerError::from_backend(&error))
    }

    fn operation_detail(detail: impl Into<String>) -> Self {
        Self {
            detail: bounded_error(&detail.into()),
            infrastructure: false,
            database_error: None,
            oauth_error: None,
        }
    }

    fn operation_wire(error: WireWorkerError) -> Self {
        Self {
            detail: bounded_error(&error.detail),
            infrastructure: error.sandbox_setup_failed,
            database_error: error.database_error,
            oauth_error: error.oauth_error,
        }
    }

    fn into_backend_error(self) -> BackendError {
        match self.oauth_error {
            Some(ErrorCode::OAuthAccessRejected) => return BackendError::OAuthAccessRejected,
            Some(ErrorCode::OAuthReconnectRequired) => return BackendError::OAuthReconnectRequired,
            Some(ErrorCode::OAuthUnavailable) => {
                return BackendError::Transport {
                    code: ErrorCode::OAuthUnavailable,
                    message: self.detail,
                }
            }
            _ => {}
        }
        match self.database_error {
            Some(WireDatabaseError::Busy) => {
                BackendError::Database(turso::Error::Busy(self.detail))
            }
            Some(WireDatabaseError::BusySnapshot) => {
                BackendError::Database(turso::Error::BusySnapshot(self.detail))
            }
            Some(WireDatabaseError::Other) => {
                BackendError::Database(turso::Error::Error(self.detail))
            }
            None => BackendError::Imap(self.detail),
        }
    }
}

fn bounded_error(detail: &str) -> String {
    detail
        .chars()
        .take(MAX_WORKER_ERROR_CHARS)
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

#[derive(Serialize, Deserialize)]
struct WorkerRequest {
    protocol: u32,
    backend: BackendConfig,
    engine: ImapAccountEngineConfig,
    account_id: AccountId,
    credential_reference: String,
    credential: WireCredential,
    imap_settings: ImapSettings,
    resolved_addresses: Vec<SocketAddr>,
    operation: WorkerOperation,
    limits: WorkerLimits,
    observed_storage: StorageUsage,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WorkerLimits {
    pub(crate) memory_bytes: u64,
    pub(crate) cpu_seconds: u64,
    pub(crate) file_size_bytes: u64,
    pub(crate) tcp_ports: Vec<u16>,
}

#[derive(Serialize, Deserialize)]
enum WorkerOperation {
    CheckConnection,
    SyncOnce,
    InitialImport(InitialImportStep),
    FetchMessageContent {
        message_id: MessageId,
    },
    CreateMailbox {
        remote_name: String,
    },
    RenameMailbox {
        folder_id: FolderId,
        new_remote_name: String,
    },
    DeleteMailbox {
        folder_id: FolderId,
        disposition: Option<FolderDeleteDisposition>,
    },
    SetMailboxSubscription {
        folder_id: FolderId,
        subscribed: bool,
    },
    WaitForChange,
}

#[derive(Serialize, Deserialize)]
enum WorkerResult {
    Sync(ImapAccountSyncReport),
    InitialImport(InitialImportReport),
    Content(MessageContentStatus),
    Folder(Folder),
    Done,
    Waited,
}

#[derive(Serialize, Deserialize)]
struct WorkerResponse {
    protocol: u32,
    result: std::result::Result<WorkerResult, WireWorkerError>,
}

#[derive(Serialize, Deserialize)]
struct WireWorkerError {
    detail: String,
    database_error: Option<WireDatabaseError>,
    #[serde(default)]
    oauth_error: Option<ErrorCode>,
    #[serde(default)]
    sandbox_setup_failed: bool,
}

impl WireWorkerError {
    fn from_backend(error: &BackendError) -> Self {
        let (detail, database_error) = match error {
            BackendError::Database(source) => (
                source.to_string(),
                Some(match source {
                    turso::Error::Busy(_) => WireDatabaseError::Busy,
                    turso::Error::BusySnapshot(_) => WireDatabaseError::BusySnapshot,
                    _ => WireDatabaseError::Other,
                }),
            ),
            _ => (error.to_string(), None),
        };
        Self {
            detail: bounded_error(&detail),
            database_error,
            oauth_error: match error.code() {
                code @ (ErrorCode::OAuthAccessRejected
                | ErrorCode::OAuthReconnectRequired
                | ErrorCode::OAuthUnavailable) => Some(code),
                _ => None,
            },
            sandbox_setup_failed: false,
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
enum WireDatabaseError {
    Busy,
    BusySnapshot,
    Other,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
enum WireCredentialKind {
    Password,
    OAuth2,
}

#[derive(Serialize, Deserialize)]
struct WireCredential {
    kind: WireCredentialKind,
    secret: String,
}

impl From<&ImapCredential> for WireCredential {
    fn from(credential: &ImapCredential) -> Self {
        match credential {
            ImapCredential::Password(secret) => Self {
                kind: WireCredentialKind::Password,
                secret: secret.expose().to_owned(),
            },
            ImapCredential::OAuth2 { access_token } => Self {
                kind: WireCredentialKind::OAuth2,
                secret: access_token.expose().to_owned(),
            },
        }
    }
}

impl Drop for WireCredential {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

struct WorkerCredentialProvider {
    reference: String,
    settings: ImapSettings,
    kind: WireCredentialKind,
    secret: Zeroizing<String>,
}

impl CredentialProvider for WorkerCredentialProvider {
    fn resolve<'a>(&'a self, reference: &'a str) -> BoxFuture<'a, Result<ImapCredential>> {
        Box::pin(async move {
            if reference != self.reference {
                return Err(BackendError::CredentialStore(
                    "isolated worker was asked for an unexpected credential".into(),
                ));
            }
            Ok(match self.kind {
                WireCredentialKind::Password => {
                    ImapCredential::Password(SecretValue::new(self.secret.to_string()))
                }
                WireCredentialKind::OAuth2 => ImapCredential::OAuth2 {
                    access_token: SecretValue::new(self.secret.to_string()),
                },
            })
        })
    }

    fn resolve_for_imap<'a>(
        &'a self,
        reference: &'a str,
        settings: &'a ImapSettings,
    ) -> BoxFuture<'a, Result<ImapCredential>> {
        Box::pin(async move {
            if settings != &self.settings {
                return Err(BackendError::Conflict(
                    "IMAP account settings changed while the isolated worker was starting".into(),
                ));
            }
            self.resolve(reference).await
        })
    }
}

pub(crate) fn run_worker_process() -> std::result::Result<(), String> {
    let mut arguments = std::env::args_os();
    let _program = arguments.next();
    let mode = arguments.next();
    if mode.as_deref() == Some(std::ffi::OsStr::new(crate::jmap::WORKER_MODE)) {
        return crate::jmap::run_worker_process(arguments.next());
    }
    if mode.as_deref() == Some(std::ffi::OsStr::new("--sandbox-self-test")) {
        let profile = arguments
            .next()
            .ok_or("sandbox self-test requires a profile directory")?;
        return sandbox_self_test(Path::new(&profile));
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if mode.as_deref() == Some(std::ffi::OsStr::new("--seccomp-x32-self-test")) {
        return seccomp_x32_self_test();
    }
    #[cfg(windows)]
    if mode.as_deref() == Some(std::ffi::OsStr::new("--windows-sandbox-probe")) {
        return windows::probe(arguments.next(), windows::Purpose::Imap);
    }
    if mode.as_deref() != Some(std::ffi::OsStr::new("--worker-v1")) {
        return Err("this executable is an internal isolated worker".into());
    }
    #[cfg(windows)]
    let broker_handle = {
        windows::verify(None, windows::Purpose::Imap)?;
        windows::broker_handle(arguments.next())?
    };
    let mut length = [0_u8; 4];
    std::io::stdin()
        .read_exact(&mut length)
        .map_err(|error| format!("reading request length: {error}"))?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_WORKER_REQUEST_BYTES {
        return Err("worker request exceeds its protocol limit".into());
    }
    let mut payload = vec![0_u8; length];
    std::io::stdin()
        .read_exact(&mut payload)
        .map_err(|error| format!("reading request: {error}"))?;
    let request: WorkerRequest = serde_json::from_slice(&payload)
        .map_err(|error| format!("parsing worker request: {error}"))?;
    payload.zeroize();
    if request.protocol != WORKER_PROTOCOL_VERSION {
        return Err("worker protocol version mismatch".into());
    }
    validate_worker_request(&request)?;

    // The tokio IO driver initializes an internal AF_UNIX socket pair for its
    // signal state. The sandbox denies socketpair, so build the runtime before
    // entering it; the sandbox still covers the thread that runs the request
    // and every thread created afterwards.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("creating worker runtime: {error}"))?;
    let result = match install_worker_sandbox(&request) {
        Ok(()) => runtime
            .block_on(async {
                #[cfg(windows)]
                let broker = windows::open_broker(broker_handle).await.map_err(|error| {
                    BackendError::Imap(format!("open inherited IMAP TCP broker: {error}"))
                })?;
                run_worker_request(
                    request,
                    #[cfg(windows)]
                    broker,
                )
                .await
            })
            .map_err(|error| WireWorkerError::from_backend(&error)),
        Err(error) => Err(WireWorkerError {
            detail: bounded_error(&format!("Could not isolate the IMAP worker: {error}")),
            database_error: None,
            oauth_error: None,
            sandbox_setup_failed: true,
        }),
    };
    let response = WorkerResponse {
        protocol: WORKER_PROTOCOL_VERSION,
        result,
    };
    let bytes = serde_json::to_vec(&response)
        .map_err(|error| format!("serializing worker response: {error}"))?;
    if bytes.len() > MAX_WORKER_RESPONSE_BYTES {
        return Err("worker response exceeds its protocol limit".into());
    }
    let length = u32::try_from(bytes.len()).map_err(|_| "worker response length overflow")?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&length.to_be_bytes())
        .and_then(|()| stdout.write_all(&bytes))
        .and_then(|()| stdout.flush())
        .map_err(|error| format!("writing worker response: {error}"))
}

#[cfg(target_os = "linux")]
fn sandbox_self_test(profile: &Path) -> std::result::Result<(), String> {
    #[derive(Serialize)]
    struct Evidence {
        profile_write_allowed: bool,
        credential_read_denied: bool,
        unrelated_profile_write_denied: bool,
        outside_read_denied: bool,
        outside_write_denied: bool,
        execute_denied: bool,
        udp_socket_denied: bool,
        unlisted_tcp_port_denied: bool,
    }

    std::fs::create_dir_all(profile)
        .map_err(|error| format!("creating self-test profile: {error}"))?;
    std::fs::create_dir_all(profile.join("blobs"))
        .map_err(|error| format!("creating self-test blob directory: {error}"))?;
    std::fs::create_dir_all(profile.join("downloads"))
        .map_err(|error| format!("creating self-test download directory: {error}"))?;
    std::fs::create_dir_all(profile.join("credentials"))
        .map_err(|error| format!("creating self-test credential directory: {error}"))?;
    std::fs::write(profile.join("mail.db"), b"db")
        .map_err(|error| format!("creating self-test database: {error}"))?;
    std::fs::write(profile.join("mail.db-wal"), b"wal")
        .map_err(|error| format!("creating self-test database WAL: {error}"))?;
    std::fs::write(profile.join("mail.db-tshm"), b"tshm")
        .map_err(|error| format!("creating self-test WAL coordination file: {error}"))?;
    std::fs::write(profile.join("credentials/secret"), b"not for the worker")
        .map_err(|error| format!("creating self-test credential: {error}"))?;
    let limits = WorkerLimits {
        memory_bytes: 512 * 1024 * 1024,
        cpu_seconds: 30,
        file_size_bytes: 64 * 1024 * 1024,
        tcp_ports: vec![9],
    };
    set_worker_limits(&limits)?;
    enter_landlock(profile, &limits.tcp_ports)?;
    enter_seccomp()?;

    let inside = profile.join("blobs/sandbox-self-test.tmp");
    let profile_write_allowed = std::fs::write(&inside, b"bounded worker").is_ok();
    let _ = std::fs::remove_file(&inside);
    let credential_read_denied = std::fs::read(profile.join("credentials/secret")).is_err();
    let unrelated_profile_write_denied =
        std::fs::write(profile.join("sandbox-escape.tmp"), b"no").is_err();
    let outside_read_denied = std::fs::read("/etc/passwd").is_err();
    let outside_write_denied = std::fs::write("/tmp/lizard-worker-escape", b"no").is_err();
    let execute_denied = std::process::Command::new("/bin/true").status().is_err();
    let udp_socket_denied = std::net::UdpSocket::bind("127.0.0.1:0").is_err();
    let unlisted_tcp_port_denied = std::net::TcpStream::connect("127.0.0.1:10").is_err();
    let evidence = Evidence {
        profile_write_allowed,
        credential_read_denied,
        unrelated_profile_write_denied,
        outside_read_denied,
        outside_write_denied,
        execute_denied,
        udp_socket_denied,
        unlisted_tcp_port_denied,
    };
    if !profile_write_allowed
        || !credential_read_denied
        || !unrelated_profile_write_denied
        || !outside_read_denied
        || !outside_write_denied
        || !execute_denied
        || !udp_socket_denied
        || !unlisted_tcp_port_denied
    {
        return Err(format!(
            "sandbox self-test failed: {}",
            serde_json::to_string(&evidence).map_err(|error| error.to_string())?
        ));
    }
    println!(
        "{}",
        serde_json::to_string(&evidence).map_err(|error| error.to_string())?
    );
    Ok(())
}

#[cfg(target_os = "macos")]
fn sandbox_self_test(profile: &Path) -> std::result::Result<(), String> {
    macos::self_test(profile)
}

#[cfg(windows)]
fn sandbox_self_test(profile: &Path) -> std::result::Result<(), String> {
    windows::self_test(profile, windows::Purpose::Imap)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn sandbox_self_test(_profile: &Path) -> std::result::Result<(), String> {
    Err("isolated IMAP sandbox self-test is unavailable on this platform".into())
}

fn validate_worker_request(request: &WorkerRequest) -> std::result::Result<(), String> {
    if request.resolved_addresses.is_empty() || request.resolved_addresses.len() > 16 {
        return Err("worker received an invalid resolved-address count".into());
    }
    let account = request
        .resolved_addresses
        .first()
        .ok_or("worker received no resolved address")?;
    if request
        .resolved_addresses
        .iter()
        .any(|address| address.port() != account.port())
        || account.port() != request.imap_settings.port
        || !request.limits.tcp_ports.contains(&account.port())
    {
        return Err("worker received an address outside its TCP-port policy".into());
    }
    if request.backend.dkim_dns != DkimDnsResolver::Quad9Tls {
        return Err("worker requires the encrypted TCP DKIM resolver".into());
    }
    Ok(())
}

async fn run_worker_request(
    mut request: WorkerRequest,
    #[cfg(windows)] broker: windows::ConnectionBroker,
) -> Result<WorkerResult> {
    let credential = Arc::new(WorkerCredentialProvider {
        reference: request.credential_reference.clone(),
        settings: request.imap_settings.clone(),
        kind: request.credential.kind,
        secret: Zeroizing::new(std::mem::take(&mut request.credential.secret)),
    });
    #[cfg(not(windows))]
    let backend = Backend::open_sync_worker(request.backend, request.observed_storage).await?;
    #[cfg(windows)]
    let backend = Backend::open_windows_imap_worker(
        request.backend,
        request.observed_storage,
        broker.clone(),
    )
    .await?;
    if !matches!(request.operation, WorkerOperation::CheckConnection) {
        let account = backend.accounts().get(request.account_id).await?;
        let current = account.imap.as_ref().ok_or_else(|| {
            BackendError::InvalidInput("isolated worker account is no longer IMAP".into())
        })?;
        if current != &request.imap_settings {
            return Err(BackendError::Conflict(
                "IMAP account settings changed while the isolated worker was starting".into(),
            ));
        }
    }
    let engine = ImapAccountEngine::new(backend, credential, request.engine)?
        .with_resolved_addresses(request.resolved_addresses)?;
    #[cfg(windows)]
    let engine = engine.with_windows_broker(broker);
    match request.operation {
        WorkerOperation::CheckConnection => engine
            .check_connection(&request.imap_settings, &request.credential_reference)
            .await
            .map(|()| WorkerResult::Done),
        WorkerOperation::SyncOnce => engine
            .sync_once(request.account_id)
            .await
            .map(WorkerResult::Sync),
        WorkerOperation::InitialImport(step) => engine
            .initial_import(request.account_id, step)
            .await
            .map(WorkerResult::InitialImport),
        WorkerOperation::FetchMessageContent { message_id } => engine
            .fetch_message_content(message_id)
            .await
            .map(WorkerResult::Content),
        WorkerOperation::CreateMailbox { remote_name } => engine
            .create_mailbox(request.account_id, remote_name)
            .await
            .map(WorkerResult::Folder),
        WorkerOperation::RenameMailbox {
            folder_id,
            new_remote_name,
        } => engine
            .rename_mailbox(request.account_id, folder_id, new_remote_name)
            .await
            .map(WorkerResult::Folder),
        WorkerOperation::DeleteMailbox {
            folder_id,
            disposition,
        } => match disposition {
            Some(disposition) => engine
                .delete_mailbox_with_disposition(request.account_id, folder_id, disposition)
                .await,
            None => engine.delete_mailbox(request.account_id, folder_id).await,
        }
        .map(|()| WorkerResult::Done),
        WorkerOperation::SetMailboxSubscription {
            folder_id,
            subscribed,
        } => engine
            .set_mailbox_subscription(request.account_id, folder_id, subscribed)
            .await
            .map(|()| WorkerResult::Done),
        WorkerOperation::WaitForChange => engine
            .wait_for_change(request.account_id, &CancellationToken::new())
            .await
            .map(|()| WorkerResult::Waited),
    }
}

#[cfg(target_os = "linux")]
fn install_worker_sandbox(request: &WorkerRequest) -> std::result::Result<(), String> {
    set_worker_limits(&request.limits)?;
    enter_landlock(&request.backend.profile_dir, &request.limits.tcp_ports)?;
    enter_seccomp()?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn install_worker_sandbox(request: &WorkerRequest) -> std::result::Result<(), String> {
    macos::install(&request.backend.profile_dir, &request.limits)
}

#[cfg(windows)]
fn install_worker_sandbox(request: &WorkerRequest) -> std::result::Result<(), String> {
    windows::verify(Some(&request.backend.profile_dir), windows::Purpose::Imap)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn install_worker_sandbox(_request: &WorkerRequest) -> std::result::Result<(), String> {
    Err("isolated IMAP synchronization has no fail-closed sandbox on this platform".into())
}

#[cfg(target_os = "linux")]
pub(crate) fn set_worker_limits(limits: &WorkerLimits) -> std::result::Result<(), String> {
    // libc uses c_uint here on glibc and c_int on musl. Keeping the resource
    // expression in this macro lets Rust infer the correct target type.
    macro_rules! set {
        ($resource:expr, $current:expr, $maximum:expr) => {{
            let value = libc::rlimit {
                rlim_cur: $current,
                rlim_max: $maximum,
            };
            // SAFETY: setrlimit only reads the initialized rlimit structure.
            if unsafe { libc::setrlimit($resource, &value) } != 0 {
                return Err(format!(
                    "could not set worker resource limit: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }};
    }
    set!(libc::RLIMIT_AS, limits.memory_bytes, limits.memory_bytes);
    set!(
        libc::RLIMIT_CPU,
        limits.cpu_seconds,
        limits.cpu_seconds.saturating_add(1)
    );
    set!(
        libc::RLIMIT_FSIZE,
        limits.file_size_bytes,
        limits.file_size_bytes
    );
    set!(libc::RLIMIT_CORE, 0, 0);
    set!(libc::RLIMIT_NOFILE, 128, 128);
    // SAFETY: PR_SET_DUMPABLE takes an integer flag and does not dereference pointers.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(format!(
            "could not disable worker ptrace access: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn enter_landlock(profile: &Path, tcp_ports: &[u16]) -> std::result::Result<(), String> {
    let writable_data_paths = [profile.join("blobs"), profile.join("downloads")];
    enter_landlock_with_data_paths(profile, tcp_ports, &writable_data_paths, &[])
}

#[cfg(target_os = "linux")]
pub(crate) fn enter_landlock_with_data_paths(
    profile: &Path,
    tcp_ports: &[u16],
    writable_data_paths: &[PathBuf],
    directory_only_paths: &[PathBuf],
) -> std::result::Result<(), String> {
    use landlock::{
        Access, AccessFs, AccessNet, NetPort, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus, Scope, ABI,
    };
    let abi = ABI::V6;
    let data_access = AccessFs::from_all(abi)
        & !AccessFs::Execute
        & !AccessFs::MakeSock
        & !AccessFs::MakeChar
        & !AccessFs::MakeBlock
        & !AccessFs::MakeFifo
        & !AccessFs::MakeSym
        & !AccessFs::IoctlDev;
    let database_access = AccessFs::from_file(abi) & !AccessFs::Execute & !AccessFs::IoctlDev;
    let read_access = AccessFs::from_read(abi) & !AccessFs::Execute;
    let ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .and_then(|ruleset| ruleset.handle_access(AccessNet::ConnectTcp))
        .and_then(|ruleset| ruleset.scope(Scope::AbstractUnixSocket))
        .and_then(|ruleset| ruleset.scope(Scope::Signal))
        .map_err(|error| format!("could not configure Landlock: {error}"))?;
    let mut created = ruleset
        .create()
        .map_err(|error| format!("could not create Landlock ruleset: {error}"))?
        .add_rule(PathBeneath::new(
            PathFd::new(profile)
                .map_err(|error| format!("could not open worker profile for Landlock: {error}"))?,
            AccessFs::ReadDir,
        ))
        .map_err(|error| format!("could not allow worker profile listing: {error}"))?;
    for path in [
        profile.join("mail.db"),
        profile.join("mail.db-wal"),
        // Turso's multi-process WAL coordination file; the supervisor creates
        // it when it opens the profile and the worker must map it too.
        profile.join("mail.db-tshm"),
    ] {
        created = created
            .add_rule(PathBeneath::new(
                PathFd::new(&path).map_err(|error| {
                    format!(
                        "could not open worker database path {}: {error}",
                        path.display()
                    )
                })?,
                database_access,
            ))
            .map_err(|error| {
                format!(
                    "could not allow worker database path {}: {error}",
                    path.display()
                )
            })?;
    }
    for path in writable_data_paths {
        created = created
            .add_rule(PathBeneath::new(
                PathFd::new(path).map_err(|error| {
                    format!(
                        "could not open worker data path {}: {error}",
                        path.display()
                    )
                })?,
                data_access,
            ))
            .map_err(|error| {
                format!(
                    "could not allow worker data path {}: {error}",
                    path.display()
                )
            })?;
    }
    for path in directory_only_paths {
        created = created
            .add_rule(PathBeneath::new(
                PathFd::new(path).map_err(|error| {
                    format!(
                        "could not open worker directory-only path {}: {error}",
                        path.display()
                    )
                })?,
                AccessFs::ReadDir,
            ))
            .map_err(|error| {
                format!(
                    "could not allow worker directory-only path {}: {error}",
                    path.display()
                )
            })?;
    }
    // Landlock treats granting directory-only rights to a file as a partial
    // compatibility result.  Keep file rules to ReadFile so a fully capable
    // host is not mistaken for one that only partially enforced the policy.
    for path in [
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/resolv.conf",
        "/proc/meminfo",
        "/proc/cpuinfo",
        "/dev/urandom",
    ] {
        if Path::new(path).exists() {
            created = created
                .add_rule(PathBeneath::new(
                    PathFd::new(path).map_err(|error| {
                        format!("could not open Landlock read path {path}: {error}")
                    })?,
                    AccessFs::ReadFile,
                ))
                .map_err(|error| format!("could not allow Landlock read path {path}: {error}"))?;
        }
    }
    for path in [
        "/usr/share/zoneinfo",
        "/proc/self",
        "/sys/devices/system/cpu",
    ] {
        if Path::new(path).exists() {
            created = created
                .add_rule(PathBeneath::new(
                    PathFd::new(path).map_err(|error| {
                        format!("could not open Landlock read tree {path}: {error}")
                    })?,
                    read_access,
                ))
                .map_err(|error| format!("could not allow Landlock read tree {path}: {error}"))?;
        }
    }
    let mut ports = tcp_ports.to_vec();
    ports.sort_unstable();
    ports.dedup();
    for port in ports {
        created = created
            .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
            .map_err(|error| format!("could not allow worker TCP port {port}: {error}"))?;
    }
    let status = created
        .restrict_self()
        .map_err(|error| format!("could not enter Landlock sandbox: {error}"))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(format!(
            "Landlock sandbox was not fully enforced: {status:?}"
        ));
    }
    Ok(())
}

/// A deliberately small unsafe OS adapter.  Landlock owns path and TCP-port
/// policy; this filter removes socket families/types Landlock cannot govern
/// and process-introspection or namespace escape syscalls.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn enter_seccomp() -> std::result::Result<(), String> {
    // SAFETY: the BPF program is an initialized local array consumed
    // synchronously by prctl. Jump offsets are covered by the sandbox test.
    unsafe {
        const LD: u16 = 0x20;
        const JEQ: u16 = 0x15;
        const JSET: u16 = 0x45;
        const RET: u16 = 0x06;
        const AND: u16 = 0x54;
        const ALLOW: u32 = 0x7fff0000;
        const KILL: u32 = 0x80000000;
        const ERRNO: u32 = 0x00050000;
        let stmt = |code, k| libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        };
        let jump = |k, jt, jf| libc::sock_filter {
            code: JEQ,
            jt,
            jf,
            k,
        };
        let jump_set = |k, jt, jf| libc::sock_filter {
            code: JSET,
            jt,
            jf,
            k,
        };
        let mut code = vec![
            stmt(LD, 4),
            jump(0xc000003e, 1, 0),
            stmt(RET, KILL),
            stmt(LD, 0),
            // AUDIT_ARCH_X86_64 is shared by the native and x32 ABIs.  Exact
            // native syscall-number checks are bypassable unless the x32 bit
            // is rejected before the denylist is evaluated.
            jump_set(X32_SYSCALL_BIT, 0, 1),
            stmt(RET, KILL),
        ];
        // A timed-out worker must not leave a forked descendant holding the
        // credential or protocol pipes. clone3 cannot be safely inspected by
        // classic BPF because its flags live behind a pointer, so make libc
        // fall back to clone. clone is allowed only for real threads, which
        // are killed with the worker's process-wide SIGKILL.
        code.push(jump(libc::SYS_clone3 as u32, 0, 1));
        code.push(stmt(RET, ERRNO | libc::ENOSYS as u32));
        code.push(jump(libc::SYS_clone as u32, 0, 4));
        code.push(stmt(LD, 16));
        code.push(jump_set(libc::CLONE_THREAD as u32, 1, 0));
        code.push(stmt(RET, ERRNO | libc::EPERM as u32));
        code.push(stmt(RET, ALLOW));
        for syscall in [
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_fork,
            libc::SYS_vfork,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_kcmp,
            libc::SYS_bpf,
            libc::SYS_userfaultfd,
            libc::SYS_perf_event_open,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_setns,
            libc::SYS_unshare,
            libc::SYS_socketpair,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_chmod,
            libc::SYS_fchmod,
            libc::SYS_fchmodat,
            libc::SYS_fchmodat2,
            libc::SYS_chown,
            libc::SYS_fchown,
            libc::SYS_lchown,
            libc::SYS_fchownat,
            libc::SYS_setxattr,
            libc::SYS_lsetxattr,
            libc::SYS_fsetxattr,
            libc::SYS_removexattr,
            libc::SYS_lremovexattr,
            libc::SYS_fremovexattr,
        ] {
            code.push(jump(syscall as u32, 0, 1));
            code.push(stmt(RET, ERRNO | libc::EPERM as u32));
        }
        // socket(domain, type, protocol): only TCP-capable INET stream
        // sockets survive; UDP, raw, packet and Unix sockets are rejected.
        code.push(jump(libc::SYS_socket as u32, 0, 8));
        code.push(stmt(LD, 16));
        code.push(jump(libc::AF_INET as u32, 2, 0));
        code.push(jump(libc::AF_INET6 as u32, 1, 0));
        code.push(stmt(RET, ERRNO | libc::EPERM as u32));
        code.push(stmt(LD, 24));
        code.push(stmt(
            AND,
            !((libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u32),
        ));
        code.push(jump(libc::SOCK_STREAM as u32, 1, 0));
        code.push(stmt(RET, ERRNO | libc::EPERM as u32));
        code.push(stmt(RET, ALLOW));
        code.push(stmt(RET, ALLOW));
        let program = libc::sock_fprog {
            len: u16::try_from(code.len()).map_err(|_| "seccomp program is too large")?,
            filter: code.as_mut_ptr(),
        };
        if libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) != 0 {
            return Err(format!(
                "could not enter seccomp sandbox: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn seccomp_x32_self_test() -> std::result::Result<(), String> {
    // SAFETY: PR_SET_NO_NEW_PRIVS takes an integer flag and is required before
    // an unprivileged process may install a seccomp filter directly.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(format!(
            "could not enable no-new-privileges for x32 self-test: {}",
            std::io::Error::last_os_error()
        ));
    }
    enter_seccomp()?;
    // The filter must kill the process while evaluating this number, even on
    // kernels where the x32 ABI itself is disabled and would return ENOSYS.
    // SAFETY: this deliberately issues a no-argument getpid-shaped syscall in
    // a disposable regression-test process.
    unsafe {
        libc::syscall((libc::SYS_getpid as u32 | X32_SYSCALL_BIT) as libc::c_long);
    }
    Err("seccomp accepted an x32-numbered syscall".into())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn seccomp_process_self_test() -> std::result::Result<(), String> {
    // SAFETY: PR_SET_NO_NEW_PRIVS takes an integer flag and is required before
    // an unprivileged process may install a seccomp filter directly.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(format!(
            "could not enable no-new-privileges for process self-test: {}",
            std::io::Error::last_os_error()
        ));
    }
    enter_seccomp()?;
    // SAFETY: fork takes no pointer arguments. The filter must reject it, so
    // the child branch is only defensive evidence for a broken policy.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // SAFETY: _exit terminates the unexpected disposable child without
        // running inherited Rust destructors.
        unsafe { libc::_exit(125) };
    }
    if pid > 0 {
        let mut status = 0;
        // SAFETY: pid is the unexpected direct child returned by fork.
        unsafe { libc::waitpid(pid, &mut status, 0) };
        return Err("seccomp unexpectedly allowed worker process creation".into());
    }
    let fork_error = std::io::Error::last_os_error();
    if fork_error.raw_os_error() != Some(libc::EPERM) {
        return Err(format!("fork failed for the wrong reason: {fork_error}"));
    }
    let value = std::thread::Builder::new()
        .name("seccomp-thread-self-test".into())
        .spawn(|| 7_u8)
        .map_err(|error| format!("seccomp blocked an ordinary worker thread: {error}"))?
        .join()
        .map_err(|_| "seccomp self-test thread panicked".to_owned())?;
    if value != 7 {
        return Err("seccomp self-test thread returned the wrong value".into());
    }
    Ok(())
}

#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
pub(crate) fn enter_seccomp() -> std::result::Result<(), String> {
    Err("isolated IMAP seccomp is not implemented for this architecture".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_and_worker_frames_are_bounded() {
        assert_eq!(
            bounded_error(&"x".repeat(MAX_WORKER_ERROR_CHARS + 10)).len(),
            MAX_WORKER_ERROR_CHARS
        );
        assert!(ImapSyncIsolationConfig::default().memory_limit_bytes >= 256 * 1024 * 1024);
        assert_eq!(
            bounded_error("server\r\nstatus\x1b[31m"),
            "server  status [31m"
        );
    }

    #[test]
    fn worker_protocol_preserves_database_busy_classification() {
        for original in [
            BackendError::Database(turso::Error::Busy("database is locked".into())),
            BackendError::Database(turso::Error::BusySnapshot("snapshot is stale".into())),
        ] {
            let encoded = serde_json::to_vec(&WireWorkerError::from_backend(&original)).unwrap();
            let decoded: WireWorkerError = serde_json::from_slice(&encoded).unwrap();
            let restored = WorkerFailure::operation_wire(decoded).into_backend_error();
            assert!(restored.is_database_busy());
            assert!(!restored.to_string().contains("IMAP protocol error"));
        }
    }
}
