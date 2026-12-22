//! Shared disposable DAV process boundary for calendars and address books.
//!
//! The supervisor resolves the explicitly configured HTTPS origin and one
//! credential, then launches a fresh worker for each operation. The worker is
//! allowed to mutate the shared Turso database, but it cannot read the
//! credential tree, blobs, search index, unrelated profile paths, or the
//! surrounding filesystem. Linux and macOS restrict outbound TCP to the
//! configured port. Windows uses a dedicated LPAC and supervisor TCP relay.
//! Connections use only the addresses resolved by the supervisor.

use crate::{
    caldav::validated_endpoint, Backend, BackendConfig, BackendError, CalDavCredentialProvider,
    CalDavEngine, CalDavEngineConfig, CalendarAccountId, CalendarDiscoveryReport, CalendarEvent,
    CalendarEventDraft, CalendarEventId, CalendarId, CalendarSyncReport, ImapCredential, Result,
    SecretValue, StorageUsage,
};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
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
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

#[cfg(windows)]
use crate::imap_worker::windows::{self, Purpose};

const WORKER_PROTOCOL_VERSION: u32 = 1;
const MAX_WORKER_REQUEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_WORKER_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_WORKER_ERROR_CHARS: usize = 4 * 1024;
const MAX_RESOLVED_ADDRESSES: usize = 16;

#[derive(Clone, Debug)]
pub struct CalDavIsolationConfig {
    /// Absolute path to the separately installed worker executable.
    pub worker_path: PathBuf,
    /// Hard virtual-address-space ceiling for each disposable worker.
    pub memory_limit_bytes: u64,
    /// Hard CPU-time ceiling for each disposable worker.
    pub cpu_time_seconds: u64,
    /// Maximum size of any database/WAL file the worker may grow.
    pub file_size_limit_bytes: u64,
    /// Wall-clock ceiling for a complete calendar operation.
    pub operation_timeout: Duration,
    /// Wall-clock ceiling for supervisor-side hostname resolution.
    pub dns_timeout: Duration,
}

impl Default for CalDavIsolationConfig {
    fn default() -> Self {
        Self {
            worker_path: default_worker_path(),
            memory_limit_bytes: 1024 * 1024 * 1024,
            cpu_time_seconds: 5 * 60,
            file_size_limit_bytes: 64 * 1024 * 1024 * 1024,
            operation_timeout: Duration::from_secs(15 * 60),
            dns_timeout: Duration::from_secs(30),
        }
    }
}

fn default_worker_path() -> PathBuf {
    let name = if cfg!(windows) {
        "lizard-mail-caldav-worker.exe"
    } else {
        "lizard-mail-caldav-worker"
    };
    crate::worker_path::discover(name)
}

#[derive(Clone)]
pub struct IsolatedCalDavEngine {
    backend: Backend,
    credentials: Arc<dyn CalDavCredentialProvider>,
    engine_config: CalDavEngineConfig,
    isolation: CalDavIsolationConfig,
}

impl IsolatedCalDavEngine {
    /// Synchronize the selected CardDAV account with explicit worker and TLS settings.
    pub async fn sync_address_books(&self, id: crate::CardDavId) -> Result<()> {
        let _guard = self.backend.inner.carddav_gate.lock().await;
        self.carddav(id, None).await
    }

    pub(crate) async fn carddav(
        &self,
        id: uuid::Uuid,
        change: Option<crate::CardDavChange>,
    ) -> Result<()> {
        let op = WorkerOperation::CardDav {
            change: change.clone(),
        };
        let account = CalendarAccountId::from_uuid(id);
        let result = if change.is_some() {
            self.execute_mutation(account, op).await?
        } else {
            self.execute_read(account, op).await?
        };
        let WorkerResult::AddressBooks { changed } = result else {
            return Err(wrong_result());
        };
        if changed {
            self.backend.schedule_heuristic_reevaluation();
        }
        Ok(())
    }

    pub fn new(
        backend: Backend,
        credentials: Arc<dyn CalDavCredentialProvider>,
        engine_config: CalDavEngineConfig,
        mut isolation: CalDavIsolationConfig,
    ) -> Result<Self> {
        if isolation.memory_limit_bytes < 256 * 1024 * 1024
            || isolation.cpu_time_seconds == 0
            || isolation.file_size_limit_bytes < 64 * 1024 * 1024
            || isolation.operation_timeout.is_zero()
            || isolation.dns_timeout.is_zero()
        {
            return Err(BackendError::InvalidInput(
                "isolated CalDAV worker limits are too small or zero".into(),
            ));
        }
        // Validate all resource and trust-root configuration in the parent
        // before any secret is serialized for a child.
        let _ = CalDavEngine::new(
            backend.clone(),
            Arc::clone(&credentials),
            engine_config.clone(),
        )?;
        isolation.worker_path = std::fs::canonicalize(&isolation.worker_path)
            .map_err(|source| crate::error::io_error(isolation.worker_path.clone(), source))?;
        if !isolation.worker_path.is_absolute() {
            return Err(BackendError::InvalidInput(
                "isolated CalDAV worker path must be absolute".into(),
            ));
        }
        Ok(Self {
            backend,
            credentials,
            engine_config,
            isolation,
        })
    }

    pub async fn discover(&self, account_id: CalendarAccountId) -> Result<CalendarDiscoveryReport> {
        let before = self
            .backend
            .calendars()
            .list(Some(account_id))
            .await?
            .into_iter()
            .map(|calendar| calendar.id)
            .collect::<HashSet<_>>();
        let result = self
            .execute_read(account_id, WorkerOperation::Discover)
            .await?;
        if !matches!(result, WorkerResult::Done) {
            return Err(wrong_result());
        }
        let account = self.backend.calendar_accounts().get(account_id).await?;
        let calendars = self.backend.calendars().list(Some(account_id)).await?;
        if calendars.len() > self.engine_config.max_resources_per_response
            || calendars
                .iter()
                .any(|calendar| calendar.account_id != account_id)
        {
            return Err(BackendError::CalDav(
                "isolated CalDAV worker produced an invalid discovery projection".into(),
            ));
        }
        let after = calendars
            .iter()
            .map(|calendar| calendar.id)
            .collect::<HashSet<_>>();
        let mut removed_calendar_ids = before.difference(&after).copied().collect::<Vec<_>>();
        removed_calendar_ids.sort_unstable();
        Ok(CalendarDiscoveryReport {
            account,
            calendars,
            removed_calendar_ids,
        })
    }

    pub async fn sync_calendar(&self, calendar_id: CalendarId) -> Result<CalendarSyncReport> {
        let account_id = self.account_for_calendar(calendar_id).await?;
        match self
            .execute_read(account_id, WorkerOperation::SyncCalendar { calendar_id })
            .await?
        {
            WorkerResult::Sync(report)
                if report.calendar_id == calendar_id
                    && report
                        .sync_token
                        .as_ref()
                        .is_none_or(|token| token.len() <= 8 * 1024)
                    && report
                        .created
                        .saturating_add(report.updated)
                        .saturating_add(report.deleted)
                        <= self.engine_config.max_resources_per_response as u64 =>
            {
                let calendar = self.backend.calendars().get(calendar_id).await?;
                if calendar.sync_token != report.sync_token {
                    return Err(BackendError::CalDav(
                        "isolated CalDAV worker returned a sync token inconsistent with durable state"
                            .into(),
                    ));
                }
                Ok(report)
            }
            WorkerResult::Sync(_) => Err(BackendError::CalDav(
                "isolated CalDAV worker returned an invalid sync report".into(),
            )),
            _ => Err(wrong_result()),
        }
    }

    pub async fn create_event(
        &self,
        calendar_id: CalendarId,
        mut draft: CalendarEventDraft,
    ) -> Result<CalendarEvent> {
        // A stable UID lets the user synchronize and identify a possibly
        // committed event if the child dies after the remote PUT.
        if draft.uid.is_none() {
            draft.uid = Some(Uuid::new_v4().to_string());
        }
        let account_id = self.account_for_calendar(calendar_id).await?;
        let result = self
            .execute_mutation(
                account_id,
                WorkerOperation::CreateEvent { calendar_id, draft },
            )
            .await?;
        let WorkerResult::Event(event_id) = result else {
            return Err(wrong_result());
        };
        self.validated_event(event_id, calendar_id, None).await
    }

    pub async fn update_event(
        &self,
        event_id: CalendarEventId,
        draft: CalendarEventDraft,
    ) -> Result<CalendarEvent> {
        let existing = self.backend.calendars().get_event(event_id).await?;
        let account_id = self.account_for_calendar(existing.calendar_id).await?;
        let result = self
            .execute_mutation(account_id, WorkerOperation::UpdateEvent { event_id, draft })
            .await?;
        let WorkerResult::Event(returned_id) = result else {
            return Err(wrong_result());
        };
        self.validated_event(returned_id, existing.calendar_id, Some(event_id))
            .await
    }

    pub async fn delete_event(&self, event_id: CalendarEventId) -> Result<()> {
        let existing = self.backend.calendars().get_event(event_id).await?;
        let account_id = self.account_for_calendar(existing.calendar_id).await?;
        let result = self
            .execute_mutation(account_id, WorkerOperation::DeleteEvent { event_id })
            .await?;
        if !matches!(result, WorkerResult::Done) {
            return Err(wrong_result());
        }
        match self.backend.calendars().get_event(event_id).await {
            Err(BackendError::NotFound { .. }) => Ok(()),
            Ok(_) => Err(BackendError::CalDav(
                "isolated CalDAV worker reported deletion without removing durable state".into(),
            )),
            Err(error) => Err(error),
        }
    }

    async fn account_for_calendar(&self, calendar_id: CalendarId) -> Result<CalendarAccountId> {
        Ok(self.backend.calendars().get(calendar_id).await?.account_id)
    }

    async fn validated_event(
        &self,
        returned_id: CalendarEventId,
        calendar_id: CalendarId,
        expected_id: Option<CalendarEventId>,
    ) -> Result<CalendarEvent> {
        if expected_id.is_some_and(|expected| expected != returned_id) {
            return Err(BackendError::CalDav(
                "isolated CalDAV worker returned the wrong event identifier".into(),
            ));
        }
        let event = self.backend.calendars().get_event(returned_id).await?;
        if event.calendar_id != calendar_id
            || event.raw_icalendar.len() > self.engine_config.max_icalendar_resource_bytes
        {
            return Err(BackendError::CalDav(
                "isolated CalDAV worker returned an invalid event projection".into(),
            ));
        }
        Ok(event)
    }

    async fn execute_read(
        &self,
        account_id: CalendarAccountId,
        operation: WorkerOperation,
    ) -> Result<WorkerResult> {
        let cursor = self.backend.current_change_cursor().await?;
        let outcome = self.execute(account_id, operation).await;
        let publish = self.backend.publish_worker_changes(cursor).await;
        match (outcome, publish) {
            (Ok(result), Ok(())) => Ok(result),
            (Err(error), Ok(())) => Err(error.into_backend_error()),
            (_, Err(error)) => Err(error),
        }
    }

    async fn execute_mutation(
        &self,
        account_id: CalendarAccountId,
        operation: WorkerOperation,
    ) -> Result<WorkerResult> {
        let cursor = self.backend.current_change_cursor().await?;
        let outcome = self.execute(account_id, operation).await;
        let publish = self.backend.publish_worker_changes(cursor).await;
        match (outcome, publish) {
            (Ok(result), Ok(())) => Ok(result),
            (Err(error), Ok(())) if error.infrastructure => Err(BackendError::Conflict(format!(
                "DAV server mutation outcome is unknown; synchronize before retrying: {}",
                error.detail
            ))),
            (Err(error), Ok(())) => Err(error.into_backend_error()),
            (_, Err(error)) => Err(error),
        }
    }

    async fn execute(
        &self,
        account_id: CalendarAccountId,
        operation: WorkerOperation,
    ) -> std::result::Result<WorkerResult, WorkerFailure> {
        let account = operation
            .account(&self.backend, account_id)
            .await
            .map_err(WorkerFailure::operation)?;
        let endpoint = validated_endpoint(&account.base_url).map_err(WorkerFailure::operation)?;
        let hostname = endpoint
            .host_str()
            .ok_or_else(|| WorkerFailure::operation_detail("CalDAV endpoint has no hostname"))?
            .to_owned();
        let port = endpoint.port_or_known_default().ok_or_else(|| {
            WorkerFailure::operation_detail("CalDAV endpoint has no effective HTTPS port")
        })?;
        let credential = timeout(
            Duration::from_secs(self.engine_config.request_timeout_seconds),
            self.credentials.resolve(&account.credential_ref),
        )
        .await
        .map_err(|_| WorkerFailure::infrastructure("CalDAV credential lookup timed out"))?
        .map_err(WorkerFailure::operation)?;
        let mut addresses = timeout(
            self.isolation.dns_timeout,
            lookup_host((hostname.trim_matches(['[', ']']), port)),
        )
        .await
        .map_err(|_| WorkerFailure::infrastructure("CalDAV hostname lookup timed out"))?
        .map_err(|error| {
            WorkerFailure::infrastructure(format!("CalDAV hostname lookup failed: {error}"))
        })?
        .take(MAX_RESOLVED_ADDRESSES)
        .collect::<Vec<_>>();
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() {
            return Err(WorkerFailure::infrastructure(
                "CalDAV hostname resolved to no addresses",
            ));
        }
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
            credential_reference: account.credential_ref,
            credential: WireCredential::from(credential),
            configured_base_url: account.base_url,
            hostname,
            https_port: port,
            resolved_addresses: addresses,
            operation,
            limits: crate::imap_worker::WorkerLimits {
                memory_bytes: self.isolation.memory_limit_bytes,
                cpu_seconds: self.isolation.cpu_time_seconds,
                file_size_bytes: self.isolation.file_size_limit_bytes,
                tcp_ports: vec![port],
            },
            observed_storage,
        };
        self.spawn_worker(request).await
    }

    async fn spawn_worker(
        &self,
        request: WorkerRequest,
    ) -> std::result::Result<WorkerResult, WorkerFailure> {
        let payload = Zeroizing::new(
            serde_json::to_vec(&request)
                .map_err(|error| WorkerFailure::operation_detail(error.to_string()))?,
        );
        if payload.len() > MAX_WORKER_REQUEST_BYTES {
            return Err(WorkerFailure::infrastructure(
                "isolated CalDAV worker request exceeds its protocol limit",
            ));
        }
        #[cfg(windows)]
        let response = {
            // Only the zeroizing IPC buffer needs to retain the secret.
            drop(request.credential);
            let WorkerRequest {
                backend,
                limits,
                resolved_addresses,
                engine,
                ..
            } = request;
            windows::exchange(
                &self.isolation.worker_path,
                windows::LaunchPolicy {
                    purpose: Purpose::CalDav,
                    profile: &backend.profile_dir,
                    limits: &limits,
                    addresses: &resolved_addresses,
                    connect_timeout: Duration::from_secs(engine.request_timeout_seconds),
                    mode: "--worker-v1",
                    response_limit: MAX_WORKER_RESPONSE_BYTES,
                },
                payload,
                self.isolation.operation_timeout,
            )
            .await
            .map_err(|error| {
                WorkerFailure::infrastructure(format!("Windows CalDAV worker: {error}"))
            })?
        };
        #[cfg(not(windows))]
        let response = {
            let dir = request.backend.profile_dir.clone();
            drop(request);
            self.exchange_stdio(dir, payload).await?
        };
        let response: WorkerResponse = serde_json::from_slice(&response).map_err(|error| {
            WorkerFailure::infrastructure(format!("invalid CalDAV worker response: {error}"))
        })?;
        if response.protocol != WORKER_PROTOCOL_VERSION {
            return Err(WorkerFailure::infrastructure(
                "CalDAV worker protocol version mismatch",
            ));
        }
        response.result.map_err(WorkerFailure::operation_wire)
    }

    #[cfg(not(windows))]
    async fn exchange_stdio(
        &self,
        worker_current_dir: PathBuf,
        mut payload: Zeroizing<Vec<u8>>,
    ) -> std::result::Result<Vec<u8>, WorkerFailure> {
        let length = u32::try_from(payload.len())
            .map_err(|_| WorkerFailure::infrastructure("worker request length overflow"))?;
        let mut command = Command::new(&self.isolation.worker_path);
        command
            .arg("--worker-v1")
            .env_clear()
            .env("RUST_BACKTRACE", "0")
            .current_dir(worker_current_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        // Darwin uses Command's native spawn path, with explicit stdio pipes,
        // followed by the mandatory Seatbelt installation in the child.
        #[cfg(not(target_os = "macos"))]
        prepare_worker_command(&mut command).map_err(WorkerFailure::infrastructure)?;
        let mut child = command.spawn().map_err(|error| {
            WorkerFailure::infrastructure(format!("could not start CalDAV worker: {error}"))
        })?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| WorkerFailure::infrastructure("CalDAV worker stdin was unavailable"))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| WorkerFailure::infrastructure("CalDAV worker stdout was unavailable"))?;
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
                    "CalDAV worker response exceeds its protocol limit",
                ));
            }
            let mut response = vec![0_u8; response_length];
            stdout.read_exact(&mut response).await?;
            let mut trailing = [0_u8; 1];
            if stdout.read(&mut trailing).await? != 0 {
                return Err(std::io::Error::other(
                    "CalDAV worker sent trailing protocol data",
                ));
            }
            let status = child.wait().await?;
            if !status.success() {
                return Err(std::io::Error::other(format!(
                    "CalDAV worker exited unsuccessfully: {status}"
                )));
            }
            Ok::<_, std::io::Error>(response)
        };
        let response = match timeout(self.isolation.operation_timeout, exchange).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Err(WorkerFailure::infrastructure(format!(
                    "isolated CalDAV worker protocol failed: {error}"
                )));
            }
            Err(_) => {
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Err(WorkerFailure::infrastructure(
                    "isolated CalDAV worker exceeded its wall-clock limit",
                ));
            }
        };
        Ok(response)
    }
}

fn wrong_result() -> BackendError {
    BackendError::CalDav("isolated CalDAV worker returned the wrong result type".into())
}

struct WorkerFailure {
    detail: String,
    infrastructure: bool,
    kind: WireErrorKind,
}

impl WorkerFailure {
    fn infrastructure(detail: impl Into<String>) -> Self {
        Self {
            detail: bounded_error(&detail.into()),
            infrastructure: true,
            kind: WireErrorKind::CalDav,
        }
    }

    fn operation(error: BackendError) -> Self {
        Self::operation_wire(WireWorkerError::from_backend(&error))
    }

    fn operation_detail(detail: impl Into<String>) -> Self {
        Self {
            detail: bounded_error(&detail.into()),
            infrastructure: false,
            kind: WireErrorKind::CalDav,
        }
    }

    fn operation_wire(error: WireWorkerError) -> Self {
        Self {
            detail: bounded_error(&error.detail),
            infrastructure: false,
            kind: error.kind,
        }
    }

    fn into_backend_error(self) -> BackendError {
        match self.kind {
            WireErrorKind::DatabaseBusy => BackendError::Database(turso::Error::Busy(self.detail)),
            WireErrorKind::DatabaseBusySnapshot => {
                BackendError::Database(turso::Error::BusySnapshot(self.detail))
            }
            WireErrorKind::DatabaseOther => {
                BackendError::Database(turso::Error::Error(self.detail))
            }
            WireErrorKind::InvalidInput => BackendError::InvalidInput(self.detail),
            WireErrorKind::Conflict => BackendError::Conflict(self.detail),
            WireErrorKind::CredentialStore => BackendError::CredentialStore(self.detail),
            WireErrorKind::CalDav => BackendError::CalDav(self.detail),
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
    engine: CalDavEngineConfig,
    account_id: CalendarAccountId,
    credential_reference: String,
    credential: WireCredential,
    configured_base_url: String,
    hostname: String,
    https_port: u16,
    resolved_addresses: Vec<SocketAddr>,
    operation: WorkerOperation,
    limits: crate::imap_worker::WorkerLimits,
    observed_storage: StorageUsage,
}

#[derive(Serialize, Deserialize)]
enum WorkerOperation {
    CardDav {
        change: Option<crate::CardDavChange>,
    },
    Discover,
    SyncCalendar {
        calendar_id: CalendarId,
    },
    CreateEvent {
        calendar_id: CalendarId,
        draft: CalendarEventDraft,
    },
    UpdateEvent {
        event_id: CalendarEventId,
        draft: CalendarEventDraft,
    },
    DeleteEvent {
        event_id: CalendarEventId,
    },
}

impl WorkerOperation {
    async fn account(
        &self,
        backend: &Backend,
        id: CalendarAccountId,
    ) -> Result<crate::CalendarAccount> {
        match self {
            Self::CardDav { .. } => backend.carddav().endpoint(id.as_uuid()).await,
            _ => backend.calendar_accounts().get(id).await,
        }
    }
}

#[derive(Serialize, Deserialize)]
enum WorkerResult {
    Done,
    AddressBooks { changed: bool },
    Sync(CalendarSyncReport),
    Event(CalendarEventId),
}

#[derive(Serialize, Deserialize)]
struct WorkerResponse {
    protocol: u32,
    result: std::result::Result<WorkerResult, WireWorkerError>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
enum WireErrorKind {
    DatabaseBusy,
    DatabaseBusySnapshot,
    DatabaseOther,
    InvalidInput,
    Conflict,
    CredentialStore,
    CalDav,
}

#[derive(Serialize, Deserialize)]
struct WireWorkerError {
    detail: String,
    kind: WireErrorKind,
}

impl WireWorkerError {
    fn from_backend(error: &BackendError) -> Self {
        let (detail, kind) = match error {
            BackendError::Database(source) => (
                source.to_string(),
                match source {
                    turso::Error::Busy(_) => WireErrorKind::DatabaseBusy,
                    turso::Error::BusySnapshot(_) => WireErrorKind::DatabaseBusySnapshot,
                    _ => WireErrorKind::DatabaseOther,
                },
            ),
            BackendError::InvalidInput(detail) => (detail.clone(), WireErrorKind::InvalidInput),
            BackendError::Conflict(detail) => (detail.clone(), WireErrorKind::Conflict),
            BackendError::CredentialStore(detail) => {
                (detail.clone(), WireErrorKind::CredentialStore)
            }
            BackendError::CalDav(detail) => (detail.clone(), WireErrorKind::CalDav),
            _ => (error.to_string(), WireErrorKind::CalDav),
        };
        Self {
            detail: bounded_error(&detail),
            kind,
        }
    }

    fn from_backend_redacting(error: &BackendError, credential: &str) -> Self {
        let mut value = Self::from_backend(error);
        if !credential.is_empty() && value.detail.contains(credential) {
            value.detail = value.detail.replace(credential, "[credential redacted]");
        }
        value
    }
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

impl From<ImapCredential> for WireCredential {
    fn from(credential: ImapCredential) -> Self {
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
    kind: WireCredentialKind,
    secret: Zeroizing<String>,
}

impl CalDavCredentialProvider for WorkerCredentialProvider {
    fn resolve<'a>(&'a self, reference: &'a str) -> BoxFuture<'a, Result<ImapCredential>> {
        Box::pin(async move {
            if reference != self.reference {
                return Err(BackendError::CredentialStore(
                    "isolated CalDAV worker was asked for an unexpected credential".into(),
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
}

pub(crate) fn run_worker_process() -> std::result::Result<(), String> {
    let mut arguments = std::env::args_os();
    let _program = arguments.next();
    let mode = arguments.next();
    if mode.as_deref() == Some(std::ffi::OsStr::new("--sandbox-self-test")) {
        let profile = arguments
            .next()
            .ok_or("sandbox self-test requires a profile directory")?;
        return sandbox_self_test(Path::new(&profile));
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if mode.as_deref() == Some(std::ffi::OsStr::new("--seccomp-x32-self-test")) {
        return crate::imap_worker::seccomp_x32_self_test();
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if mode.as_deref() == Some(std::ffi::OsStr::new("--seccomp-process-self-test")) {
        return crate::imap_worker::seccomp_process_self_test();
    }
    #[cfg(windows)]
    if mode.as_deref() == Some(std::ffi::OsStr::new("--windows-sandbox-probe")) {
        return windows::probe(arguments.next(), Purpose::CalDav);
    }
    if mode.as_deref() != Some(std::ffi::OsStr::new("--worker-v1")) {
        return Err("this executable is an internal isolated CalDAV worker".into());
    }
    #[cfg(windows)]
    let broker_handle = {
        windows::verify(None, Purpose::CalDav)?;
        windows::broker_handle(arguments.next())?
    };
    let mut length = [0_u8; 4];
    std::io::stdin()
        .read_exact(&mut length)
        .map_err(|error| format!("reading request length: {error}"))?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_WORKER_REQUEST_BYTES {
        return Err("CalDAV worker request exceeds its protocol limit".into());
    }
    let mut payload = Zeroizing::new(vec![0_u8; length]);
    std::io::stdin()
        .read_exact(payload.as_mut_slice())
        .map_err(|error| format!("reading CalDAV worker request: {error}"))?;
    let request: WorkerRequest = serde_json::from_slice(payload.as_slice())
        .map_err(|error| format!("parsing CalDAV worker request: {error}"))?;
    payload.zeroize();
    if request.protocol != WORKER_PROTOCOL_VERSION {
        return Err("CalDAV worker protocol version mismatch".into());
    }
    validate_worker_request(&request)?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("creating CalDAV worker runtime: {error}"))?;
    // A hostile server can reflect the bearer token or password in an error
    // body. Keep a zeroizing copy solely to scrub the bounded response frame.
    let credential_for_redaction = Zeroizing::new(request.credential.secret.clone());
    install_worker_sandbox(&request)?;
    let response = runtime.block_on(async {
        #[cfg(windows)]
        let broker = windows::open_broker(broker_handle)
            .await
            .map_err(|error| BackendError::CalDav(format!("open inherited TCP relay: {error}")))?;
        run_worker_request(
            request,
            #[cfg(windows)]
            broker,
        )
        .await
    });
    let response = WorkerResponse {
        protocol: WORKER_PROTOCOL_VERSION,
        result: response.map_err(|error| {
            WireWorkerError::from_backend_redacting(&error, credential_for_redaction.as_str())
        }),
    };
    let bytes = serde_json::to_vec(&response)
        .map_err(|error| format!("serializing CalDAV worker response: {error}"))?;
    if bytes.len() > MAX_WORKER_RESPONSE_BYTES {
        return Err("CalDAV worker response exceeds its protocol limit".into());
    }
    let length = u32::try_from(bytes.len()).map_err(|_| "worker response length overflow")?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&length.to_be_bytes())
        .and_then(|()| stdout.write_all(&bytes))
        .and_then(|()| stdout.flush())
        .map_err(|error| format!("writing CalDAV worker response: {error}"))
}

fn validate_worker_request(request: &WorkerRequest) -> std::result::Result<(), String> {
    if request.resolved_addresses.is_empty()
        || request.resolved_addresses.len() > MAX_RESOLVED_ADDRESSES
        || request.hostname.is_empty()
    {
        return Err("CalDAV worker received an invalid resolved-address set".into());
    }
    if request
        .resolved_addresses
        .iter()
        .any(|address| address.port() != request.https_port)
        || request.limits.tcp_ports != [request.https_port]
    {
        return Err("CalDAV worker received an address outside its TCP-port policy".into());
    }
    let endpoint =
        validated_endpoint(&request.configured_base_url).map_err(|error| error.to_string())?;
    if endpoint.host_str() != Some(request.hostname.as_str())
        || endpoint.port_or_known_default() != Some(request.https_port)
    {
        return Err("CalDAV worker endpoint does not match its pinned resolution".into());
    }
    Ok(())
}

async fn run_worker_request(
    mut request: WorkerRequest,
    #[cfg(windows)] broker: windows::ConnectionBroker,
) -> Result<WorkerResult> {
    let credentials = Arc::new(WorkerCredentialProvider {
        reference: request.credential_reference.clone(),
        kind: request.credential.kind,
        secret: Zeroizing::new(std::mem::take(&mut request.credential.secret)),
    });
    // The shared database constructor also builds an unused DKIM resolver.
    // Use its static configuration so it never needs system DNS settings
    // inside the calendar sandbox. No DKIM lookups run in this process.
    request.backend.dkim_dns = crate::DkimDnsResolver::Quad9Tls;
    let backend = Backend::open_sync_worker(request.backend, request.observed_storage).await?;
    // Worker connections skip schema migration. CardDAV depends on the
    // same cascading deletes as the main connection when a card disappears.
    if matches!(&request.operation, WorkerOperation::CardDav { .. }) {
        backend
            .inner
            .connection
            .lock()
            .await
            .execute("PRAGMA foreign_keys = ON", ())
            .await?;
    }
    let account = request
        .operation
        .account(&backend, request.account_id)
        .await?;
    if account.base_url != request.configured_base_url
        || account.credential_ref != request.credential_reference
    {
        return Err(BackendError::Conflict(
            "CalDAV account changed while the isolated worker was starting".into(),
        ));
    }
    #[cfg(any(windows, target_os = "macos"))]
    let engine = CalDavEngine::new_desktop_worker(
        backend,
        credentials,
        request.engine,
        validated_endpoint(&request.configured_base_url)?,
        #[cfg(windows)]
        broker,
        #[cfg(target_os = "macos")]
        request.resolved_addresses,
    )?;
    #[cfg(not(any(windows, target_os = "macos")))]
    let engine = CalDavEngine::new_with_resolved_addresses(
        backend,
        credentials,
        request.engine,
        request.hostname,
        request.resolved_addresses,
    )?;
    match request.operation {
        WorkerOperation::CardDav { change } => engine
            .run_carddav(account, change)
            .await
            .map(|changed| WorkerResult::AddressBooks { changed }),
        WorkerOperation::Discover => engine
            .discover(request.account_id)
            .await
            .map(|_| WorkerResult::Done),
        WorkerOperation::SyncCalendar { calendar_id } => engine
            .sync_calendar(calendar_id)
            .await
            .map(WorkerResult::Sync),
        WorkerOperation::CreateEvent { calendar_id, draft } => engine
            .create_event(calendar_id, draft)
            .await
            .map(|event| WorkerResult::Event(event.id)),
        WorkerOperation::UpdateEvent { event_id, draft } => engine
            .update_event(event_id, draft)
            .await
            .map(|event| WorkerResult::Event(event.id)),
        WorkerOperation::DeleteEvent { event_id } => engine
            .delete_event(event_id)
            .await
            .map(|()| WorkerResult::Done),
    }
}

#[cfg(target_os = "linux")]
fn install_worker_sandbox(request: &WorkerRequest) -> std::result::Result<(), String> {
    crate::imap_worker::set_worker_limits(&request.limits)?;
    crate::imap_worker::enter_landlock_with_data_paths(
        &request.backend.profile_dir,
        &request.limits.tcp_ports,
        &[],
        &[request.backend.profile_dir.join("blobs")],
    )?;
    crate::imap_worker::enter_seccomp()?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn install_worker_sandbox(request: &WorkerRequest) -> std::result::Result<(), String> {
    crate::imap_worker::macos::install_caldav(&request.backend.profile_dir, &request.limits)
}

#[cfg(windows)]
fn install_worker_sandbox(request: &WorkerRequest) -> std::result::Result<(), String> {
    windows::verify(Some(&request.backend.profile_dir), Purpose::CalDav)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn install_worker_sandbox(_request: &WorkerRequest) -> std::result::Result<(), String> {
    Err("isolated CalDAV synchronization has no fail-closed sandbox on this platform".into())
}

#[cfg(target_os = "linux")]
fn sandbox_self_test(profile: &Path) -> std::result::Result<(), String> {
    #[derive(Serialize)]
    struct Evidence {
        database_write_allowed: bool,
        blob_read_denied: bool,
        blob_write_denied: bool,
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
    std::fs::create_dir_all(profile.join("credentials"))
        .map_err(|error| format!("creating self-test credential directory: {error}"))?;
    std::fs::write(profile.join("mail.db"), b"db")
        .map_err(|error| format!("creating self-test database: {error}"))?;
    std::fs::write(profile.join("mail.db-wal"), b"wal")
        .map_err(|error| format!("creating self-test database WAL: {error}"))?;
    std::fs::write(profile.join("mail.db-tshm"), b"tshm")
        .map_err(|error| format!("creating self-test database coordination file: {error}"))?;
    std::fs::write(profile.join("blobs/secret"), b"not calendar state")
        .map_err(|error| format!("creating self-test blob: {error}"))?;
    std::fs::write(profile.join("credentials/secret"), b"not for the worker")
        .map_err(|error| format!("creating self-test credential: {error}"))?;
    let limits = crate::imap_worker::WorkerLimits {
        memory_bytes: 512 * 1024 * 1024,
        cpu_seconds: 30,
        file_size_bytes: 64 * 1024 * 1024,
        tcp_ports: vec![9],
    };
    crate::imap_worker::set_worker_limits(&limits)?;
    crate::imap_worker::enter_landlock_with_data_paths(
        profile,
        &limits.tcp_ports,
        &[],
        &[profile.join("blobs")],
    )?;
    crate::imap_worker::enter_seccomp()?;

    let database_write_allowed = std::fs::write(profile.join("mail.db"), b"calendar").is_ok();
    let denied = |result: std::io::Result<()>| {
        result.is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
    };
    let blob_read_denied = denied(std::fs::read(profile.join("blobs/secret")).map(|_| ()));
    let blob_write_denied = denied(std::fs::write(profile.join("blobs/new"), b"no"));
    let credential_read_denied =
        denied(std::fs::read(profile.join("credentials/secret")).map(|_| ()));
    let unrelated_profile_write_denied =
        denied(std::fs::write(profile.join("sandbox-escape.tmp"), b"no"));
    let outside_read_denied = denied(std::fs::read("/etc/passwd").map(|_| ()));
    let outside_write_denied = denied(std::fs::write("/tmp/lizard-caldav-escape", b"no"));
    let execute_denied = denied(std::process::Command::new("/bin/true").status().map(|_| ()));
    let udp_socket_denied = denied(std::net::UdpSocket::bind("127.0.0.1:0").map(|_| ()));
    let unlisted_tcp_port_denied = denied(std::net::TcpStream::connect("127.0.0.1:10").map(|_| ()));
    let evidence = Evidence {
        database_write_allowed,
        blob_read_denied,
        blob_write_denied,
        credential_read_denied,
        unrelated_profile_write_denied,
        outside_read_denied,
        outside_write_denied,
        execute_denied,
        udp_socket_denied,
        unlisted_tcp_port_denied,
    };
    if !database_write_allowed
        || !blob_read_denied
        || !blob_write_denied
        || !credential_read_denied
        || !unrelated_profile_write_denied
        || !outside_read_denied
        || !outside_write_denied
        || !execute_denied
        || !udp_socket_denied
        || !unlisted_tcp_port_denied
    {
        return Err(format!(
            "CalDAV sandbox self-test failed: {}",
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
    crate::imap_worker::macos::caldav_self_test(profile)
}

#[cfg(windows)]
fn sandbox_self_test(profile: &Path) -> std::result::Result<(), String> {
    windows::self_test(profile, Purpose::CalDav)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn sandbox_self_test(_profile: &Path) -> std::result::Result<(), String> {
    Err("isolated CalDAV sandbox self-test is unavailable on this platform".into())
}

#[cfg(target_os = "linux")]
pub(crate) fn prepare_worker_command(command: &mut Command) -> std::result::Result<(), String> {
    // SAFETY: this closure runs after fork and before exec and performs one
    // async-signal-safe syscall with constant scalar arguments.
    unsafe {
        command.pre_exec(|| {
            let result = libc::syscall(
                libc::SYS_close_range,
                3_u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            );
            if result == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn prepare_worker_command(_command: &mut Command) -> std::result::Result<(), String> {
    Err("isolated CalDAV processing is not implemented on this platform".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_and_protocol_frames_are_bounded() {
        assert_eq!(
            bounded_error(&"x".repeat(MAX_WORKER_ERROR_CHARS + 10)).len(),
            MAX_WORKER_ERROR_CHARS
        );
        assert!(CalDavIsolationConfig::default().memory_limit_bytes >= 256 * 1024 * 1024);
        assert!(MAX_WORKER_RESPONSE_BYTES < MAX_WORKER_REQUEST_BYTES);

        let redacted = WireWorkerError::from_backend_redacting(
            &BackendError::CalDav("server reflected secret-token in its body".into()),
            "secret-token",
        );
        assert_eq!(
            redacted.detail,
            "server reflected [credential redacted] in its body"
        );
    }
}
