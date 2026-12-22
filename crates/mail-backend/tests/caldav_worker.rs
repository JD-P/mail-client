#[path = "../../mail-gui/tests/support/caldav.rs"]
#[allow(dead_code)]
mod caldav_fixture;

use caldav_fixture::CalDavServer;
use futures_util::future::BoxFuture;
use lizard_mail_backend::{
    Backend, BackendConfig, CalDavCredentialProvider, CalDavEngineConfig, CalDavIsolationConfig,
    CalendarEventDraft, CalendarMoment, CredentialStoragePolicy, ImapCredential,
    NewCalendarAccount, SecretValue,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

struct FixedCredentials;

impl CalDavCredentialProvider for FixedCredentials {
    fn resolve<'a>(
        &'a self,
        reference: &'a str,
    ) -> BoxFuture<'a, lizard_mail_backend::Result<ImapCredential>> {
        Box::pin(async move {
            assert_eq!(reference, "test-only:caldav-worker");
            Ok(ImapCredential::OAuth2 {
                access_token: SecretValue::new("calendar-oauth-token"),
            })
        })
    }
}

fn worker_path() -> PathBuf {
    std::env::var_os("LIZARD_TEST_CALDAV_WORKER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_lizard-mail-caldav-worker")))
}

#[cfg(unix)]
struct FakeWorker {
    _directory: tempfile::TempDir,
    path: PathBuf,
}

#[cfg(unix)]
impl FakeWorker {
    fn python(body: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("fake-caldav-worker");
        std::fs::write(
            &path,
            format!("#!/usr/bin/python3\nimport struct, sys, time\n{body}\n"),
        )
        .unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&path, permissions).unwrap();
        Self {
            _directory: directory,
            path,
        }
    }
}

async fn crash_fixture(
    worker_path: PathBuf,
    operation_timeout: Duration,
) -> (
    tempfile::TempDir,
    Backend,
    lizard_mail_backend::CalendarAccountId,
    lizard_mail_backend::IsolatedCalDavEngine,
) {
    let profile = tempfile::tempdir().unwrap();
    let mut config = BackendConfig::new(profile.path());
    config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(config).await.unwrap();
    let account = backend
        .calendar_accounts()
        .add(NewCalendarAccount {
            name: "Crash containment".into(),
            base_url: "https://localhost:9/dav/".into(),
            username: "reader@example.test".into(),
            credential_ref: "test-only:caldav-worker".into(),
        })
        .await
        .unwrap();
    let engine = backend
        .isolated_caldav_engine(
            Arc::new(FixedCredentials),
            CalDavEngineConfig::default(),
            CalDavIsolationConfig {
                worker_path,
                operation_timeout,
                ..CalDavIsolationConfig::default()
            },
        )
        .unwrap();
    (profile, backend, account.id, engine)
}

fn sandbox_available() -> bool {
    let profile = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(worker_path())
        .arg("--sandbox-self-test")
        .arg(profile.path())
        .output()
        .unwrap();
    if output.status.success() {
        return true;
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Landlock sandbox was not fully enforced")
            && (stderr.contains("NotImplemented")
                || stderr.contains("NotEnforced")
                || stderr.contains("NotEnabled")
                || stderr.contains("PartiallyEnforced")),
        "CalDAV worker failed for an unexpected reason: {stderr}"
    );
    false
}

#[test]
#[cfg(target_os = "linux")]
fn worker_sandbox_is_enforced_or_fails_closed() {
    let profile = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(worker_path())
        .arg("--sandbox-self-test")
        .arg(profile.path())
        .output()
        .unwrap();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Landlock sandbox was not fully enforced")
                && (stderr.contains("NotImplemented")
                    || stderr.contains("NotEnforced")
                    || stderr.contains("NotEnabled")
                    || stderr.contains("PartiallyEnforced")),
            "sandbox failed for an unexpected reason: {stderr}"
        );
        return;
    }
    let evidence: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    for field in [
        "database_write_allowed",
        "blob_read_denied",
        "blob_write_denied",
        "credential_read_denied",
        "unrelated_profile_write_denied",
        "outside_read_denied",
        "outside_write_denied",
        "execute_denied",
        "udp_socket_denied",
        "unlisted_tcp_port_denied",
    ] {
        assert_eq!(evidence[field], true, "failed sandbox property {field}");
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn worker_seccomp_kills_x32_syscall_numbers() {
    use std::os::unix::process::ExitStatusExt;

    let status = std::process::Command::new(worker_path())
        .arg("--seccomp-x32-self-test")
        .status()
        .unwrap();
    assert_eq!(status.signal(), Some(libc::SIGSYS));
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn worker_seccomp_denies_descendants_but_allows_threads() {
    let output = std::process::Command::new(worker_path())
        .arg("--seccomp-process-self-test")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "seccomp process self-test failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn worker_crash_is_contained_and_never_falls_back_in_process() {
    // The Windows launcher grants access to its executable. Use an isolated
    // copy of an ordinary program so no system file ACL changes.
    #[cfg(windows)]
    let directory = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    let worker = {
        let path = directory.path().join("not-a-worker.exe");
        std::fs::copy(
            PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/where.exe"),
            &path,
        )
        .unwrap();
        path
    };
    #[cfg(not(windows))]
    let worker = PathBuf::from("/bin/false");
    let (_profile, backend, account_id, engine) =
        crash_fixture(worker, Duration::from_secs(5)).await;

    let error = engine.discover(account_id).await.unwrap_err();
    assert!(error.to_string().contains("worker"));
    assert_eq!(
        backend
            .calendar_accounts()
            .get(account_id)
            .await
            .unwrap()
            .id,
        account_id
    );
    assert!(backend
        .calendars()
        .list(Some(account_id))
        .await
        .unwrap()
        .is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn parent_rejects_malformed_and_timed_out_worker_protocols() {
    let malformed = FakeWorker::python(
        "header = sys.stdin.buffer.read(4)\nlength = struct.unpack('>I', header)[0]\nsys.stdin.buffer.read(length)\nsys.stdout.buffer.write(struct.pack('>I', 1) + b'{')\nsys.stdout.buffer.flush()",
    );
    let (_profile, _backend, account_id, engine) =
        crash_fixture(malformed.path.clone(), Duration::from_secs(2)).await;
    let error = engine.discover(account_id).await.unwrap_err().to_string();
    assert!(error.contains("invalid CalDAV worker response"), "{error}");

    let stalled = FakeWorker::python("time.sleep(10)");
    let (_profile, _backend, account_id, engine) =
        crash_fixture(stalled.path.clone(), Duration::from_millis(100)).await;
    let started = std::time::Instant::now();
    let error = engine.discover(account_id).await.unwrap_err().to_string();
    assert!(error.contains("wall-clock limit"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disposable_worker_discovers_and_syncs_over_private_tls() {
    if !sandbox_available() {
        eprintln!("Landlock is unavailable; the CalDAV worker correctly failed closed");
        return;
    }
    let server = CalDavServer::start().await;
    let profile = tempfile::Builder::new()
        .prefix("CalDAV worker ")
        .tempdir()
        .unwrap();
    let mut backend_config = BackendConfig::new(profile.path());
    backend_config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(backend_config).await.unwrap();
    let account = backend
        .calendar_accounts()
        .add_with_credential(
            "Isolated calendar fixture",
            &server.base_url,
            "reader@example.test",
            ImapCredential::OAuth2 {
                access_token: SecretValue::new("calendar-oauth-token"),
            },
        )
        .await
        .unwrap();
    let engine = backend
        .isolated_caldav_engine(
            Arc::new(backend.credentials()),
            CalDavEngineConfig {
                request_timeout_seconds: 3,
                use_webpki_roots: false,
                additional_root_certificates_der: vec![server.root_der.clone()],
                ..CalDavEngineConfig::default()
            },
            CalDavIsolationConfig {
                worker_path: worker_path(),
                operation_timeout: Duration::from_secs(15),
                ..CalDavIsolationConfig::default()
            },
        )
        .unwrap();

    let discovery = engine.discover(account.id).await.unwrap();
    assert_eq!(discovery.calendars.len(), 1);
    let report = engine
        .sync_calendar(discovery.calendars[0].id)
        .await
        .unwrap();
    assert_eq!(report.created, 1);
    let events = backend
        .calendars()
        .list_events(lizard_mail_backend::CalendarEventFilter::new(
            discovery.calendars[0].id,
        ))
        .await
        .unwrap();
    assert_eq!(events.items.len(), 1);
    assert_eq!(events.items[0].summary.as_deref(), Some("Remote meeting"));
    let mut draft = CalendarEventDraft {
        uid: None,
        summary: "Workshop".into(),
        description: None,
        location: None,
        starts_at: Some(CalendarMoment::Date {
            value: "2026-12-12".parse().unwrap(),
        }),
        ends_at: Some(CalendarMoment::Date {
            value: "2026-12-13".parse().unwrap(),
        }),
        attendees: vec![],
        status: None,
        source_message_id: None,
    };
    let event = engine
        .create_event(discovery.calendars[0].id, draft.clone())
        .await
        .unwrap();
    assert_eq!(event.etag.as_deref(), Some("\"created\""));
    draft.summary = "Updated workshop".into();
    let edited = engine.update_event(event.id, draft).await.unwrap();
    assert_eq!(edited.summary.as_deref(), Some("Updated workshop"));
    assert_eq!(edited.etag.as_deref(), Some("\"edited\""));
    engine.delete_event(event.id).await.unwrap();
    assert!(matches!(
        backend.calendars().get_event(event.id).await,
        Err(lizard_mail_backend::BackendError::NotFound { .. })
    ));
    let requests = server.requests();
    let writes: Vec<_> = requests
        .iter()
        .filter(|r| matches!(r.method.as_str(), "PUT" | "DELETE"))
        .collect();
    assert_eq!(writes.len(), 3);
    assert_eq!(writes[2].method, "DELETE");
    assert_eq!(writes[2].if_match.as_deref(), Some("\"edited\""));
    assert!(writes.iter().all(|r| r.path == writes[0].path));
    assert!(server.requests().iter().all(|request| {
        request.authorization.as_deref() == Some("Bearer calendar-oauth-token")
    }));

    let directory = backend.carddav();
    let id = directory
        .add_account(
            "Contacts".into(),
            server.base_url.replace("/dav/", "/book/"),
            "reader@example.test".into(),
            ImapCredential::OAuth2 {
                access_token: SecretValue::new("calendar-oauth-token"),
            },
        )
        .await
        .unwrap();
    engine.sync_address_books(id).await.unwrap();
    let snapshot = directory.directory().await.unwrap();
    assert_eq!(snapshot.cards[0].name, "Alice");
    assert!(!snapshot.cards[0].emails[0].trusted);
    directory
        .set_mode(
            snapshot.books[0].id,
            lizard_mail_backend::CardDavMode::Automatic,
        )
        .await
        .unwrap();
    engine.sync_address_books(id).await.unwrap();
    assert_eq!(backend.contacts().list().await.unwrap().len(), 1);
    assert!(server.requests().iter().any(
        |r| r.path == "/book/" && String::from_utf8_lossy(&r.body).contains("sync-collection")
    ));
}
