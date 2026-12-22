#![cfg(any(target_os = "linux", target_os = "macos", windows))]

#[path = "../../mail-gui/tests/support/caldav.rs"]
#[allow(dead_code)]
mod caldav_fixture;

use caldav_fixture::CalDavServer;
use lizard_mail_backend::{
    Backend, BackendConfig, CalDavEngineConfig, CalDavIsolationConfig, CredentialStoragePolicy,
    ImapCredential, SecretValue,
};
use lizard_mail_tui::app::{AppCommand, MailApp, Screen};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn worker_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_lizard-mail-caldav-worker"))
}

fn sandbox_available(worker: &Path) -> bool {
    let profile = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(worker)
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

async fn wait_for_calendar_task(app: &mut MailApp) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            app.poll_background_tasks().await.unwrap();
            if app.calendar_background_status.is_none() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("calendar operation should finish or hit its worker timeout");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tui_carddav_form_masks_credentials_and_cancel_keeps_contacts_local() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let mut app = MailApp::open(backend.clone()).await.unwrap();
    app.dispatch(AppCommand::Contacts).await.unwrap();
    app.dispatch(AppCommand::AddressBooks).await.unwrap();
    assert_eq!(app.screen, Screen::CardDav);
    let key = |code| AppCommand::DirectoryKey(KeyEvent::new(code, KeyModifiers::NONE));
    app.dispatch(key(KeyCode::Char('a'))).await.unwrap();
    for field in ["Team directory", "https://contacts.example.test/", "reader"] {
        app.dispatch(AppCommand::DirectoryPaste(zeroize::Zeroizing::new(
            field.into(),
        )))
        .await
        .unwrap();
        app.dispatch(key(KeyCode::Tab)).await.unwrap();
    }
    app.dispatch(key(KeyCode::F(2))).await.unwrap();
    app.dispatch(AppCommand::DirectoryPaste(zeroize::Zeroizing::new(
        "secret-test-token".into(),
    )))
    .await
    .unwrap();
    let mut terminal = Terminal::new(TestBackend::new(110, 32)).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let rendered = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(rendered.contains("Team directory"));
    assert!(rendered.contains("OAuth access token"));
    assert!(rendered.contains("********"));
    assert!(!rendered.contains("secret-test-token"));
    app.dispatch(key(KeyCode::Esc)).await.unwrap();
    app.dispatch(key(KeyCode::Esc)).await.unwrap();
    assert_eq!(app.screen, Screen::Contacts);
    assert!(backend
        .carddav()
        .directory()
        .await
        .unwrap()
        .accounts
        .is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tui_calendar_workflow_uses_the_disposable_worker_or_fails_closed() {
    let worker = worker_path();
    let sandbox_available = sandbox_available(&worker);
    let server = CalDavServer::start().await;
    let profile = tempfile::tempdir().unwrap();
    let mut backend_config = BackendConfig::new(profile.path());
    backend_config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(backend_config).await.unwrap();
    backend
        .calendar_accounts()
        .add_with_credential(
            "TUI calendar fixture",
            &server.base_url,
            "reader@example.test",
            ImapCredential::OAuth2 {
                access_token: SecretValue::new("calendar-oauth-token"),
            },
        )
        .await
        .unwrap();

    let mut app = MailApp::open(backend).await.unwrap();
    app.configure_caldav(
        CalDavEngineConfig {
            request_timeout_seconds: 3,
            use_webpki_roots: false,
            additional_root_certificates_der: vec![server.root_der.clone()],
            ..CalDavEngineConfig::default()
        },
        CalDavIsolationConfig {
            worker_path: worker,
            operation_timeout: Duration::from_secs(15),
            ..CalDavIsolationConfig::default()
        },
    );
    app.dispatch(AppCommand::Calendars).await.unwrap();
    assert_eq!(app.screen, Screen::CalendarAccounts);
    app.dispatch(AppCommand::CalendarAccountDiscover)
        .await
        .unwrap();
    wait_for_calendar_task(&mut app).await;

    if !sandbox_available {
        assert!(app.status.as_deref().is_some_and(|status| status
            .contains("Calendar operation failed")
            && status.contains("worker")));
        assert!(app.calendar_collections.is_empty());
        assert!(server.requests().is_empty());
        return;
    }

    assert_eq!(app.screen, Screen::Calendars);
    assert_eq!(app.calendar_collections.len(), 1);
    app.dispatch(AppCommand::CalendarSync).await.unwrap();
    wait_for_calendar_task(&mut app).await;
    app.dispatch(AppCommand::CalendarOpenEvents).await.unwrap();
    assert_eq!(app.screen, Screen::CalendarEvents);
    assert_eq!(app.calendar_events.len(), 1);
    assert_eq!(
        app.calendar_events[0].summary.as_deref(),
        Some("Remote meeting")
    );

    let mut terminal = Terminal::new(TestBackend::new(100, 28)).unwrap();
    terminal
        .draw(|frame| lizard_mail_tui::ui::draw(frame, &app))
        .unwrap();
    let rendered = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(rendered.contains("Remote meeting"));
    assert!(server.requests().iter().all(|request| {
        request.authorization.as_deref() == Some("Bearer calendar-oauth-token")
    }));
}
