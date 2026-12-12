use super::*;
use crate::credential::CredentialManager;
use crate::{
    Backend, BackendConfig, CredentialProvider, CredentialStoragePolicy, Credentials, DraftContent,
    ErrorCode, ImapCredential, SendingLimits, SmtpEngineConfig, SubmissionStatus, ThreadId,
};
use http_body_util::BodyExt;
use std::collections::{BTreeMap, VecDeque};
use tokio::sync::mpsc;

fn config() -> OAuthMailConfig {
    let provider = OAuthProvider::Google;
    OAuthMailConfig {
        registration: OAuthMailRegistration {
            provider,
            client_id: "desktop-test-client".into(),
            client_secret: Some("local-test-app-secret".into()),
        },
        imap: provider.imap_settings("sender@example.test".into()),
        smtp: Some(provider.smtp_settings("sender@example.test".into())),
    }
}

fn setup() -> OAuthAccountSetup {
    OAuthAccountSetup {
        account_id: None,
        previous_reference: None,
        name: "Mailbox".into(),
        sender_name: Some("Test Sender".into()),
        trusted_authserv_ids: vec!["mx.google.com".into()],
    }
}

fn query(url: &str) -> BTreeMap<String, String> {
    Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

async fn complete_browser(
    authorization: &OAuthAuthorization,
    code: &str,
) -> BTreeMap<String, String> {
    let params = query(&authorization.url);
    assert_eq!(params["code_challenge_method"], "S256");
    assert_eq!(params["login_hint"], "sender@example.test");
    assert_eq!(params["access_type"], "offline");
    assert_eq!(params["scope"], "https://mail.google.com/");
    let address = &params["redirect_uri"];
    assert!(address.starts_with("http://127.0.0.1:"));
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let browser = reqwest::Client::builder().no_proxy().build().unwrap();
    let response = browser
        .get(format!("{address}?state=unrelated&code=unused"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let mut callback = Url::parse(address).unwrap();
    callback
        .query_pairs_mut()
        .append_pair("state", &params["state"])
        .append_pair("code", code);
    let response = browser.get(callback).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    params
}

type TokenFormFields = BTreeMap<String, String>;

async fn mock_provider(
    responses: Vec<(StatusCode, &'static str)>,
) -> (
    String,
    mpsc::UnboundedReceiver<TokenFormFields>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/token", listener.local_addr().unwrap());
    let (sender, requests) = mpsc::unbounded_channel();
    let responses = Mutex::new(VecDeque::from(responses));
    let server = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|request: Request<Incoming>| async {
                assert_eq!(request.method(), Method::POST);
                assert_eq!(request.uri().path(), "/token");
                assert_eq!(
                    request.headers()[CONTENT_TYPE],
                    "application/x-www-form-urlencoded"
                );
                let bytes = request.into_body().collect().await.unwrap().to_bytes();
                let params = form_urlencoded::parse(&bytes).into_owned().collect();
                sender.send(params).unwrap();
                let (status, body) = responses
                    .lock()
                    .await
                    .pop_front()
                    .expect("unexpected token exchange");
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(status)
                        .body(Full::new(Bytes::from_static(body.as_bytes())))
                        .unwrap(),
                )
            });
            http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        }
    });
    (endpoint, requests, server)
}

fn expect_access(credential: ImapCredential, expected: &str) -> SecretValue {
    let ImapCredential::OAuth2 { access_token } = credential else {
        panic!("expected an OAuth access token");
    };
    assert_eq!(access_token.expose(), expected);
    access_token
}

#[tokio::test]
async fn oauth_sign_in_rotation_revocation_and_outbox_reconnect() {
    let (endpoint, mut requests, server) = mock_provider(vec![
        (StatusCode::OK, r#"{"access_token":"first-access","token_type":"Bearer","expires_in":3600,"refresh_token":"first-refresh"}"#),
        (StatusCode::OK, r#"{"access_token":"rotated-access","token_type":"Bearer","expires_in":3600,"refresh_token":"rotated-refresh"}"#),
        (StatusCode::BAD_REQUEST, r#"{"error":"invalid_grant","error_description":"private provider text"}"#),
        (StatusCode::OK, r#"{"access_token":"reconnected-access","token_type":"Bearer","expires_in":3600,"refresh_token":"reconnected-refresh"}"#),
    ]).await;
    let profile = tempfile::tempdir().unwrap();
    let mut backend_config = BackendConfig::new(profile.path());
    backend_config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(backend_config).await.unwrap();
    let credentials = backend.credentials();
    credentials.test_oauth_token_endpoint(endpoint.clone());

    let authorization = credentials.begin_oauth_mail(config(), None).await.unwrap();
    let browser_params = complete_browser(&authorization, "first-code").await;
    let account = backend
        .accounts()
        .finish_oauth_mail(authorization.attempt, setup())
        .await
        .unwrap();
    assert_eq!(account.account.name, "Mailbox");
    let identities = backend.account_identities().list(account.account.id).await.unwrap();
    assert_eq!(identities[0].display_name.as_deref(), Some("Test Sender"));
    let reference = account.account.credential_ref.as_deref().unwrap();
    let imap = account.account.imap.as_ref().unwrap();
    let smtp = account.smtp.as_ref().unwrap();
    assert_eq!(smtp.credential_ref, reference);
    let auth_form = requests.try_recv().unwrap();
    assert_eq!(auth_form["grant_type"], "authorization_code");
    assert_eq!(auth_form["redirect_uri"], browser_params["redirect_uri"]);
    assert_eq!(auth_form["code"], "first-code");
    assert_eq!(auth_form["client_secret"], "local-test-app-secret");
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(&auth_form["code_verifier"])),
        browser_params["code_challenge"]
    );
    assert!(credentials.resolve(reference).await.is_err());
    let mut different_host = imap.clone();
    different_host.host = "mail.example.test".into();
    assert!(credentials
        .resolve_for_imap(reference, &different_host)
        .await
        .is_err());
    let mut different_user = smtp.settings.clone();
    different_user.username = "other@example.test".into();
    assert!(credentials
        .resolve_for_smtp(reference, &different_user)
        .await
        .is_err());
    assert!(requests.try_recv().is_err());

    let first = expect_access(
        credentials.resolve_for_imap(reference, imap).await.unwrap(),
        "first-access",
    );
    assert!(credentials.invalidate_oauth_access(reference, &first).await);
    let (receive, send) = tokio::join!(
        credentials.resolve_for_imap(reference, imap),
        credentials.resolve_for_smtp(reference, &smtp.settings)
    );
    expect_access(receive.unwrap(), "rotated-access");
    expect_access(send.unwrap(), "rotated-access");
    let refresh = requests.try_recv().unwrap();
    assert_eq!(refresh["grant_type"], "refresh_token");
    assert_eq!(refresh["refresh_token"], "first-refresh");
    assert!(requests.try_recv().is_err());
    assert!(credentials.invalidate_oauth_access(reference, &first).await);
    expect_access(
        credentials.resolve_for_imap(reference, imap).await.unwrap(),
        "rotated-access",
    );
    assert!(requests.try_recv().is_err());

    let reopened = Credentials::new(CredentialManager::new(
        profile.path(),
        CredentialStoragePolicy::ProfileOnly,
    ));
    reopened.test_oauth_token_endpoint(endpoint);
    let error = reopened
        .resolve_for_imap(reference, imap)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::OAuthReconnectRequired);
    assert!(!error.to_string().contains("private provider text"));
    assert_eq!(
        requests.try_recv().unwrap()["refresh_token"],
        "rotated-refresh"
    );
    assert!(
        reopened
            .oauth_mail_status(reference)
            .await
            .unwrap()
            .unwrap()
            .reconnect_required
    );
    assert_eq!(
        reopened
            .resolve_for_smtp(reference, &smtp.settings)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::OAuthReconnectRequired
    );
    assert!(requests.try_recv().is_err());

    let mut queued = Vec::new();
    for subject in ["First queued message", "Second queued message"] {
        let draft = backend
            .drafts()
            .create(DraftContent {
                account_id: account.account.id,
                identity_id: None,
                thread_id: ThreadId::new(),
                parent_message_id: None,
                to_addresses: vec!["recipient@example.test".into()],
                cc_addresses: Vec::new(),
                bcc_addresses: Vec::new(),
                subject: subject.into(),
                body_text: "This message stays queued until the account is reconnected.".into(),
                body_html: None,
                in_reply_to: None,
                references: Vec::new(),
            })
            .await
            .unwrap();
        queued.push(
            backend
                .outbox()
                .enqueue(draft.id, draft.revision, SendingLimits::default())
                .await
                .unwrap()
                .id,
        );
    }
    let engine = backend
        .managed_smtp_engine(SmtpEngineConfig::default())
        .await
        .unwrap();
    let deferred = engine.send_due(&CancellationToken::new()).await.unwrap();
    assert_eq!(deferred.len(), 2);
    for entry in deferred {
        assert_eq!(entry.status, SubmissionStatus::Pending);
        assert_eq!(entry.attempts, 0);
        assert_eq!(entry.next_attempt_at, None);
        assert_eq!(
            entry.last_error.as_deref(),
            Some(BackendError::OAuthReconnectRequired.to_string().as_str())
        );
    }
    assert!(engine
        .send_due(&CancellationToken::new())
        .await
        .unwrap()
        .is_empty());

    let mut reconnect = config();
    reconnect.registration.client_secret = None;
    let authorization = credentials
        .begin_oauth_mail(reconnect, Some(reference.into()))
        .await
        .unwrap();
    complete_browser(&authorization, "second-code").await;
    let connected = backend
        .accounts()
        .finish_oauth_mail(
            authorization.attempt,
            OAuthAccountSetup {
                account_id: Some(account.account.id),
                previous_reference: Some(reference.into()),
                name: "Renamed mailbox".into(),
                sender_name: None,
                ..setup()
            },
        )
        .await
        .unwrap();
    assert_eq!(connected.account.id, account.account.id);
    assert_eq!(connected.account.name, "Renamed mailbox");
    assert_eq!(
        backend.account_identities().list(account.account.id).await.unwrap(),
        identities,
    );
    assert_ne!(connected.account.credential_ref.as_deref(), Some(reference));
    assert_eq!(
        connected.smtp.unwrap().credential_ref,
        connected.account.credential_ref.unwrap()
    );
    assert!(credentials.oauth_mail_status(reference).await.is_err());
    let reconnect_form = requests.try_recv().unwrap();
    assert_eq!(reconnect_form["code"], "second-code");
    assert_eq!(reconnect_form["client_secret"], "local-test-app-secret");
    let due = backend.outbox().due(10).await.unwrap();
    assert_eq!(due.len(), 2);
    for id in queued {
        assert!(due.contains(&id));
        let entry = backend.outbox().get(id).await.unwrap();
        assert_eq!(entry.status, SubmissionStatus::Pending);
        assert_eq!(entry.attempts, 0);
        assert!(entry.last_error.is_none());
    }
    server.abort();
}

#[tokio::test]
async fn paired_device_completes_oauth_using_its_own_browser_callback() {
    let (endpoint, mut requests, provider) = mock_provider(vec![(
        StatusCode::OK,
        r#"{"access_token":"frontend-access","token_type":"Bearer","expires_in":3600,"refresh_token":"frontend-refresh"}"#,
    )]).await;
    let profile = tempfile::tempdir().unwrap();
    let mut backend_config = BackendConfig::new(profile.path());
    backend_config.credential_storage = CredentialStoragePolicy::ProfileOnly;
    let backend = Backend::open(backend_config).await.unwrap();
    backend.credentials().test_oauth_token_endpoint(endpoint);
    let accounts = backend.accounts();
    let owner = [17; 32];
    let other = [28; 32];
    let callback = BrowserCallback::bind().await.unwrap();
    let authorization = accounts
        .begin_frontend_oauth_mail(owner, config(), setup(), callback.port())
        .await
        .unwrap();
    let state = callback
        .state_for(OAuthProvider::Google, &authorization)
        .unwrap();
    assert!(callback
        .state_for(OAuthProvider::Microsoft, &authorization)
        .is_err());

    backend
        .credentials()
        .cancel_frontend_oauth_mail(other, authorization.attempt)
        .await;
    assert!(accounts
        .finish_frontend_oauth_mail(
            other,
            authorization.attempt,
            ForwardedOAuthCode {
                code: "unused".into(),
                state: state.to_string()
            },
        )
        .await
        .is_err());
    assert!(accounts
        .finish_oauth_mail(authorization.attempt, setup())
        .await
        .is_err());
    assert!(accounts
        .finish_frontend_oauth_mail(
            owner,
            authorization.attempt,
            ForwardedOAuthCode {
                code: "unused".into(),
                state: "wrong".into()
            },
        )
        .await
        .is_err());
    assert!(requests.try_recv().is_err());

    let (forwarded, browser_params) = tokio::join!(
        callback.wait(state),
        complete_browser(&authorization, "frontend-code"),
    );
    let account = accounts
        .finish_frontend_oauth_mail(owner, authorization.attempt, forwarded.unwrap())
        .await
        .unwrap();
    assert_eq!(account.account.name, "Mailbox");
    let identities = backend.account_identities().list(account.account.id).await.unwrap();
    assert_eq!(identities[0].display_name.as_deref(), Some("Test Sender"));
    let response = requests.try_recv().unwrap();
    assert_eq!(response["code"], "frontend-code");
    assert_eq!(response["redirect_uri"], browser_params["redirect_uri"]);
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(&response["code_verifier"])),
        browser_params["code_challenge"]
    );
    let reference = account.account.credential_ref.as_deref().unwrap();
    let status = accounts
        .oauth_mail_status(account.account.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.provider, OAuthProvider::Google);
    assert_eq!(account.smtp.as_ref().unwrap().credential_ref, reference);
    assert!(backend.credentials().resolve(reference).await.is_err());
    expect_access(
        backend
            .credentials()
            .resolve_for_imap(reference, account.account.imap.as_ref().unwrap())
            .await
            .unwrap(),
        "frontend-access",
    );
    assert!(accounts
        .finish_frontend_oauth_mail(
            owner,
            authorization.attempt,
            ForwardedOAuthCode {
                code: "frontend-code".into(),
                state: browser_params["state"].clone()
            },
        )
        .await
        .is_err());
    provider.abort();
}

#[tokio::test]
async fn oauth_callback_cancel_and_provider_validation() {
    let broker = Arc::new(OAuthBroker::default());
    let mut wrong = config();
    wrong.imap.host = "imap.example.test".into();
    assert!(broker.begin(wrong).await.is_err());
    let mut non_tls = config();
    non_tls.imap.security = ImapSecurity::StartTls;
    assert!(broker.begin(non_tls).await.is_err());
    let mut wrong_smtp = config();
    wrong_smtp.smtp.as_mut().unwrap().host = "smtp.example.test".into();
    assert!(broker.begin(wrong_smtp).await.is_err());

    let valid = broker.begin(config()).await.unwrap();
    let waiting = broker.clone();
    let finish = tokio::spawn(async move { waiting.finish(valid.attempt).await });
    broker.cancel(valid.attempt).await;
    assert!(timeout(Duration::from_secs(1), finish)
        .await
        .unwrap()
        .unwrap()
        .is_err());
}

#[test]
fn oauth_callback_requires_expected_origin_method_and_one_state() {
    for (method, host, uri) in [
        (
            Method::GET,
            "other.test",
            "/oauth/callback?state=expected&code=value",
        ),
        (
            Method::POST,
            "127.0.0.1:1234",
            "/oauth/callback?state=expected&code=value",
        ),
        (
            Method::GET,
            "127.0.0.1:1234",
            "http://127.0.0.1:1234/oauth/callback?state=expected&code=value",
        ),
        (
            Method::GET,
            "127.0.0.1:1234",
            "/other?state=expected&code=value",
        ),
        (
            Method::GET,
            "127.0.0.1:1234",
            "/oauth/callback?state=expected&state=expected&code=value",
        ),
        (
            Method::GET,
            "127.0.0.1:1234",
            "/oauth/callback?state=expected&code=value&error=access_denied",
        ),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(HOST, host)
            .body(())
            .unwrap();
        assert!(
            check_callback(&request, "127.0.0.1:1234", "expected").is_none(),
            "{uri}"
        );
    }
}

#[test]
fn oauth_token_failure_classification_and_expiry() {
    assert_eq!(
        parse_token_response(
            StatusCode::SERVICE_UNAVAILABLE,
            br#"{"error":"invalid_grant"}"#,
            true,
        )
        .err()
        .unwrap()
        .code(),
        ErrorCode::OAuthUnavailable
    );
    assert_eq!(
        parse_token_response(
            StatusCode::BAD_REQUEST,
            br#"{"error":"invalid_client"}"#,
            true,
        )
        .err()
        .unwrap()
        .code(),
        ErrorCode::OAuthUnavailable
    );
    assert_eq!(
        parse_token_response(
            StatusCode::BAD_REQUEST,
            br#"{"error":"invalid_grant"}"#,
            false,
        )
        .err()
        .unwrap()
        .code(),
        ErrorCode::OAuthUnavailable
    );
    let mut tokens = parse_token_response(
        StatusCode::OK,
        br#"{"access_token":"example","token_type":"bearer","expires_in":3600}"#,
        true,
    )
    .ok()
    .unwrap();
    assert!(tokens.refresh_token.is_none());
    let now = Instant::now();
    let expires = tokens.access_token().refresh_at;
    assert!(expires >= now + Duration::from_secs(3540));
    assert!(expires < now + Duration::from_secs(3600));
}
