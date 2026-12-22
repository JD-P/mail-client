//! The sandbox cannot consult a platform trust service or an HTTP proxy.
//! Run TLS and Hyper over the pinned TCP connection (macOS) or the inherited
//! account relay (Windows). The supervisor never parses a server response.

use super::{
    read_response, same_origin, validated_endpoint, Backend, BackendError,
    CalDavCredentialProvider, CalDavEngine, CalDavEngineConfig, CalDavHttpRequest,
    CalDavHttpResponse, CalDavTransport, ImapCredential, Result,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::future::BoxFuture;
use http_body_util::Full;
use hyper::{body::Bytes, header, Request, StatusCode};
use hyper_util::rt::TokioIo;
use std::{sync::Arc, time::Duration};
use tokio_rustls::{
    rustls::{
        crypto::ring,
        pki_types::{CertificateDer, ServerName},
        ClientConfig, RootCertStore,
    },
    TlsConnector,
};
use url::{Position, Url};
use zeroize::Zeroizing;

#[cfg(windows)]
type Route = crate::imap_worker::windows::ConnectionBroker;
#[cfg(not(windows))]
type Route = Vec<std::net::SocketAddr>;

struct DesktopTransport {
    origin: Url,
    tls: TlsConnector,
    route: Route,
}

impl CalDavEngine {
    pub(crate) fn new_desktop_worker(
        backend: Backend,
        credentials: Arc<dyn CalDavCredentialProvider>,
        config: CalDavEngineConfig,
        origin: Url,
        route: Route,
    ) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        if config.use_webpki_roots {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        for der in &config.additional_root_certificates_der {
            roots.add(CertificateDer::from(der.clone())).map_err(|_| {
                BackendError::InvalidInput("invalid additional CalDAV TLS root certificate".into())
            })?;
        }
        let tls = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| BackendError::CalDav("cannot initialize CalDAV TLS".into()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let transport = DesktopTransport {
            origin,
            tls: Arc::new(tls).into(),
            route,
        };
        Self::with_transport(backend, credentials, config, Arc::new(transport))
    }
}

impl CalDavTransport for DesktopTransport {
    fn execute<'a>(
        &'a self,
        request: CalDavHttpRequest,
        username: &'a str,
        credential: &'a ImapCredential,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<CalDavHttpResponse>> {
        Box::pin(async move {
            // One deadline covers every redirect, handshake and body read.
            tokio::time::timeout(timeout, self.send(request, username, credential))
                .await
                .map_err(|_| BackendError::CalDav("CalDAV HTTPS request timed out".into()))?
        })
    }
}

impl DesktopTransport {
    async fn send(
        &self,
        request: CalDavHttpRequest,
        username: &str,
        credential: &ImapCredential,
    ) -> Result<CalDavHttpResponse> {
        let mut headers = request.headers()?;
        let auth = match credential {
            ImapCredential::Password(secret) => {
                let basic = Zeroizing::new(format!("{username}:{}", secret.expose()));
                Zeroizing::new(format!("Basic {}", STANDARD.encode(basic.as_bytes())))
            }
            ImapCredential::OAuth2 { access_token } => {
                Zeroizing::new(format!("Bearer {}", access_token.expose()))
            }
        };
        let mut value = header::HeaderValue::from_str(&auth)
            .map_err(|_| BackendError::CalDav("invalid CalDAV authorization header".into()))?;
        value.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, value);
        let body = Bytes::from(request.body.unwrap_or_default());
        let mut url = request.url;
        for hop in 0..=5 {
            if !same_origin(&self.origin, &url) {
                return Err(BackendError::CalDav(
                    "CalDAV request attempted to leave the configured HTTPS origin".into(),
                ));
            }
            let mut req = Request::builder()
                .method(request.method.clone())
                .uri(&url[Position::BeforePath..])
                .header(
                    header::HOST,
                    &url[Position::BeforeHost..Position::AfterPort],
                )
                .header(
                    header::USER_AGENT,
                    concat!("lizard-mail/", env!("CARGO_PKG_VERSION")),
                )
                .header(header::CONNECTION, "close")
                .body(Full::new(body.clone()))
                .map_err(|_| BackendError::CalDav("invalid CalDAV HTTPS request".into()))?;
            req.headers_mut().extend(headers.clone());
            let name = ServerName::try_from(
                url.host_str()
                    .unwrap_or_default()
                    .trim_matches(['[', ']'])
                    .to_owned(),
            )
            .map_err(|_| BackendError::CalDav("invalid CalDAV TLS hostname".into()))?;
            #[cfg(windows)]
            let stream = self.route.connect_account().await;
            #[cfg(not(windows))]
            let stream = tokio::net::TcpStream::connect(self.route.as_slice()).await;
            let stream = stream
                .map_err(|e| BackendError::CalDav(format!("CalDAV connection failed: {e}")))?;
            let tls = self
                .tls
                .connect(name, stream)
                .await
                .map_err(|e| BackendError::CalDav(format!("CalDAV TLS failed: {e}")))?;
            let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
                .max_buf_size(32 * 1024)
                .handshake(TokioIo::new(tls))
                .await
                .map_err(|_| BackendError::CalDav("CalDAV HTTP handshake failed".into()))?;
            tokio::spawn(conn);
            let response = sender
                .send_request(req)
                .await
                .map_err(|e| BackendError::CalDav(format!("CalDAV HTTP request failed: {e}")))?;
            if matches!(
                response.status(),
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            ) {
                if hop == 5 {
                    return Err(BackendError::CalDav(
                        "CalDAV redirect chain exceeded five hops".into(),
                    ));
                }
                let target = response
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| url.join(v).ok())
                    .ok_or_else(|| BackendError::CalDav("invalid CalDAV redirect".into()))?;
                url = validated_endpoint(target.as_str())?;
                continue;
            }
            return read_response(
                response.map(reqwest::Body::wrap).into(),
                url,
                request.max_response_bytes,
            )
            .await;
        }
        unreachable!("the last redirect returns an error")
    }
}

// Exercise the same TLS and HTTP implementation on Unix test hosts, even
// when the host cannot launch the native macOS or Windows sandbox.
#[cfg(all(test, not(windows)))]
#[path = "../../../mail-gui/tests/support/caldav.rs"]
#[allow(dead_code)]
mod fixture;

#[cfg(all(test, not(windows)))]
mod tests {
    use super::fixture::CalDavServer;
    use super::*;
    use crate::{
        BackendConfig, CalendarEventDraft, CalendarMoment, CredentialStoragePolicy, SecretValue,
    };

    async fn setup(
        server: &CalDavServer,
        config: CalDavEngineConfig,
    ) -> (tempfile::TempDir, CalDavEngine, crate::CalendarAccountId) {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = BackendConfig::new(dir.path());
        settings.credential_storage = CredentialStoragePolicy::ProfileOnly;
        let backend = Backend::open(settings).await.unwrap();
        let origin = Url::parse(&server.base_url)
            .unwrap()
            .join("/redirect/")
            .unwrap();
        let account = backend
            .calendar_accounts()
            .add_with_credential(
                "Desktop test",
                origin.as_str(),
                "reader@example.test",
                ImapCredential::OAuth2 {
                    access_token: SecretValue::new("calendar-oauth-token"),
                },
            )
            .await
            .unwrap();
        let route = vec![([127, 0, 0, 1], origin.port().unwrap()).into()];
        let credentials = Arc::new(backend.credentials());
        let engine =
            CalDavEngine::new_desktop_worker(backend, credentials, config, origin, route).unwrap();
        (dir, engine, account.id)
    }

    fn config(server: &CalDavServer) -> CalDavEngineConfig {
        CalDavEngineConfig {
            additional_root_certificates_der: vec![server.root_der.clone()],
            use_webpki_roots: false,
            request_timeout_seconds: 4,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn carddav_desktop_tls_discovers_and_fetches_only_changed_cards() {
        let server = CalDavServer::start().await;
        let (_dir, engine, _) = setup(&server, config(&server)).await;
        let books = engine.backend.carddav();
        let id = books
            .add_account(
                "People".into(),
                server.base_url.replace("/dav/", "/book/"),
                "reader@example.test".into(),
                ImapCredential::OAuth2 {
                    access_token: SecretValue::new("calendar-oauth-token"),
                },
            )
            .await
            .unwrap();
        let endpoint = books.endpoint(id).await.unwrap();
        engine.run_carddav(endpoint.clone(), None).await.unwrap();
        engine.run_carddav(endpoint, None).await.unwrap();
        let data = books.directory().await.unwrap();
        assert_eq!(data.cards[0].emails[0].address, "alice@example.test");
        assert!(!data.cards[0].emails[0].trusted);
        let requests = server.requests();
        assert_eq!(
            requests
                .iter()
                .filter(|r| String::from_utf8_lossy(&r.body).contains("addressbook-multiget"))
                .count(),
            1
        );
        assert!(requests
            .iter()
            .any(|r| String::from_utf8_lossy(&r.body).contains("<d:sync-token>abc")));
    }

    #[tokio::test]
    async fn desktop_https_preserves_dav_methods_and_preconditions() {
        let server = CalDavServer::start().await;
        let (_dir, engine, id) = setup(&server, config(&server)).await;
        let calendar = engine.discover(id).await.unwrap().calendars[0].id;
        assert_eq!(engine.sync_calendar(calendar).await.unwrap().created, 1);
        let mut draft = CalendarEventDraft {
            uid: None,
            summary: "Fixture".into(),
            starts_at: Some(CalendarMoment::Date {
                value: "2026-12-09".parse().unwrap(),
            }),
            ends_at: Some(CalendarMoment::Date {
                value: "2026-12-10".parse().unwrap(),
            }),
            description: None,
            location: None,
            attendees: vec![],
            status: None,
            source_message_id: None,
        };
        let event = engine.create_event(calendar, draft.clone()).await.unwrap();
        draft.summary = "Changed".into();
        let edited = engine.update_event(event.id, draft).await.unwrap();
        assert_eq!(edited.etag.as_deref(), Some("\"edited\""));
        engine.delete_event(event.id).await.unwrap();
        let requests = server.requests();
        assert_eq!(requests[0].path, "/redirect/");
        assert_eq!(requests[1].path, "/dav/");
        assert_eq!(requests[1].method, "PROPFIND");
        assert_eq!(requests[1].body, requests[0].body);
        assert_eq!(
            requests.last().unwrap().if_match.as_deref(),
            Some("\"edited\"")
        );
    }

    #[tokio::test]
    async fn desktop_password_authentication_survives_same_origin_redirect() {
        let server = CalDavServer::start_with_password().await;
        let (_dir, engine, id) = setup(&server, config(&server)).await;
        engine
            .backend
            .calendar_accounts()
            .set_credential(
                id,
                ImapCredential::Password(SecretValue::new("calendar-password")),
            )
            .await
            .unwrap();
        assert_eq!(engine.discover(id).await.unwrap().calendars.len(), 1);
        let requests = server.requests();
        assert_eq!(requests[0].path, "/redirect/");
        assert_eq!(requests[1].path, "/dav/");
    }

    #[tokio::test]
    async fn desktop_enforces_origin_trust_roots_and_response_limits() {
        let server = CalDavServer::start_cross_origin_redirect().await;
        let (_dir, engine, id) = setup(&server, config(&server)).await;
        let error = engine.discover(id).await.unwrap_err().to_string();
        assert!(error.contains("configured HTTPS origin"), "{error}");
        assert!(server
            .requests()
            .iter()
            .all(|r| r.path != "/credential-sink"));

        let server = CalDavServer::start_oversized().await;
        let (_dir, engine, id) = setup(&server, CalDavEngineConfig::default()).await;
        let error = engine.discover(id).await.unwrap_err().to_string();
        assert!(error.contains("TLS failed"), "{error}");
        assert!(server.requests().is_empty());
        let mut small = config(&server);
        small.max_xml_response_bytes = 4096;
        let (_dir, engine, id) = setup(&server, small).await;
        let error = engine.discover(id).await.unwrap_err().to_string();
        assert!(error.contains("4096-byte limit"), "{error}");
    }
}
