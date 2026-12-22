use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct CalDavRequest {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub if_match: Option<String>,
    pub if_none_match: Option<String>,
    pub body: Vec<u8>,
}

pub struct CalDavServer {
    pub base_url: String,
    pub root_der: Vec<u8>,
    requests: Arc<Mutex<Vec<CalDavRequest>>>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Clone, Copy)]
enum Mode {
    Ordinary,
    Password,
    OversizedListing,
    CrossOriginRedirect,
}

impl CalDavServer {
    pub async fn start() -> Self {
        Self::start_with_mode(Mode::Ordinary).await
    }

    #[allow(dead_code)]
    pub async fn start_with_password() -> Self {
        Self::start_with_mode(Mode::Password).await
    }

    pub async fn start_oversized() -> Self {
        Self::start_with_mode(Mode::OversizedListing).await
    }

    pub async fn start_cross_origin_redirect() -> Self {
        Self::start_with_mode(Mode::CrossOriginRedirect).await
    }

    async fn start_with_mode(mode: Mode) -> Self {
        let (acceptor, root_der) = tls_acceptor();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let captured = Arc::clone(&captured);
                tokio::spawn(async move {
                    let Ok(mut socket) = acceptor.accept(socket).await else {
                        return;
                    };
                    let Ok(request) = read_request(&mut socket).await else {
                        return;
                    };
                    let response = route(&request, mode);
                    captured.lock().unwrap().push(request);
                    let _ = socket.write_all(&response).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self {
            base_url: format!("https://localhost:{port}/dav/"),
            root_der,
            requests,
            task,
        }
    }

    pub fn requests(&self) -> Vec<CalDavRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for CalDavServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn route(request: &CalDavRequest, mode: Mode) -> Vec<u8> {
    let expected = match mode {
        // reader@example.test:calendar-password
        Mode::Password => "Basic cmVhZGVyQGV4YW1wbGUudGVzdDpjYWxlbmRhci1wYXNzd29yZA==",
        _ => "Bearer calendar-oauth-token",
    };
    assert_eq!(request.authorization.as_deref(), Some(expected));
    let body = match (request.method.as_str(), request.path.as_str()) {
        ("PROPFIND", "/book/") if String::from_utf8_lossy(&request.body).contains("getetag") => String::from(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/book/</d:href><d:propstat><d:prop><d:sync-token>abc</d:sync-token></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>/book/user.vcf</d:href><d:propstat><d:prop><d:getetag>"v1"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#
        ),
        ("PROPFIND", "/book/") => multistatus("/book/", r#"<d:resourcetype><d:collection/><a:addressbook xmlns:a="urn:ietf:params:xml:ns:carddav"/></d:resourcetype><d:displayname>People</d:displayname>"#),
        ("REPORT", "/book/") if String::from_utf8_lossy(&request.body).contains("addressbook-multiget") => multistatus("/book/user.vcf", r#"<d:getetag>"v1"</d:getetag><a:address-data xmlns:a="urn:ietf:params:xml:ns:carddav">BEGIN:VCARD
VERSION:3.0
UID:test-card
FN:Alice
EMAIL:alice@example.test
END:VCARD
</a:address-data>"#),
        ("REPORT", "/book/") => r#"<d:multistatus xmlns:d="DAV:"><d:sync-token>def</d:sync-token></d:multistatus>"#.to_owned(),
        ("PROPFIND", "/redirect/") => {
            return b"HTTP/1.1 301 Moved Permanently\r\nLocation: /dav/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        }
        ("PROPFIND", "/dav/" | "/.well-known/caldav")
            if matches!(mode, Mode::CrossOriginRedirect) =>
        {
            return b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:9/credential-sink\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        }
        ("PROPFIND", "/dav/") => multistatus(
            "/dav/",
            "<d:current-user-principal><d:href>/principals/person/</d:href></d:current-user-principal>",
        ),
        ("PROPFIND", "/principals/person/") => multistatus(
            "/principals/person/",
            "<c:calendar-home-set><d:href>/calendars/person/</d:href></c:calendar-home-set>",
        ),
        ("PROPFIND", "/calendars/person/") if matches!(mode, Mode::OversizedListing) => {
            return http_response(
                207,
                "Multi-Status",
                &vec![b'X'; 8 * 1024],
                "application/xml; charset=utf-8",
            );
        }
        ("PROPFIND", "/calendars/person/") => r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:cs="http://calendarserver.org/ns/">
 <d:response><d:href>/calendars/person/primary/</d:href><d:propstat><d:prop>
  <d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:displayname>Primary</d:displayname>
  <c:supported-calendar-component-set><c:comp name="VEVENT"/></c:supported-calendar-component-set>
  <d:current-user-privilege-set><d:privilege><d:write/></d:privilege></d:current-user-privilege-set>
  <cs:getctag>ctag-1</cs:getctag>
 </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
</d:multistatus>"#
            .to_owned(),
        ("PROPFIND", "/calendars/person/primary/") => {
            multistatus("/calendars/person/primary/", "<d:sync-token>token-1</d:sync-token>")
        }
        ("REPORT", "/calendars/person/primary/")
            if String::from_utf8_lossy(&request.body).contains("calendar-query") =>
        {
            let event = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:remote-1\r\nDTSTART:20261201T100000Z\r\nDTEND:20261201T110000Z\r\nSUMMARY:Remote meeting\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
            format!(
                r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:response><d:href>/calendars/person/primary/remote-1.ics</d:href><d:propstat><d:prop><d:getetag>"one"</d:getetag><c:calendar-data>{event}</c:calendar-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#
            )
        }
        ("REPORT", "/calendars/person/primary/") => {
            r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:sync-token>token-2</d:sync-token></d:multistatus>"#.to_owned()
        }
        ("PUT", path) if path.starts_with("/calendars/person/primary/") && path.ends_with(".ics") => {
            if !request.body.starts_with(b"BEGIN:VCALENDAR") {
                return http_response(400, "Bad Request", b"", "text/plain");
            }
            if request.if_none_match.as_deref() == Some("*") {
                return b"HTTP/1.1 201 Created\r\nETag: \"created\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
            }
            if request.if_match.as_deref() == Some("\"created\"") {
                return b"HTTP/1.1 204 No Content\r\nETag: \"edited\"\r\nConnection: close\r\n\r\n".to_vec();
            }
            return http_response(412, "Precondition Failed", b"", "text/plain");
        }
        ("DELETE", path) if path.ends_with(".ics") && request.if_match.as_deref() == Some("\"edited\"") => {
            return b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec();
        }
        _ => return http_response(404, "Not Found", b"not found", "text/plain"),
    };
    http_response(
        207,
        "Multi-Status",
        body.as_bytes(),
        "application/xml; charset=utf-8",
    )
}

fn multistatus(href: &str, property: &str) -> String {
    format!(
        r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:response><d:href>{href}</d:href><d:propstat><d:prop>{property}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#
    )
}

fn http_response(status: u16, reason: &str, body: &[u8], content_type: &str) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<CalDavRequest> {
    let mut bytes = Vec::new();
    let header_end = loop {
        let mut block = [0_u8; 4096];
        let count = stream.read(&mut block).await?;
        if count == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
        }
        bytes.extend_from_slice(&block[..count]);
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CalDAV fixture request exceeded limit",
            ));
        }
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let header = String::from_utf8_lossy(&bytes[..header_end]);
    let mut lines = header.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut first = first.split_whitespace();
    let method = first.next().unwrap_or_default().to_owned();
    let path = first.next().unwrap_or_default().to_owned();
    let mut content_length = 0_usize;
    let mut authorization = None;
    let mut if_match = None;
    let mut if_none_match = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse().unwrap_or(0);
        }
        if name.eq_ignore_ascii_case("authorization") {
            authorization = Some(value.trim().to_owned());
        }
        if name.eq_ignore_ascii_case("if-match") {
            if_match = Some(value.trim().to_owned());
        }
        if name.eq_ignore_ascii_case("if-none-match") {
            if_none_match = Some(value.trim().to_owned());
        }
    }
    if content_length > MAX_REQUEST_BYTES.saturating_sub(header_end) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "CalDAV fixture body exceeded limit",
        ));
    }
    while bytes.len() < header_end + content_length {
        let mut block = [0_u8; 4096];
        let count = stream.read(&mut block).await?;
        if count == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
        }
        bytes.extend_from_slice(&block[..count]);
    }
    Ok(CalDavRequest {
        method,
        path,
        authorization,
        if_match,
        if_none_match,
        body: bytes[header_end..header_end + content_length].to_vec(),
    })
}

fn tls_acceptor() -> (TlsAcceptor, Vec<u8>) {
    let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    let root = CertifiedIssuer::self_signed(root_params, KeyPair::generate().unwrap()).unwrap();
    let mut server_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().unwrap();
    let certificate = server_params.signed_by(&key, &root).unwrap();
    let tls = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(certificate.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .unwrap();
    (TlsAcceptor::from(Arc::new(tls)), root.der().to_vec())
}
