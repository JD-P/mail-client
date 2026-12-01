use base64::{engine::general_purpose::STANDARD, Engine as _};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

#[derive(Debug)]
pub struct SmtpTranscript {
    pub oauth_user: String,
    pub oauth_token: String,
    pub mail_from: String,
    pub recipients: Vec<String>,
    pub raw: Vec<u8>,
}

pub struct SmtpOAuthServer {
    pub port: u16,
    pub root_der: Vec<u8>,
    task: tokio::task::JoinHandle<SmtpTranscript>,
}

impl SmtpOAuthServer {
    pub async fn start() -> Self {
        let (acceptor, root_der) = tls_acceptor();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"220 fixture ESMTP\r\n").await.unwrap();
            assert!(read_line(&mut socket).await.starts_with("EHLO "));
            socket
                .write_all(b"250-fixture\r\n250-STARTTLS\r\n250 SIZE 67108864\r\n")
                .await
                .unwrap();
            assert_eq!(read_line(&mut socket).await, "STARTTLS");
            socket.write_all(b"220 begin TLS\r\n").await.unwrap();
            let mut socket = acceptor.accept(socket).await.unwrap();
            assert!(read_line(&mut socket).await.starts_with("EHLO "));
            socket
                .write_all(
                    b"250-fixture\r\n250-AUTH XOAUTH2 OAUTHBEARER\r\n250-SMTPUTF8\r\n250 SIZE 67108864\r\n",
                )
                .await
                .unwrap();
            let auth = read_line(&mut socket).await;
            let encoded = auth
                .strip_prefix("AUTH XOAUTH2 ")
                .expect("client must select XOAUTH2");
            let decoded = String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap();
            let mut oauth_user = String::new();
            let mut oauth_token = String::new();
            for field in decoded.split('\u{1}') {
                if let Some(value) = field.strip_prefix("user=") {
                    oauth_user = value.to_owned();
                }
                if let Some(value) = field.strip_prefix("auth=Bearer ") {
                    oauth_token = value.to_owned();
                }
            }
            socket.write_all(b"235 authenticated\r\n").await.unwrap();
            let mail = read_line(&mut socket).await;
            assert!(mail.starts_with("MAIL FROM:<") && mail.contains("> SIZE="));
            let mail_from = mail
                .trim_start_matches("MAIL FROM:<")
                .split_once('>')
                .unwrap()
                .0
                .to_owned();
            socket.write_all(b"250 sender ok\r\n").await.unwrap();
            let mut recipients = Vec::new();
            loop {
                let line = read_line(&mut socket).await;
                if line == "DATA" {
                    break;
                }
                recipients.push(
                    line.strip_prefix("RCPT TO:<")
                        .and_then(|line| line.strip_suffix('>'))
                        .expect("valid recipient command")
                        .to_owned(),
                );
                socket.write_all(b"250 recipient ok\r\n").await.unwrap();
            }
            socket.write_all(b"354 send message\r\n").await.unwrap();
            let mut raw = Vec::new();
            loop {
                let line = read_line_bytes(&mut socket).await;
                if line == b".\r\n" {
                    break;
                }
                if line.starts_with(b"..") {
                    raw.extend_from_slice(&line[1..]);
                } else {
                    raw.extend_from_slice(&line);
                }
            }
            socket
                .write_all(b"250 queued as gui-fixture\r\n")
                .await
                .unwrap();
            if read_line(&mut socket).await == "QUIT" {
                let _ = socket.write_all(b"221 goodbye\r\n").await;
            }
            SmtpTranscript {
                oauth_user,
                oauth_token,
                mail_from,
                recipients,
                raw,
            }
        });
        Self {
            port,
            root_der,
            task,
        }
    }

    pub async fn finish(self) -> SmtpTranscript {
        self.task.await.unwrap()
    }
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
    let tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    (TlsAcceptor::from(Arc::new(tls)), root.der().to_vec())
}

async fn read_line<S: AsyncRead + Unpin>(stream: &mut S) -> String {
    let bytes = read_line_bytes(stream).await;
    String::from_utf8(bytes[..bytes.len() - 2].to_vec()).unwrap()
}

async fn read_line_bytes<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut line = Vec::new();
    loop {
        let byte = stream.read_u8().await.unwrap();
        line.push(byte);
        assert!(line.len() <= 128 * 1024, "SMTP fixture line exceeded limit");
        if line.ends_with(b"\r\n") {
            return line;
        }
    }
}
