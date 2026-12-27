use crate::{
    Account, AccountId, BackendError, ImapSecurity, ImapSettings, Result, SecretValue, SmtpAccount,
    SmtpAuthMethod, SmtpSecurity, SmtpSettings,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http_body_util::Full;
use hyper::{
    body::{Bytes, Incoming},
    header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST},
    server::conn::http1,
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};
use tokio_util::sync::CancellationToken;
use url::{form_urlencoded, Url};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
mod tests;

const CALLBACK_PATH: &str = "/oauth/callback";
const LOGIN_TIMEOUT: Duration = Duration::from_secs(180);
const TOKEN_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_TOKEN_RESPONSE: usize = 64 * 1024;
const MAX_PENDING_LOGINS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthProvider {
    Google,
    Microsoft,
}

impl OAuthProvider {
    pub fn label(self) -> &'static str {
        match self {
            Self::Google => "Google",
            Self::Microsoft => "Microsoft",
        }
    }

    pub fn imap_settings(self, username: String) -> ImapSettings {
        ImapSettings {
            host: self.imap_host().into(),
            port: 993,
            username,
            security: ImapSecurity::ImplicitTls,
        }
    }

    pub fn smtp_settings(self, username: String) -> SmtpSettings {
        let (host, port, security) = match self {
            Self::Google => ("smtp.gmail.com", 465, SmtpSecurity::ImplicitTls),
            Self::Microsoft => {
                let consumer = username.rsplit_once('@').is_some_and(|(_, domain)| {
                    ["outlook.com", "hotmail.com", "live.com", "msn.com"]
                        .iter()
                        .any(|value| domain.eq_ignore_ascii_case(value))
                });
                let host = if consumer {
                    "smtp-mail.outlook.com"
                } else {
                    "smtp.office365.com"
                };
                (host, 587, SmtpSecurity::StartTls)
            }
        };
        SmtpSettings {
            host: host.into(),
            port,
            username,
            security,
            auth: SmtpAuthMethod::XOAuth2,
        }
    }

    fn imap_host(self) -> &'static str {
        match self {
            Self::Google => "imap.gmail.com",
            Self::Microsoft => "outlook.office365.com",
        }
    }

    fn authorize_endpoint(self) -> &'static str {
        match self {
            Self::Google => "https://accounts.google.com/o/oauth2/v2/auth",
            Self::Microsoft => "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        }
    }

    fn token_endpoint(self) -> &'static str {
        match self {
            Self::Google => "https://oauth2.googleapis.com/token",
            Self::Microsoft => "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        }
    }

    fn scope(self, send: bool) -> &'static str {
        match (self, send) {
            (Self::Google, _) => "https://mail.google.com/",
            (Self::Microsoft, false) => "offline_access https://outlook.office.com/IMAP.AccessAsUser.All",
            (Self::Microsoft, true) => "offline_access https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send",
        }
    }
}

/// Registration details for a desktop OAuth application.
#[derive(Serialize, Deserialize)]
pub struct OAuthMailRegistration {
    pub provider: OAuthProvider,
    pub client_id: String,
    /// Google desktop registrations can supply their issued client secret.
    pub client_secret: Option<String>,
}

impl Drop for OAuthMailRegistration {
    fn drop(&mut self) {
        self.client_secret.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
pub struct OAuthMailConfig {
    pub registration: OAuthMailRegistration,
    pub imap: ImapSettings,
    pub smtp: Option<SmtpSettings>,
}

impl OAuthMailConfig {
    fn validate(&self) -> Result<()> {
        let registration = &self.registration;
        if !valid_token(&registration.client_id, 1024)
            || registration.client_secret.as_ref().is_some_and(|secret| {
                registration.provider != OAuthProvider::Google || !valid_token(secret, 4096)
            })
        {
            return Err(BackendError::InvalidInput(
                "enter a valid desktop OAuth client ID and, for Google, its client secret if required"
                    .into(),
            ));
        }
        let imap_host = registration.provider.imap_host();
        if !self.imap.host.eq_ignore_ascii_case(imap_host)
            || self.imap.port != 993
            || self.imap.security != ImapSecurity::ImplicitTls
            || self.imap.username.is_empty()
            || self
                .imap
                .username
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(BackendError::InvalidInput(format!(
                "use {imap_host}:993 with implicit TLS and your mailbox username for {} sign-in",
                registration.provider.label()
            )));
        }
        if let Some(smtp) = &self.smtp {
            let supported_server = match registration.provider {
                OAuthProvider::Google => {
                    smtp.host.eq_ignore_ascii_case("smtp.gmail.com")
                        && matches!(
                            (smtp.port, smtp.security),
                            (465, SmtpSecurity::ImplicitTls) | (587, SmtpSecurity::StartTls)
                        )
                }
                OAuthProvider::Microsoft => {
                    ["smtp.office365.com", "smtp-mail.outlook.com"]
                        .iter()
                        .any(|host| smtp.host.eq_ignore_ascii_case(host))
                        && smtp.port == 587
                        && smtp.security == SmtpSecurity::StartTls
                }
            };
            if !supported_server
                || smtp.username != self.imap.username
                || smtp.auth != SmtpAuthMethod::XOAuth2
            {
                return Err(BackendError::InvalidInput(format!(
                    "use a supported {} SMTP server with the same username as IMAP and OAuth authentication",
                    registration.provider.label()
                )));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OAuthAuthorization {
    pub attempt: Uuid,
    pub url: String,
}

impl OAuthAuthorization {
    /// Launch the provider sign-in on the frontend machine.
    pub async fn open_browser(&self) -> Result<()> {
        let endpoint = self.url.split('?').next();
        if ![OAuthProvider::Google, OAuthProvider::Microsoft]
            .iter()
            .any(|provider| endpoint == Some(provider.authorize_endpoint()))
        {
            return Err(BackendError::OAuthUnavailable(
                "invalid provider sign-in URL",
            ));
        }
        #[cfg(target_os = "windows")]
        let mut command = {
            let mut command = tokio::process::Command::new("rundll32.exe");
            command.arg("url.dll,FileProtocolHandler");
            command
        };
        #[cfg(target_os = "macos")]
        let mut command = tokio::process::Command::new("open");
        #[cfg(all(unix, not(target_os = "macos")))]
        let mut command = tokio::process::Command::new("xdg-open");
        let mut child = command
            .arg(&self.url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|_| BackendError::OAuthUnavailable("could not launch the default browser"))?;
        match timeout(Duration::from_millis(750), child.wait()).await {
            Err(_) => Ok(()),
            Ok(Ok(status)) if status.success() => Ok(()),
            _ => Err(BackendError::OAuthUnavailable(
                "the default browser could not open sign-in",
            )),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OAuthAccountSetup {
    pub account_id: Option<AccountId>,
    pub previous_reference: Option<String>,
    pub name: String,
    /// Display name for the initial sending identity. Blank uses only the address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_name: Option<String>,
    pub trusted_authserv_ids: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OAuthConnectedAccount {
    pub account: Account,
    pub smtp: Option<SmtpAccount>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OAuthAccountStatus {
    pub provider: OAuthProvider,
    pub client_id: String,
    pub reconnect_required: bool,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct OAuthGrant {
    pub(crate) config: OAuthMailConfig,
    pub(crate) refresh_token: String,
    pub(crate) reconnect_required: bool,
}

impl Drop for OAuthGrant {
    fn drop(&mut self) {
        self.refresh_token.zeroize();
    }
}

impl OAuthGrant {
    pub(crate) fn status(&self) -> OAuthAccountStatus {
        OAuthAccountStatus {
            provider: self.config.registration.provider,
            client_id: self.config.registration.client_id.clone(),
            reconnect_required: self.reconnect_required,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum MailDestination<'a> {
    Imap(&'a ImapSettings),
    Smtp(&'a SmtpSettings),
}

impl MailDestination<'_> {
    pub(crate) fn check(self, config: &OAuthMailConfig) -> Result<()> {
        let matches = match self {
            Self::Imap(settings) => settings == &config.imap,
            Self::Smtp(settings) => Some(settings) == config.smtp.as_ref(),
        };
        if matches {
            Ok(())
        } else {
            Err(BackendError::InvalidInput(
                "sign in again to authorize the changed mail connection settings".into(),
            ))
        }
    }
}

#[derive(Default)]
pub(crate) struct OAuthBroker {
    pending: Arc<Mutex<HashMap<Uuid, PendingLogin>>>,
    pub(crate) access: Mutex<HashMap<String, Arc<Mutex<OAuthAccessState>>>>,
    token_exchange: TokenExchange,
}

#[derive(Default)]
pub(crate) struct OAuthAccessState {
    pub(crate) token: Option<AccessToken>,
    pub(crate) retry_after: Option<Instant>,
}

impl OAuthBroker {
    #[cfg(test)]
    pub(crate) fn test_token_endpoint(&self, endpoint: String) {
        self.token_exchange.mock_endpoint.set(endpoint).unwrap();
    }

    pub(crate) async fn refresh(&self, grant: &OAuthGrant) -> Result<TokenResponse> {
        let mut form = TokenForm::new(&grant.config.registration);
        form.append("grant_type", "refresh_token");
        form.append("refresh_token", &grant.refresh_token);
        self.token_exchange
            .exchange(&grant.config.registration, form, true)
            .await
    }

    pub(crate) async fn begin(&self, config: OAuthMailConfig) -> Result<OAuthAuthorization> {
        let callback = BrowserCallback::bind().await?;
        let redirect_uri = callback.redirect_uri();
        let state = random_parameter()?;
        let expected = state.clone();
        self.begin_login(
            config,
            redirect_uri,
            state,
            async move { callback.receive(&expected).await },
            None,
        )
        .await
    }

    pub(crate) async fn begin_frontend(
        &self,
        owner: [u8; 32],
        config: OAuthMailConfig,
        setup: OAuthAccountSetup,
        port: u16,
    ) -> Result<OAuthAuthorization> {
        if port == 0 {
            return Err(BackendError::InvalidInput(
                "invalid browser callback port".into(),
            ));
        }
        let state = random_parameter()?;
        let (sender, receiver) = oneshot::channel();
        let remote = FrontendLogin {
            owner,
            state: state.clone(),
            response: Some((setup, sender)),
        };
        self.begin_login(
            config,
            redirect_uri(port),
            state,
            async move {
                receiver
                    .await
                    .map_err(|_| BackendError::OAuthUnavailable("browser sign-in was cancelled"))
            },
            Some(remote),
        )
        .await
    }

    async fn begin_login(
        &self,
        config: OAuthMailConfig,
        redirect_uri: String,
        state: Zeroizing<String>,
        callback: impl std::future::Future<Output = Callback> + Send + 'static,
        frontend: Option<FrontendLogin>,
    ) -> Result<OAuthAuthorization> {
        config.validate()?;
        let mut pending = self.pending.lock().await;
        pending.retain(|_, login| login.deadline > Instant::now());
        if pending.len() >= MAX_PENDING_LOGINS {
            return Err(BackendError::OAuthUnavailable(
                "too many sign-ins are in progress",
            ));
        }
        let verifier = random_parameter()?;
        let url = authorization_url(&config, &redirect_uri, &state, &verifier);
        let attempt = Uuid::new_v4();
        let cancellation = CancellationToken::new();
        let cancelled = cancellation.clone();
        let exchange = self.token_exchange.clone();
        let login = async move {
            let code = timeout(LOGIN_TIMEOUT, callback)
                .await
                .map_err(|_| BackendError::OAuthUnavailable("browser sign-in expired"))??;
            let mut form = TokenForm::new(&config.registration);
            form.append("grant_type", "authorization_code");
            form.append("redirect_uri", &redirect_uri);
            form.append("code", &code);
            form.append("code_verifier", &verifier);
            let mut tokens = exchange.exchange(&config.registration, form, false).await?;
            let refresh_token =
                tokens
                    .refresh_token
                    .take()
                    .ok_or(BackendError::OAuthUnavailable(
                        "the provider did not issue an offline grant",
                    ))?;
            let access_token = tokens.access_token();
            Ok((
                OAuthGrant {
                    config,
                    refresh_token,
                    reconnect_required: false,
                },
                access_token,
            ))
        };
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = cancelled.cancelled() => Err(BackendError::OAuthUnavailable("browser sign-in was cancelled")),
                result = login => result,
            }
        });
        let deadline = Instant::now() + LOGIN_TIMEOUT + TOKEN_TIMEOUT;
        pending.insert(
            attempt,
            PendingLogin {
                deadline,
                task: Some(task),
                cancellation,
                frontend,
            },
        );
        let pending = Arc::downgrade(&self.pending);
        tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            if let Some(pending) = pending.upgrade() {
                pending.lock().await.remove(&attempt);
            }
        });
        Ok(OAuthAuthorization { attempt, url })
    }

    pub(crate) async fn finish(&self, attempt: Uuid) -> Result<(OAuthGrant, AccessToken)> {
        let task = {
            let mut pending = self.pending.lock().await;
            pending_login(&mut pending, attempt, None)?.take_task()?
        };
        self.complete(attempt, task).await
    }

    pub(crate) async fn finish_frontend(
        &self,
        owner: [u8; 32],
        attempt: Uuid,
        mut callback: ForwardedOAuthCode,
    ) -> Result<(OAuthAccountSetup, OAuthGrant, AccessToken)> {
        let (setup, task) = {
            let mut pending = self.pending.lock().await;
            let login = pending_login(&mut pending, attempt, Some(&owner))?;
            let frontend = login.frontend.as_mut().expect("frontend login");
            if !bool::from(frontend.state.as_bytes().ct_eq(callback.state.as_bytes()))
                || !valid_token(&callback.code, 4096)
            {
                return Err(BackendError::InvalidInput(
                    "invalid browser callback".into(),
                ));
            }
            let (setup, sender) = frontend
                .response
                .take()
                .ok_or_else(completion_in_progress)?;
            let task = login.take_task()?;
            let _ = sender.send(Zeroizing::new(std::mem::take(&mut callback.code)));
            (setup, task)
        };
        let (grant, token) = self.complete(attempt, task).await?;
        Ok((setup, grant, token))
    }

    async fn complete(
        &self,
        attempt: Uuid,
        task: JoinHandle<Result<(OAuthGrant, AccessToken)>>,
    ) -> Result<(OAuthGrant, AccessToken)> {
        let result = task.await;
        if self.pending.lock().await.remove(&attempt).is_none() {
            return Err(BackendError::OAuthUnavailable(
                "browser sign-in was cancelled",
            ));
        }
        result.map_err(|_| BackendError::OAuthUnavailable("browser sign-in stopped"))?
    }

    pub(crate) async fn cancel(&self, attempt: Uuid) {
        self.cancel_owned(attempt, None).await;
    }

    pub(crate) async fn cancel_frontend(&self, owner: [u8; 32], attempt: Uuid) {
        self.cancel_owned(attempt, Some(&owner)).await;
    }

    async fn cancel_owned(&self, attempt: Uuid, owner: Option<&[u8; 32]>) {
        let mut pending = self.pending.lock().await;
        if pending
            .get(&attempt)
            .is_some_and(|login| login.owned_by(owner))
        {
            pending.remove(&attempt);
        }
    }
}

fn pending_login<'a>(
    pending: &'a mut HashMap<Uuid, PendingLogin>,
    attempt: Uuid,
    owner: Option<&[u8; 32]>,
) -> Result<&'a mut PendingLogin> {
    let login = pending
        .get_mut(&attempt)
        .filter(|login| login.owned_by(owner))
        .ok_or(BackendError::OAuthUnavailable(
            "browser sign-in is no longer pending",
        ))?;
    if login.deadline <= Instant::now() {
        return Err(BackendError::OAuthUnavailable("browser sign-in expired"));
    }
    Ok(login)
}

fn completion_in_progress() -> BackendError {
    BackendError::Conflict("browser sign-in is already being completed".into())
}

struct PendingLogin {
    deadline: Instant,
    task: Option<JoinHandle<Result<(OAuthGrant, AccessToken)>>>,
    cancellation: CancellationToken,
    frontend: Option<FrontendLogin>,
}

struct FrontendLogin {
    owner: [u8; 32],
    state: Zeroizing<String>,
    response: Option<(OAuthAccountSetup, oneshot::Sender<Zeroizing<String>>)>,
}

impl PendingLogin {
    fn owned_by(&self, owner: Option<&[u8; 32]>) -> bool {
        match (&self.frontend, owner) {
            (Some(frontend), Some(owner)) => bool::from(frontend.owner.ct_eq(owner)),
            (None, None) => true,
            _ => false,
        }
    }

    fn take_task(&mut self) -> Result<JoinHandle<Result<(OAuthGrant, AccessToken)>>> {
        self.task.take().ok_or_else(completion_in_progress)
    }
}

impl Drop for PendingLogin {
    fn drop(&mut self) {
        self.cancellation.cancel();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

fn random_parameter() -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| {
        BackendError::OAuthUnavailable("operating-system randomness is unavailable")
    })?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(&bytes[..])))
}

fn authorization_url(
    config: &OAuthMailConfig,
    redirect: &str,
    state: &str,
    verifier: &str,
) -> String {
    let provider = config.registration.provider;
    let mut url = Url::parse(provider.authorize_endpoint()).expect("static OAuth endpoint");
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
    let mut query = url.query_pairs_mut();
    query
        .append_pair("response_type", "code")
        .append_pair("client_id", &config.registration.client_id)
        .append_pair("login_hint", &config.imap.username)
        .append_pair("redirect_uri", redirect)
        .append_pair("scope", provider.scope(config.smtp.is_some()))
        .append_pair("state", state)
        .append_pair("code_challenge_method", "S256")
        .append_pair("code_challenge", &challenge);
    match provider {
        OAuthProvider::Google => query
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent"),
        OAuthProvider::Microsoft => query.append_pair("prompt", "select_account"),
    };
    drop(query);
    url.into()
}

type Callback = Result<Zeroizing<String>>;

/// The frontend binds this listener before asking its backend to start sign-in.
pub(crate) struct BrowserCallback {
    listener: TcpListener,
    port: u16,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ForwardedOAuthCode {
    code: String,
    state: String,
}

impl Drop for ForwardedOAuthCode {
    fn drop(&mut self) {
        self.code.zeroize();
        self.state.zeroize();
    }
}

fn redirect_uri(port: u16) -> String {
    format!("http://127.0.0.1:{port}{CALLBACK_PATH}")
}

impl BrowserCallback {
    pub(crate) async fn bind() -> Result<Self> {
        let unavailable = |_| BackendError::OAuthUnavailable("could not open the browser callback");
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(unavailable)?;
        let port = listener.local_addr().map_err(unavailable)?.port();
        Ok(Self { listener, port })
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    fn redirect_uri(&self) -> String {
        redirect_uri(self.port)
    }

    async fn receive(self, state: &str) -> Callback {
        receive_code(self.listener, &format!("127.0.0.1:{}", self.port), state).await
    }

    pub(crate) fn state_for(
        &self,
        provider: OAuthProvider,
        authorization: &OAuthAuthorization,
    ) -> Result<Zeroizing<String>> {
        let invalid = || BackendError::OAuthUnavailable("invalid provider sign-in URL");
        let url = Url::parse(&authorization.url).map_err(|_| invalid())?;
        if authorization.url.split('?').next() != Some(provider.authorize_endpoint())
            || url.fragment().is_some()
        {
            return Err(invalid());
        }
        let mut query = url.query_pairs();
        let (mut state, mut redirect) = (None, None);
        for (key, value) in &mut query {
            match key.as_ref() {
                "state"
                    if state.is_none()
                        && value.len() == 43
                        && value
                            .bytes()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'-') =>
                {
                    state = Some(Zeroizing::new(value.into_owned()));
                }
                "redirect_uri" if redirect.is_none() => redirect = Some(value),
                "state" | "redirect_uri" => return Err(invalid()),
                _ => {}
            }
        }
        if redirect.as_deref() != Some(self.redirect_uri().as_str()) {
            return Err(invalid());
        }
        state.ok_or_else(invalid)
    }

    pub(crate) async fn wait(self, mut state: Zeroizing<String>) -> Result<ForwardedOAuthCode> {
        let mut code = timeout(LOGIN_TIMEOUT, self.receive(&state))
            .await
            .map_err(|_| BackendError::OAuthUnavailable("browser sign-in expired"))??;
        Ok(ForwardedOAuthCode {
            code: std::mem::take(&mut *code),
            state: std::mem::take(&mut *state),
        })
    }
}

async fn receive_code(listener: TcpListener, authority: &str, state: &str) -> Callback {
    loop {
        let (stream, _) = listener.accept().await.map_err(|_| {
            BackendError::OAuthUnavailable("could not receive the browser callback")
        })?;
        let result = OnceLock::new();
        let handler = service_fn(|request: Request<Incoming>| {
            let callback = check_callback(&request, authority, state);
            let (status, message) = match callback {
                Some(Ok(_)) => (
                    StatusCode::OK,
                    "Sign-in response received. You can close this tab and return to Parr Mail.",
                ),
                Some(Err(_)) => (
                    StatusCode::OK,
                    "Sign-in was not completed. You can close this tab and return to Parr Mail.",
                ),
                None => (StatusCode::BAD_REQUEST, "Invalid Parr Mail sign-in callback."),
            };
            if let Some(callback) = callback {
                let _ = result.set(callback);
            }
            let response = Response::builder()
                .status(status)
                .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                .header(CACHE_CONTROL, "no-store")
                .header(
                    CONTENT_SECURITY_POLICY,
                    "default-src 'none'; frame-ancestors 'none'",
                )
                .header("Referrer-Policy", "no-referrer")
                .body(Full::new(Bytes::from_static(message.as_bytes())))
                .expect("static callback response");
            std::future::ready(Ok::<_, Infallible>(response))
        });
        let mut server = http1::Builder::new();
        server
            .keep_alive(false)
            .max_buf_size(8192)
            .header_read_timeout(None);
        let _ = timeout(
            Duration::from_secs(3),
            server.serve_connection(TokioIo::new(stream), handler),
        )
        .await;
        if let Some(callback) = result.into_inner() {
            return callback;
        }
    }
}

fn check_callback<B>(
    request: &Request<B>,
    authority: &str,
    expected_state: &str,
) -> Option<Callback> {
    let uri = request.uri();
    let mut hosts = request.headers().get_all(HOST).iter();
    if request.method() != Method::GET
        || uri.scheme().is_some()
        || uri.authority().is_some()
        || uri.path() != CALLBACK_PATH
        || hosts.next()?.as_bytes() != authority.as_bytes()
        || hosts.next().is_some()
    {
        return None;
    }
    let mut state = None;
    let mut code = None;
    let mut error = false;
    for (name, value) in form_urlencoded::parse(uri.query()?.as_bytes()) {
        match name.as_ref() {
            "state" if state.is_none() => state = Some(value),
            "code" if code.is_none() => code = Some(Zeroizing::new(value.into_owned())),
            "error" if !error && !value.is_empty() => error = true,
            "state" | "code" | "error" => return None,
            _ => {}
        }
    }
    if !bool::from(state?.as_bytes().ct_eq(expected_state.as_bytes())) {
        return None;
    }
    match (code, error) {
        (Some(code), false) if valid_token(&code, 4096) => Some(Ok(code)),
        (None, true) => Some(Err(BackendError::OAuthUnavailable(
            "browser sign-in was declined",
        ))),
        _ => None,
    }
}

struct TokenForm(Vec<(&'static str, Zeroizing<String>)>);

impl TokenForm {
    fn new(registration: &OAuthMailRegistration) -> Self {
        let mut form = Self(Vec::new());
        form.append("client_id", &registration.client_id);
        if let Some(secret) = &registration.client_secret {
            form.append("client_secret", secret);
        }
        form
    }

    fn append(&mut self, name: &'static str, value: &str) {
        self.0.push((name, Zeroizing::new(value.to_owned())));
    }

    fn encode(&self) -> String {
        let mut encoded = form_urlencoded::Serializer::new(String::new());
        encoded.extend_pairs(self.0.iter().map(|(name, value)| (*name, value.as_str())));
        encoded.finish()
    }
}

#[derive(Deserialize)]
pub(crate) struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
    pub(crate) refresh_token: Option<String>,
}

impl Drop for TokenResponse {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

impl TokenResponse {
    pub(crate) fn access_token(&mut self) -> AccessToken {
        let lifetime = self.expires_in.min(24 * 60 * 60);
        let usable_for = Duration::from_secs(lifetime - (lifetime / 10).min(60));
        AccessToken {
            value: SecretValue::new(std::mem::take(&mut self.access_token)),
            refresh_at: Instant::now() + usable_for,
        }
    }
}

pub(crate) struct AccessToken {
    pub(crate) value: SecretValue,
    pub(crate) refresh_at: Instant,
}

#[derive(Clone, Default)]
struct TokenExchange {
    #[cfg(test)]
    mock_endpoint: OnceLock<String>,
}

impl TokenExchange {
    async fn exchange(
        &self,
        registration: &OAuthMailRegistration,
        form: TokenForm,
        refresh: bool,
    ) -> Result<TokenResponse> {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let builder = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(TOKEN_TIMEOUT);
        let endpoint = registration.provider.token_endpoint();
        #[cfg(test)]
        let (builder, endpoint) = match self.mock_endpoint.get() {
            Some(endpoint) => (builder.https_only(false).no_proxy(), endpoint.as_str()),
            None => (builder, endpoint),
        };
        let client = builder.build().map_err(|_| {
            BackendError::OAuthUnavailable("could not initialize the provider connection")
        })?;
        exchange_at(&client, endpoint, form, refresh).await
    }
}

async fn exchange_at(
    client: &reqwest::Client,
    endpoint: &str,
    form: TokenForm,
    refresh: bool,
) -> Result<TokenResponse> {
    let mut response = client
        .post(endpoint)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form.encode())
        .send()
        .await
        .map_err(|_| BackendError::OAuthUnavailable("the provider could not be reached"))?;
    let status = response.status();
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| BackendError::OAuthUnavailable("the provider's response could not be read"))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_TOKEN_RESPONSE {
            return Err(BackendError::OAuthUnavailable(
                "the provider's response was too large",
            ));
        }
        body.extend_from_slice(&chunk);
    }
    parse_token_response(status, &body, refresh)
}

fn parse_token_response(status: StatusCode, body: &[u8], refresh: bool) -> Result<TokenResponse> {
    if !status.is_success() {
        #[derive(Deserialize)]
        struct ProviderError<'a> {
            error: &'a str,
        }
        let code = serde_json::from_slice::<ProviderError<'_>>(body)
            .ok()
            .map(|value| value.error);
        return match (status.as_u16(), code) {
            (400 | 401, Some("invalid_grant" | "interaction_required" | "consent_required"))
                if refresh =>
            {
                Err(BackendError::OAuthReconnectRequired)
            }
            (400 | 401, Some("invalid_client" | "unauthorized_client")) => Err(
                BackendError::OAuthUnavailable("the provider rejected the OAuth app registration"),
            ),
            (400 | 401, Some("invalid_grant")) => Err(BackendError::OAuthUnavailable(
                "the provider rejected the sign-in response",
            )),
            _ => Err(BackendError::OAuthUnavailable(
                "the provider could not issue an access token",
            )),
        };
    }
    let tokens: TokenResponse = serde_json::from_slice(body).map_err(|_| {
        BackendError::OAuthUnavailable("the provider returned an invalid token response")
    })?;
    if !tokens.token_type.eq_ignore_ascii_case("bearer")
        || tokens.expires_in == 0
        || !valid_token(&tokens.access_token, 16 * 1024)
        || tokens
            .refresh_token
            .as_ref()
            .is_some_and(|value| !valid_token(value, 16 * 1024))
    {
        return Err(BackendError::OAuthUnavailable(
            "the provider returned an invalid token response",
        ));
    }
    Ok(tokens)
}

fn valid_token(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && value.bytes().all(|byte| byte.is_ascii_graphic())
}
