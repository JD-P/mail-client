use super::{
    operations,
    server::{outcome, reply, Reply},
    Access, MailClient,
};
use crate::remote_images::{RemoteImagePreference, RemoteImagePrompt, RemoteImagePromptAnswer};
use crate::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use hyper::StatusCode;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub(super) async fn dispatch(
    backend: &Backend,
    operation: &str,
    access: Access,
    local: bool,
    token: &super::Token,
    args: &[u8],
) -> Reply {
    if operation == "build/identity" {
        return outcome(Ok::<_, BackendError>(super::build_identity()));
    }
    if operation.starts_with("imap/") || operation.starts_with("caldav/") {
        return super::engines::dispatch(backend, operation, access, args).await;
    }
    if (operation.starts_with("oauth/") || matches!(
        operation, "accounts/change_connection" | "jmap/add_account" | "jmap/update_account"
    ))
        && access != Access::Admin
    {
        return reply(
            StatusCode::FORBIDDEN,
            &"Account administration permission required",
        );
    }
    macro_rules! arguments {
        ($ty:ty) => {
            match serde_json::from_slice::<$ty>(args) {
                Ok(value) => value,
                Err(_) => return reply(StatusCode::BAD_REQUEST, &"Invalid operation arguments"),
            }
        };
    }
    match operation {
        "accounts/change_connection" => {
            let (id, change, credential) = arguments!((AccountId, MailConnectionChange, WireCredential));
            outcome(backend.accounts().change_connection(id, change, credential.into_credential()).await)
        }
        "jmap/add_account" => {
            let (account, credential) = arguments!((NewJmapAccount, WireCredential));
            outcome(backend.jmap().add_account(account, credential.into_credential()).await)
        }
        "jmap/update_account" => {
            let (id, label, credential) = arguments!((AccountId, String, Option<WireCredential>));
            outcome(backend.jmap().update_account(id, label, credential.map(WireCredential::into_credential)).await)
        }
        "oauth/begin" | "oauth/begin_with_sender_name" => {
            let (config, setup, port) = arguments!((OAuthMailConfig, OAuthAccountSetup, u16));
            outcome(
                backend
                    .accounts()
                    .begin_frontend_oauth_mail(token.owner_tag(), config, setup, port)
                    .await,
            )
        }
        "oauth/finish" => {
            let (attempt, callback) = arguments!((uuid::Uuid, crate::oauth::ForwardedOAuthCode));
            outcome(
                backend
                    .accounts()
                    .finish_frontend_oauth_mail(token.owner_tag(), attempt, callback)
                    .await,
            )
        }
        "oauth/cancel" => {
            let (attempt,) = arguments!((uuid::Uuid,));
            backend
                .credentials()
                .cancel_frontend_oauth_mail(token.owner_tag(), attempt)
                .await;
            outcome(Ok(()))
        }
        "oauth/status" => outcome(
            backend
                .accounts()
                .oauth_mail_status(arguments!((AccountId,)).0)
                .await,
        ),
        "events/cursor" => outcome(backend.current_change_cursor().await),
        "events/changes_since" => {
            let (cursor, limit) = arguments!((ChangeCursor, usize));
            outcome(backend.events().changes_since(cursor, limit).await)
        }
        "reader/load" => outcome(load_reader(backend, arguments!((MessageId,)).0).await),
        "reader/metadata" => outcome(reader_metadata(backend, arguments!((MessageId,)).0).await),
        "reader/remote_image_preference" => outcome(
            backend
                .remote_image_preference(arguments!((MessageId,)).0)
                .await,
        ),
        "reader/enable_remote_images_once" if access != Access::ReadOnly => outcome(
            backend
                .enable_remote_images_once(arguments!((MessageId,)).0)
                .await,
        ),
        "reader/answer_remote_image_prompt" if access != Access::ReadOnly => {
            let (prompt, answer) = arguments!((RemoteImagePrompt, RemoteImagePromptAnswer));
            outcome(backend.answer_remote_image_prompt(&prompt, answer).await)
        }
        "mime/read_attachment" => {
            let (id, attachment, limit) = arguments!((MessageId, String, u64));
            let mut bytes = Vec::new();
            let result = backend
                .mime()
                .stream_attachment(id, &attachment, &mut bytes, limit.min(32 * 1024 * 1024))
                .await;
            outcome(result.map(|_| STANDARD.encode(bytes)))
        }
        "drafts/add_attachment" if access != Access::ReadOnly => {
            let (id, revision, attachment, encoded, limits) =
                arguments!((DraftId, u32, NewDraftAttachment, String, SendingLimits));
            let Ok(bytes) = STANDARD.decode(encoded) else {
                return reply(StatusCode::BAD_REQUEST, &"Invalid attachment encoding");
            };
            outcome(
                backend
                    .drafts()
                    .add_attachment(id, revision, attachment, &mut bytes.as_slice(), limits)
                    .await,
            )
        }
        "preferences/get" if local => outcome(
            backend
                .preferences()
                .get::<Value>(&arguments!((String,)).0)
                .await,
        ),
        "preferences/set" if local => {
            let (key, value) = arguments!((String, Value));
            outcome(backend.preferences().set(&key, &value).await)
        }
        "preferences/remove" if local => {
            outcome(backend.preferences().remove(&arguments!((String,)).0).await)
        }
        "local/credential_kind" if local || access == Access::Admin => {
            outcome(uses_oauth(backend, &arguments!((String,)).0).await)
        }
        "local/add_account" if local || access == Access::Admin => {
            let (account, credential) = arguments!((NewAccount, WireCredential));
            outcome(
                backend
                    .accounts()
                    .add_with_credential(account, credential.into_credential())
                    .await,
            )
        }
        "accounts/add_with_credential_and_sender_name" => {
            if !local && access != Access::Admin {
                return reply(
                    StatusCode::FORBIDDEN,
                    &"Account administration permission required",
                );
            }
            let (account, credential, sender_name) =
                arguments!((NewAccount, WireCredential, Option<String>));
            outcome(
                backend
                    .accounts()
                    .add_with_credential_and_sender_name(
                        account,
                        credential.into_credential(),
                        sender_name,
                    )
                    .await,
            )
        }
        "local/set_account_credential" if local || access == Access::Admin => {
            let (id, credential) = arguments!((AccountId, WireCredential));
            outcome(
                backend
                    .accounts()
                    .set_credential(id, credential.into_credential())
                    .await,
            )
        }
        "local/configure_smtp" if local || access == Access::Admin => {
            let (id, settings, credential) = arguments!((AccountId, SmtpSettings, WireCredential));
            outcome(
                backend
                    .sending()
                    .configure_smtp_with_credential(id, settings, credential.into_credential())
                    .await,
            )
        }
        "local/add_carddav_account" if local || access == Access::Admin => {
            let (name, url, username, credential) =
                arguments!((String, String, String, WireCredential));
            outcome(
                backend
                    .carddav()
                    .add_account(name, url, username, credential.into_credential())
                    .await,
            )
        }
        "local/add_calendar_account" if local || access == Access::Admin => {
            let (name, base_url, username, credential) =
                arguments!((String, String, String, WireCredential));
            outcome(
                backend
                    .calendar_accounts()
                    .add_with_credential(name, base_url, username, credential.into_credential())
                    .await,
            )
        }
        "local/set_calendar_credential" if local || access == Access::Admin => {
            let (id, credential) = arguments!((CalendarAccountId, WireCredential));
            outcome(
                backend
                    .calendar_accounts()
                    .set_credential(id, credential.into_credential())
                    .await,
            )
        }
        "local/import_secret_key" if local => {
            let (id, bytes, passphrase) = arguments!((AccountId, Vec<u8>, String));
            outcome(
                backend
                    .openpgp()
                    .import_software_secret_key(id, bytes, SecretValue::new(passphrase))
                    .await,
            )
        }
        "local/export_secret_key" if local => {
            let (id, fingerprint, passphrase) = arguments!((AccountId, String, String));
            outcome(
                backend
                    .openpgp()
                    .export_software_secret_key(id, &fingerprint, SecretValue::new(passphrase))
                    .await,
            )
        }
        "local/backup_profile" if local => outcome(
            backend
                .data_lifecycle()
                .backup_profile(arguments!((std::path::PathBuf,)).0)
                .await,
        ),
        "local/import_mail" if local => {
            let (path, format, folder, limits) = arguments!((
                std::path::PathBuf,
                MailExportFormat,
                Option<FolderId>,
                MailTransferLimits
            ));
            outcome(
                backend
                    .data_lifecycle()
                    .import_mail(path, format, folder, limits)
                    .await,
            )
        }
        "local/export_mail" if local => {
            let (selection, format, path, limits) = arguments!((
                MailSelection,
                MailExportFormat,
                std::path::PathBuf,
                MailTransferLimits
            ));
            outcome(
                backend
                    .data_lifecycle()
                    .export_mail(selection, format, path, limits)
                    .await,
            )
        }
        operation
            if operation.starts_with("local/")
                || operation.starts_with("preferences/")
                || matches!(
                    operation,
                    "reader/enable_remote_images_once"
                        | "reader/answer_remote_image_prompt"
                        | "drafts/add_attachment"
                ) =>
        {
            reply(StatusCode::FORBIDDEN, &"Operation not permitted")
        }
        _ => reply(StatusCode::NOT_FOUND, &"Unknown operation"),
    }
}

#[derive(Serialize, Deserialize)]
struct WireCredential {
    oauth: bool,
    value: String,
}

impl Drop for WireCredential {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.value);
    }
}

impl WireCredential {
    fn from_credential(value: ImapCredential) -> Self {
        match value {
            ImapCredential::Password(password) => Self {
                oauth: false,
                value: password.expose().to_owned(),
            },
            ImapCredential::OAuth2 { access_token } => Self {
                oauth: true,
                value: access_token.expose().to_owned(),
            },
        }
    }

    fn into_credential(mut self) -> ImapCredential {
        let value = SecretValue::new(std::mem::take(&mut self.value));
        if self.oauth {
            ImapCredential::OAuth2 {
                access_token: value,
            }
        } else {
            ImapCredential::Password(value)
        }
    }
}

async fn uses_oauth(backend: &Backend, reference: &str) -> Result<bool> {
    backend.credentials().uses_oauth(reference).await
}

type Reader = (Message, bool, RemoteImagePreference);

async fn load_reader(backend: &Backend, id: MessageId) -> Result<Reader> {
    let message = backend.messages().get(id).await?;
    let actionable = if message.summary.inbox_class == InboxClass::Cold {
        backend
            .threads()
            .work_state(message.summary.thread_id)
            .await?
            .actionable_once
    } else {
        false
    };
    let images = backend.remote_image_preference(id).await?;
    Ok((message, actionable, images))
}

async fn reader_metadata(
    backend: &Backend,
    id: MessageId,
) -> Result<(Option<WorkflowView>, Vec<UserTag>)> {
    let messages = backend.messages();
    let tags = backend.tags();
    tokio::try_join!(messages.workflow_for_message(id), tags.for_message(id))
}

impl MailClient {
    pub async fn build_identity(&self) -> Result<super::BuildIdentity> {
        match self {
            Self::Embedded(_) => Ok(super::build_identity()),
            Self::Http(http) => Ok(http
                .call_if_supported("build/identity", &())
                .await?
                .unwrap_or_else(|| super::BuildIdentity {
                    version: "legacy backend".into(),
                    commit: "unknown".into(),
                })),
        }
    }

    pub async fn load_reader(&self, id: MessageId) -> Result<Reader> {
        match self {
            Self::Embedded(backend) => load_reader(backend, id).await,
            Self::Http(http) => http.call("reader/load", &(id,)).await,
        }
    }

    pub async fn reader_metadata(
        &self,
        id: MessageId,
    ) -> Result<(Option<WorkflowView>, Vec<UserTag>)> {
        match self {
            Self::Embedded(backend) => reader_metadata(backend, id).await,
            Self::Http(http) => http.call("reader/metadata", &(id,)).await,
        }
    }

    pub async fn ingest(&self, input: IngestMessage) -> Result<MessageId> {
        self.messages().ingest(input).await
    }

    pub async fn ingest_batch(&self, input: Vec<IngestMessage>) -> Result<Vec<MessageId>> {
        self.messages().ingest_batch(input).await
    }

    pub async fn remote_image_preference(&self, id: MessageId) -> Result<RemoteImagePreference> {
        match self {
            Self::Embedded(backend) => backend.remote_image_preference(id).await,
            Self::Http(http) => http.call("reader/remote_image_preference", &(id,)).await,
        }
    }

    pub async fn enable_remote_images_once(
        &self,
        id: MessageId,
    ) -> Result<Option<RemoteImagePrompt>> {
        match self {
            Self::Embedded(backend) => backend.enable_remote_images_once(id).await,
            Self::Http(http) => http.call("reader/enable_remote_images_once", &(id,)).await,
        }
    }

    pub async fn answer_remote_image_prompt(
        &self,
        prompt: &RemoteImagePrompt,
        answer: RemoteImagePromptAnswer,
    ) -> Result<()> {
        match self {
            Self::Embedded(backend) => backend.answer_remote_image_prompt(prompt, answer).await,
            Self::Http(http) => {
                http.call("reader/answer_remote_image_prompt", &(prompt, answer))
                    .await
            }
        }
    }

    pub async fn credential_uses_oauth(&self, reference: &str) -> Result<bool> {
        match self {
            Self::Embedded(backend) => uses_oauth(backend, reference).await,
            Self::Http(http) => http.call("local/credential_kind", &(reference,)).await,
        }
    }

    pub async fn oauth_account_status(
        &self,
        account: AccountId,
    ) -> Result<Option<OAuthAccountStatus>> {
        match self {
            Self::Embedded(backend) => backend.accounts().oauth_mail_status(account).await,
            Self::Http(http) => Ok(http
                .call_if_supported("oauth/status", &(account,))
                .await?
                .flatten()),
        }
    }

    /// Connect or reconnect mail using the frontend machine's system browser.
    pub async fn connect_oauth_mail(
        &self,
        config: OAuthMailConfig,
        setup: OAuthAccountSetup,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<OAuthConnectedAccount> {
        if let Self::Http(http) = self {
            if !http.is_local() || setup.sender_name.is_some() {
                return connect_frontend_oauth(http, config, setup, cancel).await;
            }
        }
        let authorization = self
            .credentials()
            .begin_oauth_mail(config, setup.previous_reference.clone())
            .await?;
        let browser = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(BackendError::OAuthUnavailable("browser sign-in was cancelled")),
            result = authorization.open_browser() => result,
        };
        if let Err(error) = browser {
            let _ = self
                .credentials()
                .cancel_oauth_mail(authorization.attempt)
                .await;
            return Err(error);
        }
        let accounts = self.accounts();
        let finish = accounts.finish_oauth_mail(authorization.attempt, setup);
        tokio::pin!(finish);
        tokio::select! {
            result = &mut finish => result,
            _ = cancel.cancelled() => {
                let _ = self.credentials().cancel_oauth_mail(authorization.attempt).await;
                finish.await
            }
        }
    }

    pub fn preferences(&self) -> Preferences<'_> {
        Preferences(self)
    }
    pub fn events(&self) -> Events<'_> {
        Events(self)
    }
}

async fn connect_frontend_oauth(
    http: &super::HttpClient,
    config: OAuthMailConfig,
    setup: OAuthAccountSetup,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<OAuthConnectedAccount> {
    use crate::oauth::BrowserCallback;
    use std::time::Duration;
    use tokio::time::timeout;

    let callback = BrowserCallback::bind().await?;
    let provider = config.registration.provider;
    // Older backends would silently use the account label as the From name.
    let (operation, unsupported) = if setup.sender_name.is_some() {
        (
            "oauth/begin_with_sender_name",
            "update the mail backend to set a separate sender name",
        )
    } else {
        ("oauth/begin", "update the remote backend to use browser sign-in")
    };
    // Complete the begin request before acting on cancellation so a successful
    // response can always be cancelled using its attempt ID.
    let authorization: OAuthAuthorization = timeout(
        Duration::from_secs(20),
        http.call_if_supported(operation, &(config, setup, callback.port())),
    )
    .await
    .map_err(|_| {
        BackendError::OAuthUnavailable("the backend did not start browser sign-in in time")
    })??
    .ok_or(BackendError::OAuthUnavailable(unsupported))?;
    let cancel_attempt = || async {
        let _ = timeout(
            Duration::from_secs(5),
            http.call::<()>("oauth/cancel", &(authorization.attempt,)),
        )
        .await;
    };
    let response = tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(BackendError::OAuthUnavailable("browser sign-in was cancelled")),
        response = async {
            let state = callback.state_for(provider, &authorization)?;
            authorization.open_browser().await?;
            callback.wait(state).await
        } => response,
    };
    let code = match response {
        Ok(code) => code,
        Err(error) => {
            cancel_attempt().await;
            return Err(error);
        }
    };
    let arguments = (authorization.attempt, code);
    let finish = timeout(
        Duration::from_secs(30),
        http.call("oauth/finish", &arguments),
    );
    tokio::pin!(finish);
    let result = tokio::select! {
        result = &mut finish => result,
        _ = cancel.cancelled() => {
            cancel_attempt().await;
            finish.await
        }
    };
    result.map_err(|_| {
        BackendError::OAuthUnavailable("the backend did not finish browser sign-in in time")
    })?
}

pub struct Preferences<'a>(&'a MailClient);

impl Preferences<'_> {
    pub async fn get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        match self.0 {
            MailClient::Embedded(backend) => backend.preferences().get(key).await,
            MailClient::Http(http) => match &http.remote_profile {
                Some(profile) => profile.get(key),
                None => http.call("preferences/get", &(key,)).await,
            },
        }
    }

    pub async fn set<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        match self.0 {
            MailClient::Embedded(backend) => backend.preferences().set(key, value).await,
            MailClient::Http(http) => match &http.remote_profile {
                Some(profile) => profile.set(key, Some(serde_json::to_value(value)?)),
                None => http.call("preferences/set", &(key, value)).await,
            },
        }
    }

    pub async fn remove(&self, key: &str) -> Result<()> {
        match self.0 {
            MailClient::Embedded(backend) => backend.preferences().remove(key).await,
            MailClient::Http(http) => match &http.remote_profile {
                Some(profile) => profile.set(key, None),
                None => http.call("preferences/remove", &(key,)).await,
            },
        }
    }
}

pub struct Events<'a>(&'a MailClient);

impl Events<'_> {
    pub fn subscribe(&self) -> EventSubscription {
        match self.0 {
            MailClient::Embedded(backend) => backend.events().subscribe(),
            MailClient::Http(http) => {
                let http = http.clone();
                let (sender, receiver) = tokio::sync::broadcast::channel(1024);
                tokio::spawn(async move {
                    let mut cursor = http.call::<ChangeCursor>("events/cursor", &()).await.ok();
                    while sender.receiver_count() != 0 {
                        if let Some(since) = cursor {
                            if let Ok(changes) = http
                                .call::<Vec<BackendEvent>>("events/changes_since", &(since, 256))
                                .await
                            {
                                for event in changes {
                                    cursor = Some(ChangeCursor(event.sequence));
                                    let _ = sender.send(event);
                                }
                            }
                        } else {
                            cursor = http.call::<ChangeCursor>("events/cursor", &()).await.ok();
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                    }
                });
                EventSubscription { receiver }
            }
        }
    }
}

impl operations::Accounts<'_> {
    pub async fn change_connection(
        &self,
        id: AccountId,
        change: MailConnectionChange,
        credential: ImapCredential,
    ) -> Result<Account> {
        match self.0 {
            MailClient::Embedded(backend) => backend.accounts().change_connection(id, change, credential).await,
            MailClient::Http(http) => http
                .call_if_supported(
                    "accounts/change_connection",
                    &(id, change, WireCredential::from_credential(credential)),
                )
                .await?
                .ok_or_else(|| BackendError::InvalidInput(
                    "update the mail backend to change this account's connection".into(),
                )),
        }
    }

    pub async fn add_with_credential(
        &self,
        account: NewAccount,
        credential: ImapCredential,
    ) -> Result<Account> {
        match self.0 {
            MailClient::Embedded(backend) => {
                backend
                    .accounts()
                    .add_with_credential(account, credential)
                    .await
            }
            MailClient::Http(http) => {
                http.call(
                    "local/add_account",
                    &(account, WireCredential::from_credential(credential)),
                )
                .await
            }
        }
    }

    pub async fn add_with_credential_and_sender_name(
        &self,
        account: NewAccount,
        credential: ImapCredential,
        sender_name: Option<String>,
    ) -> Result<Account> {
        match self.0 {
            MailClient::Embedded(backend) => {
                backend
                    .accounts()
                    .add_with_credential_and_sender_name(account, credential, sender_name)
                    .await
            }
            MailClient::Http(http) => http
                .call_if_supported(
                    "accounts/add_with_credential_and_sender_name",
                    &(account, WireCredential::from_credential(credential), sender_name),
                )
                .await?
                .ok_or_else(|| {
                    BackendError::InvalidInput(
                        "update the mail backend to set a separate sender name".into(),
                    )
                }),
        }
    }

    pub async fn set_credential(
        &self,
        id: AccountId,
        credential: ImapCredential,
    ) -> Result<Account> {
        match self.0 {
            MailClient::Embedded(backend) => {
                backend.accounts().set_credential(id, credential).await
            }
            MailClient::Http(http) => {
                http.call(
                    "local/set_account_credential",
                    &(id, WireCredential::from_credential(credential)),
                )
                .await
            }
        }
    }
}

impl operations::JmapClient<'_> {
    pub async fn add_account(&self, account: NewJmapAccount, credential: ImapCredential) -> Result<Account> {
        match self.0 {
            MailClient::Embedded(backend) => backend.jmap().add_account(account, credential).await,
            MailClient::Http(http) => http.call("jmap/add_account", &(account, WireCredential::from_credential(credential))).await,
        }
    }

    pub async fn update_account(&self, id: AccountId, label: String, credential: Option<ImapCredential>) -> Result<Account> {
        match self.0 {
            MailClient::Embedded(backend) => backend.jmap().update_account(id, label, credential).await,
            MailClient::Http(http) => http.call("jmap/update_account", &(id, label, credential.map(WireCredential::from_credential))).await,
        }
    }
}

impl operations::Sending<'_> {
    pub async fn configure_smtp_with_credential(
        &self,
        id: AccountId,
        settings: SmtpSettings,
        credential: ImapCredential,
    ) -> Result<SmtpAccount> {
        match self.0 {
            MailClient::Embedded(backend) => {
                backend
                    .sending()
                    .configure_smtp_with_credential(id, settings, credential)
                    .await
            }
            MailClient::Http(http) => {
                http.call(
                    "local/configure_smtp",
                    &(id, settings, WireCredential::from_credential(credential)),
                )
                .await
            }
        }
    }
}

impl operations::CardDavClient<'_> {
    pub async fn add_account(
        &self,
        name: String,
        url: String,
        username: String,
        credential: ImapCredential,
    ) -> Result<CardDavId> {
        match self.0 {
            MailClient::Embedded(backend) => {
                backend
                    .carddav()
                    .add_account(name, url, username, credential)
                    .await
            }
            MailClient::Http(http) => {
                http.call(
                    "local/add_carddav_account",
                    &(
                        name,
                        url,
                        username,
                        WireCredential::from_credential(credential),
                    ),
                )
                .await
            }
        }
    }
}

impl operations::CalendarAccounts<'_> {
    pub async fn add_with_credential(
        &self,
        name: impl Into<String>,
        base_url: impl Into<String>,
        username: impl Into<String>,
        credential: ImapCredential,
    ) -> Result<CalendarAccount> {
        match self.0 {
            MailClient::Embedded(backend) => {
                backend
                    .calendar_accounts()
                    .add_with_credential(name, base_url, username, credential)
                    .await
            }
            MailClient::Http(http) => {
                http.call(
                    "local/add_calendar_account",
                    &(
                        name.into(),
                        base_url.into(),
                        username.into(),
                        WireCredential::from_credential(credential),
                    ),
                )
                .await
            }
        }
    }
    pub async fn set_credential(
        &self,
        id: CalendarAccountId,
        credential: ImapCredential,
    ) -> Result<CalendarAccount> {
        match self.0 {
            MailClient::Embedded(backend) => {
                backend
                    .calendar_accounts()
                    .set_credential(id, credential)
                    .await
            }
            MailClient::Http(http) => {
                http.call(
                    "local/set_calendar_credential",
                    &(id, WireCredential::from_credential(credential)),
                )
                .await
            }
        }
    }
}

impl operations::OpenPgp<'_> {
    pub async fn export_software_secret_key(
        &self,
        id: AccountId,
        fingerprint: &str,
        passphrase: SecretValue,
    ) -> Result<Vec<u8>> {
        if self.0.is_remote() {
            return Err(BackendError::InvalidInput(
                "Export software secret keys on the backend host".into(),
            ));
        }
        match self.0 {
            MailClient::Embedded(backend) => {
                backend
                    .openpgp()
                    .export_software_secret_key(id, fingerprint, passphrase)
                    .await
            }
            MailClient::Http(http) => {
                http.call(
                    "local/export_secret_key",
                    &(id, fingerprint, passphrase.expose()),
                )
                .await
            }
        }
    }

    pub async fn import_software_secret_key(
        &self,
        id: AccountId,
        bytes: Vec<u8>,
        passphrase: SecretValue,
    ) -> Result<OpenPgpSecretKeyProvider> {
        match self.0 {
            MailClient::Embedded(backend) => {
                backend
                    .openpgp()
                    .import_software_secret_key(id, bytes, passphrase)
                    .await
            }
            MailClient::Http(http) => {
                http.call("local/import_secret_key", &(id, bytes, passphrase.expose()))
                    .await
            }
        }
    }
}

impl operations::DataLifecycle<'_> {
    pub async fn backup_profile(&self, path: impl AsRef<Path>) -> Result<ProfileBackupReport> {
        match self.0 {
            MailClient::Embedded(backend) => backend.data_lifecycle().backup_profile(path).await,
            MailClient::Http(http) => http.call("local/backup_profile", &(path.as_ref(),)).await,
        }
    }
    pub async fn import_mail(
        &self,
        path: impl AsRef<Path>,
        format: MailExportFormat,
        folder: Option<FolderId>,
        limits: MailTransferLimits,
    ) -> Result<MailImportReport> {
        match self.0 {
            MailClient::Embedded(backend) => {
                backend
                    .data_lifecycle()
                    .import_mail(path, format, folder, limits)
                    .await
            }
            MailClient::Http(http) => {
                http.call(
                    "local/import_mail",
                    &(path.as_ref(), format, folder, limits),
                )
                .await
            }
        }
    }
    pub async fn export_mail(
        &self,
        selection: MailSelection,
        format: MailExportFormat,
        path: impl AsRef<Path>,
        limits: MailTransferLimits,
    ) -> Result<MailExportReport> {
        match self.0 {
            MailClient::Embedded(backend) => {
                backend
                    .data_lifecycle()
                    .export_mail(selection, format, path, limits)
                    .await
            }
            MailClient::Http(http) => {
                http.call(
                    "local/export_mail",
                    &(selection, format, path.as_ref(), limits),
                )
                .await
            }
        }
    }
}

impl operations::Mime<'_> {
    pub async fn stream_attachment<W: AsyncWrite + Unpin>(
        &self,
        id: MessageId,
        attachment: &str,
        writer: &mut W,
        limit: u64,
    ) -> Result<u64> {
        match self.0 {
            MailClient::Embedded(backend) => {
                backend
                    .mime()
                    .stream_attachment(id, attachment, writer, limit)
                    .await
            }
            MailClient::Http(http) => {
                let encoded: String = http
                    .call("mime/read_attachment", &(id, attachment, limit))
                    .await?;
                let bytes = STANDARD.decode(encoded).map_err(super::client::transport)?;
                writer
                    .write_all(&bytes)
                    .await
                    .map_err(super::client::transport)?;
                Ok(bytes.len() as u64)
            }
        }
    }
}

impl operations::Drafts<'_> {
    pub async fn add_attachment<R: AsyncRead + Unpin>(
        &self,
        id: DraftId,
        revision: u32,
        attachment: NewDraftAttachment,
        reader: &mut R,
        limits: SendingLimits,
    ) -> Result<Draft> {
        match self.0 {
            MailClient::Embedded(backend) => {
                backend
                    .drafts()
                    .add_attachment(id, revision, attachment, reader, limits)
                    .await
            }
            MailClient::Http(http) => {
                let limit = limits.max_attachment_bytes.min(40 * 1024 * 1024);
                let mut bytes = Zeroizing::new(Vec::new());
                reader
                    .take(limit.saturating_add(1))
                    .read_to_end(&mut bytes)
                    .await
                    .map_err(super::client::transport)?;
                if bytes.len() as u64 > limit {
                    return Err(BackendError::MessageTooLarge {
                        actual: bytes.len(),
                        limit: limit as usize,
                    });
                }
                let encoded = Zeroizing::new(STANDARD.encode(&*bytes));
                http.call(
                    "drafts/add_attachment",
                    &(id, revision, attachment, &*encoded, limits),
                )
                .await
            }
        }
    }
}
