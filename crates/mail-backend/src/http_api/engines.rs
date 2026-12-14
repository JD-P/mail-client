use super::{
    server::{outcome, reply},
    Access, HttpClient, MailClient,
};
use crate::*;
use hyper::StatusCode;
use tokio_util::sync::CancellationToken;

pub enum ImapClient {
    Isolated(IsolatedImapAccountEngine),
    Embedded(ImapAccountEngine),
    Http(HttpClient),
}

pub enum CalDavClient {
    Isolated(IsolatedCalDavEngine),
    Embedded(CalDavEngine),
    Http(HttpClient),
}

pub struct SmtpClient(Option<SmtpEngine>);

impl MailClient {
    pub async fn remote_account_state(&self, account: &Account) -> Result<Option<ImapAccountSyncState>> {
        match account.kind {
            AccountKind::Jmap => self.jmap().state(account.id).await.map(Some),
            AccountKind::Imap => self
                .managed_imap_account_engine_in_process(Default::default())?
                .state(account.id)
                .await
                .map(Some),
            _ => Ok(None),
        }
    }

    pub async fn remote_mailbox_states(&self, account: &Account) -> Result<Vec<ImapMailboxSyncState>> {
        match account.kind {
            AccountKind::Jmap => self.jmap().mailbox_states(account.id).await,
            AccountKind::Imap => self
                .managed_imap_account_engine_in_process(Default::default())?
                .mailbox_states(account.id)
                .await,
            _ => Ok(Vec::new()),
        }
    }

    pub async fn create_remote_mailbox(&self, account: AccountId, name: String) -> Result<Folder> {
        if self.accounts().get(account).await?.kind == AccountKind::Jmap {
            self.jmap().create_mailbox(account, name).await
        } else {
            self.managed_imap_account_engine(Default::default())?.create_mailbox(account, name).await
        }
    }

    pub async fn rename_remote_mailbox(&self, account: AccountId, folder: FolderId, name: String) -> Result<Folder> {
        if self.accounts().get(account).await?.kind == AccountKind::Jmap {
            self.jmap().rename_mailbox(account, folder, name).await
        } else {
            self.managed_imap_account_engine(Default::default())?.rename_mailbox(account, folder, name).await
        }
    }

    pub async fn delete_remote_mailbox(&self, account: AccountId, folder: FolderId, disposition: FolderDeleteDisposition) -> Result<()> {
        if self.accounts().get(account).await?.kind == AccountKind::Jmap {
            self.jmap().delete_mailbox(account, folder).await
        } else {
            self.managed_imap_account_engine(Default::default())?.delete_mailbox_with_disposition(account, folder, disposition).await
        }
    }

    pub async fn subscribe_remote_mailbox(&self, account: AccountId, folder: FolderId, subscribed: bool) -> Result<()> {
        if self.accounts().get(account).await?.kind == AccountKind::Jmap {
            self.jmap().set_mailbox_subscription(account, folder, subscribed).await
        } else {
            self.managed_imap_account_engine(Default::default())?.set_mailbox_subscription(account, folder, subscribed).await
        }
    }

    pub async fn fetch_remote_message_content(&self, id: MessageId) -> Result<MessageContentStatus> {
        let jmap = match self {
            Self::Embedded(backend) => backend.jmap().owns_message(id).await?,
            Self::Http(http) => http.call_if_supported::<bool>("jmap/owns_message", &(id,)).await?.unwrap_or(false),
        };
        if jmap {
            self.jmap().fetch_message_content(id).await
        } else {
            self.managed_imap_account_engine(Default::default())?.fetch_message_content(id).await
        }
    }

    pub fn managed_imap_account_engine(
        &self,
        config: ImapAccountEngineConfig,
    ) -> Result<ImapClient> {
        match self {
            Self::Embedded(backend) => Ok(ImapClient::Isolated(
                backend.managed_imap_account_engine(config)?,
            )),
            Self::Http(http) => Ok(ImapClient::Http(http.clone())),
        }
    }

    pub fn managed_imap_account_engine_in_process(
        &self,
        config: ImapAccountEngineConfig,
    ) -> Result<ImapClient> {
        match self {
            Self::Embedded(backend) => Ok(ImapClient::Embedded(
                backend.managed_imap_account_engine_in_process(config)?,
            )),
            Self::Http(http) => Ok(ImapClient::Http(http.clone())),
        }
    }

    pub fn managed_caldav_engine(&self, config: CalDavEngineConfig) -> Result<CalDavClient> {
        self.managed_caldav_engine_with_isolation(config, CalDavIsolationConfig::default())
    }

    pub fn managed_caldav_engine_with_isolation(
        &self,
        config: CalDavEngineConfig,
        isolation: CalDavIsolationConfig,
    ) -> Result<CalDavClient> {
        match self {
            Self::Embedded(backend) => Ok(CalDavClient::Isolated(
                backend.managed_caldav_engine_with_isolation(config, isolation)?,
            )),
            Self::Http(http) => Ok(CalDavClient::Http(http.clone())),
        }
    }

    pub fn managed_caldav_engine_in_process(
        &self,
        config: CalDavEngineConfig,
    ) -> Result<CalDavClient> {
        match self {
            Self::Embedded(backend) => Ok(CalDavClient::Embedded(
                backend.managed_caldav_engine_in_process(config)?,
            )),
            Self::Http(http) => Ok(CalDavClient::Http(http.clone())),
        }
    }

    pub async fn managed_smtp_engine(&self, config: SmtpEngineConfig) -> Result<SmtpClient> {
        let engine = match self {
            Self::Embedded(backend) => Some(backend.managed_smtp_engine(config).await?),
            Self::Http(_) => None,
        };
        Ok(SmtpClient(engine))
    }
}

impl SmtpClient {
    pub async fn run(&self, cancellation: CancellationToken) -> Result<()> {
        match &self.0 {
            Some(engine) => engine.run(cancellation).await,
            None => {
                cancellation.cancelled().await;
                Ok(())
            }
        }
    }
}

macro_rules! engine_operations {
    ($($prefix:literal $wrapper:ident $engine:ident {
        $($method:ident ($($arg:ident: $ty:ty),*) -> $out:ty;)*
    })*) => {
        $(impl $wrapper {
            $(pub async fn $method(&self, $($arg: $ty),*) -> Result<$out> {
                match self {
                    Self::Isolated(engine) => engine.$method($($arg),*).await,
                    Self::Embedded(engine) => engine.$method($($arg),*).await,
                    Self::Http(http) => http.call(concat!($prefix, "/", stringify!($method)), &($($arg,)* )).await,
                }
            })*
        })*

        pub(super) async fn dispatch(backend: &Backend, operation: &str, access: Access, args: &[u8]) -> super::server::Reply {
            if access == Access::ReadOnly && !matches!(operation, "imap/state" | "imap/mailbox_states") {
                return reply(StatusCode::FORBIDDEN, &"Write permission required");
            }
            match operation {
                $($(concat!($prefix, "/", stringify!($method)) => {
                    let Ok(($($arg,)*)) = serde_json::from_slice::<($($ty,)*)>(args) else {
                        return reply(StatusCode::BAD_REQUEST, &"Invalid operation arguments");
                    };
                    outcome(match backend.$engine(Default::default()) {
                        Ok(engine) => engine.$method($($arg),*).await,
                        Err(error) => Err(error),
                    })
                },)*)*
                "imap/initial_import" => {
                    let Ok((id, step)) = serde_json::from_slice::<(AccountId, InitialImportStep)>(args) else {
                        return reply(StatusCode::BAD_REQUEST, &"Invalid initial import arguments");
                    };
                    outcome(match backend.managed_imap_account_engine(Default::default()) {
                        Ok(engine) => engine.initial_import(id, step).await,
                        Err(error) => Err(error),
                    })
                }
                _ => reply(StatusCode::NOT_FOUND, &"Unknown operation"),
            }
        }
    }
}

engine_operations! {
    "imap" ImapClient managed_imap_account_engine {
        state(id: AccountId) -> ImapAccountSyncState;
        mailbox_states(id: AccountId) -> Vec<ImapMailboxSyncState>;
        sync_once(id: AccountId) -> ImapAccountSyncReport;
        create_mailbox(id: AccountId, name: String) -> Folder;
        rename_mailbox(id: AccountId, folder_id: FolderId, name: String) -> Folder;
        delete_mailbox(id: AccountId, folder_id: FolderId) -> ();
        delete_mailbox_with_disposition(id: AccountId, folder_id: FolderId, disposition: FolderDeleteDisposition) -> ();
        set_mailbox_subscription(id: AccountId, folder_id: FolderId, subscribed: bool) -> ();
        fetch_message_content(id: MessageId) -> MessageContentStatus;
    }
    "caldav" CalDavClient managed_caldav_engine {
        discover(id: CalendarAccountId) -> CalendarDiscoveryReport;
        sync_calendar(id: CalendarId) -> CalendarSyncReport;
        create_event(id: CalendarId, draft: CalendarEventDraft) -> CalendarEvent;
        update_event(id: CalendarEventId, draft: CalendarEventDraft) -> CalendarEvent;
        delete_event(id: CalendarEventId) -> ();
    }
}

impl ImapClient {
    pub async fn initial_import(
        &self,
        id: AccountId,
        step: InitialImportStep,
    ) -> Result<InitialImportReport> {
        match self {
            Self::Http(http) => http.call("imap/initial_import", &(id, step)).await,
            Self::Isolated(engine) => engine.initial_import(id, step).await,
            Self::Embedded(_) => Err(BackendError::InvalidInput(
                "Initial import requires the isolated IMAP worker".into(),
            )),
        }
    }
}
