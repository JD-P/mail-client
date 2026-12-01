use chrono::{Local, TimeZone, Utc};
use iced::{
    alignment, border, time,
    widget::{
        button, column, container, horizontal_rule, image as image_widget, row, scrollable, text,
        text_editor, text_input, Space,
    },
    Background, Border, Color, Element, Length, Padding, Shadow, Size, Subscription, Task, Theme,
};
use lizard::runtime::{render_isolated, RenderJob};
use lizard_mail_backend::{
    Account, AccountId, AccountKind, Backend, BackendConfig, Contact, ContactId,
    ContactMessageGroup, ContactMessageGroupFilter, DkimAuthenticationStatus, DkimSignatureStatus,
    Draft, DraftAttachmentDisposition, DraftContent, DraftId, DraftStatus, FindingPresentation,
    FindingSeverity, Folder, FolderId, ImapAccountEngineConfig, ImapAccountSyncReport,
    ImapAccountSyncState, ImapAccountSyncStatus, ImapCredential, ImapSecurity, ImapSettings,
    InboxClass, MailTask, MailTaskStatus, Message, MessageFilter, MessageId, MessageSummary,
    NewAccount, NewDraftAttachment, NewMailTask, ReplyAudience, SearchRequest, SendingLimits,
    SmtpAccount, SmtpAuthMethod, SmtpEngineConfig, SmtpSecurity, SmtpSettings, Submission,
    SubmissionId, SubmissionStatus, ThreadId, ThreadWorkStatus, WarmRoute, WorkflowView,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    env, fmt,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const MAX_LIST_MESSAGES: usize = 500;
const MAX_OPEN_TABS: usize = 8;
const RENDER_WIDTH: u32 = 920;
const RENDER_HEIGHT: u32 = 3_200;

const CANVAS: Color = Color::from_rgb(0.047, 0.059, 0.078);
const SIDEBAR: Color = Color::from_rgb(0.067, 0.082, 0.110);
const LIST_BG: Color = Color::from_rgb(0.078, 0.098, 0.129);
const READER_CHROME: Color = Color::from_rgb(0.055, 0.067, 0.090);
const PAPER: Color = Color::from_rgb(0.969, 0.957, 0.925);
const INK: Color = Color::from_rgb(0.105, 0.118, 0.137);
const MUTED: Color = Color::from_rgb(0.56, 0.60, 0.67);
const LINE: Color = Color::from_rgb(0.145, 0.169, 0.208);
const ACTION: Color = Color::from_rgb(0.88, 0.20, 0.27);
const FYI: Color = Color::from_rgb(0.94, 0.55, 0.20);
const COLD: Color = Color::from_rgb(0.20, 0.52, 0.93);
const SPAM: Color = Color::from_rgb(0.69, 0.49, 0.87);
const SUCCESS: Color = Color::from_rgb(0.21, 0.68, 0.47);
const DANGER: Color = Color::from_rgb(0.83, 0.14, 0.18);

pub fn run() -> iced::Result {
    let profile = profile_from_args();
    iced::application("Lizard Mail", update, view)
        .theme(|_| Theme::Dark)
        .antialiasing(true)
        .window_size(Size::new(1_480.0, 920.0))
        .centered()
        .subscription(subscription)
        .run_with(move || App::new(profile))
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Queue {
    Action,
    Fyi,
    Cold,
    Spam,
}

impl Queue {
    const ALL: [Self; 4] = [Self::Action, Self::Fyi, Self::Cold, Self::Spam];

    const fn label(self) -> &'static str {
        match self {
            Self::Action => "Action",
            Self::Fyi => "FYI",
            Self::Cold => "Cold",
            Self::Spam => "Spam",
        }
    }

    const fn workflow(self) -> WorkflowView {
        match self {
            Self::Action => WorkflowView::WarmAction,
            Self::Fyi => WorkflowView::WarmFyi,
            Self::Cold => WorkflowView::ColdReview,
            Self::Spam => WorkflowView::SpamQuarantine,
        }
    }

    const fn accent(self) -> Color {
        match self {
            Self::Action => ACTION,
            Self::Fyi => FYI,
            Self::Cold => COLD,
            Self::Spam => SPAM,
        }
    }

    const fn subtitle(self) -> &'static str {
        match self {
            Self::Action => "People you know, asking something of you",
            Self::Fyi => "Known senders, without an implied obligation",
            Self::Cold => "Unknown senders — verify the address before acting",
            Self::Spam => "Likely junk — rescue only what belongs",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ViewMode {
    Inbox,
    People,
    Tasks,
}

impl ViewMode {
    const fn label(self) -> &'static str {
        match self {
            Self::Inbox => "Inbox",
            Self::People => "People",
            Self::Tasks => "To-do",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Screen {
    Mail,
    Accounts,
    AccountEdit,
    ComposeAccount,
    Compose,
    ComposeReview,
    Outgoing(OutgoingView),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutgoingView {
    Drafts,
    Outbox,
    Sent,
}

impl OutgoingView {
    const fn label(self) -> &'static str {
        match self {
            Self::Drafts => "Drafts",
            Self::Outbox => "Outbox",
            Self::Sent => "Sent",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AccountAuthentication {
    Password,
    OAuthAccessToken,
}

impl AccountAuthentication {
    const fn label(self) -> &'static str {
        match self {
            Self::Password => "Password / app password",
            Self::OAuthAccessToken => "OAuth access token",
        }
    }

    fn credential(self, secret: String) -> ImapCredential {
        match self {
            Self::Password => {
                ImapCredential::Password(lizard_mail_backend::SecretValue::new(secret))
            }
            Self::OAuthAccessToken => ImapCredential::OAuth2 {
                access_token: lizard_mail_backend::SecretValue::new(secret),
            },
        }
    }
}

#[derive(Clone)]
struct AccountEditor {
    account_id: Option<AccountId>,
    name: String,
    username: String,
    imap_host: String,
    imap_port: String,
    imap_security: ImapSecurity,
    authentication: AccountAuthentication,
    original_authentication: Option<AccountAuthentication>,
    secret: Zeroizing<String>,
    credential_ref: Option<String>,
    trusted_authserv_ids: String,
    smtp_host: String,
    smtp_port: String,
    smtp_security: SmtpSecurity,
    had_smtp: bool,
}

impl AccountEditor {
    fn new() -> Self {
        Self {
            account_id: None,
            name: "Personal".into(),
            username: String::new(),
            imap_host: String::new(),
            imap_port: "993".into(),
            imap_security: ImapSecurity::ImplicitTls,
            authentication: AccountAuthentication::Password,
            original_authentication: None,
            secret: Zeroizing::new(String::new()),
            credential_ref: None,
            trusted_authserv_ids: String::new(),
            smtp_host: String::new(),
            smtp_port: "465".into(),
            smtp_security: SmtpSecurity::ImplicitTls,
            had_smtp: false,
        }
    }

    fn from_account(
        account: &Account,
        authentication: AccountAuthentication,
        smtp: Option<&SmtpAccount>,
    ) -> Option<Self> {
        let imap = account.imap.as_ref()?;
        Some(Self {
            account_id: Some(account.id),
            name: account.name.clone(),
            username: imap.username.clone(),
            imap_host: imap.host.clone(),
            imap_port: imap.port.to_string(),
            imap_security: imap.security,
            authentication,
            original_authentication: Some(authentication),
            secret: Zeroizing::new(String::new()),
            credential_ref: account.credential_ref.clone(),
            trusted_authserv_ids: account.trusted_authserv_ids.join(", "),
            smtp_host: smtp
                .map(|value| value.settings.host.clone())
                .unwrap_or_default(),
            smtp_port: smtp
                .map(|value| value.settings.port.to_string())
                .unwrap_or_else(|| "465".into()),
            smtp_security: smtp
                .map(|value| value.settings.security)
                .unwrap_or(SmtpSecurity::ImplicitTls),
            had_smtp: smtp.is_some(),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AccountField {
    Name,
    Username,
    ImapHost,
    ImapPort,
    Secret,
    TrustedAuthservIds,
    SmtpHost,
    SmtpPort,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ComposeMode {
    New,
    Reply,
    ReplyAll,
    Forward,
    Resumed,
}

impl ComposeMode {
    const fn title(self) -> &'static str {
        match self {
            Self::New => "New message",
            Self::Reply => "Reply",
            Self::ReplyAll => "Reply all",
            Self::Forward => "Forward",
            Self::Resumed => "Saved draft",
        }
    }
}

struct Composer {
    draft: Draft,
    mode: ComposeMode,
    to: String,
    cc: String,
    bcc: String,
    subject: String,
    body: text_editor::Content,
    attachment_path: String,
    dirty: bool,
    busy: bool,
    last_edit: Instant,
}

impl Composer {
    fn from_draft(draft: Draft, mode: ComposeMode) -> Self {
        Self {
            to: draft.content.to_addresses.join(", "),
            cc: draft.content.cc_addresses.join(", "),
            bcc: draft.content.bcc_addresses.join(", "),
            subject: draft.content.subject.clone(),
            body: text_editor::Content::with_text(&draft.content.body_text),
            draft,
            mode,
            attachment_path: String::new(),
            dirty: false,
            busy: false,
            last_edit: Instant::now(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DraftSaveIntent {
    Stay,
    Review,
    Close,
}

struct BackgroundWorker(AbortHandle);

impl Drop for BackgroundWorker {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone, Debug)]
enum ListScope {
    Queue,
    Folder(FolderId, String),
    Person(String, Vec<String>),
    Search(String),
}

#[derive(Clone, Debug)]
struct ReaderTab {
    id: MessageId,
    subject: String,
}

#[derive(Clone)]
struct RenderedMail {
    handle: iced::widget::image::Handle,
    width: u32,
    height: u32,
}

#[derive(Clone)]
struct RenderedPixels {
    id: MessageId,
    rgba: Vec<u8>,
    width: u32,
    height: u32,
}

#[derive(Clone)]
struct AccountSaveOutput {
    account: Account,
    smtp: Option<SmtpAccount>,
    warning: Option<String>,
}

#[derive(Clone)]
struct OutgoingData {
    drafts: Vec<Draft>,
    submissions: Vec<Submission>,
}

#[derive(Clone)]
struct Bootstrap {
    backend: Backend,
    accounts: Vec<Account>,
    smtp_accounts: HashMap<AccountId, SmtpAccount>,
    account_states: HashMap<AccountId, ImapAccountSyncState>,
    folders: Vec<Folder>,
    contacts: Vec<Contact>,
    tasks: Vec<MailTask>,
    drafts: Vec<Draft>,
    submissions: Vec<Submission>,
    queues: HashMap<Queue, Vec<MessageSummary>>,
    smtp_worker: Arc<BackgroundWorker>,
}

struct App {
    profile: PathBuf,
    backend: Option<Backend>,
    screen: Screen,
    accounts: Vec<Account>,
    smtp_accounts: HashMap<AccountId, SmtpAccount>,
    account_states: HashMap<AccountId, ImapAccountSyncState>,
    syncing_accounts: HashSet<AccountId>,
    sync_queue: VecDeque<AccountId>,
    last_auto_sync: Instant,
    account_editor: Option<AccountEditor>,
    account_saving: bool,
    account_delete_pending: Option<AccountId>,
    account_delete_text: String,
    smtp_worker: Option<Arc<BackgroundWorker>>,
    queue: Queue,
    mode: ViewMode,
    scope: ListScope,
    folders: Vec<Folder>,
    contacts: Vec<Contact>,
    tasks: Vec<MailTask>,
    drafts: Vec<Draft>,
    submissions: Vec<Submission>,
    composer: Option<Composer>,
    compose_account_candidates: Vec<AccountId>,
    compose_return_screen: Screen,
    queue_cache: HashMap<Queue, Vec<MessageSummary>>,
    messages: Vec<MessageSummary>,
    people: Vec<ContactMessageGroup>,
    tabs: Vec<ReaderTab>,
    active_tab: Option<MessageId>,
    loaded: HashMap<MessageId, Message>,
    rendered: HashMap<MessageId, RenderedMail>,
    restricted_overrides: HashSet<MessageId>,
    search_input: String,
    task_input: String,
    loading_list: bool,
    loading_reader: bool,
    loading_people: bool,
    status: String,
}

impl App {
    fn new(profile: PathBuf) -> (Self, Task<UiMessage>) {
        let app = Self {
            profile: profile.clone(),
            backend: None,
            screen: Screen::Mail,
            accounts: Vec::new(),
            smtp_accounts: HashMap::new(),
            account_states: HashMap::new(),
            syncing_accounts: HashSet::new(),
            sync_queue: VecDeque::new(),
            last_auto_sync: Instant::now(),
            account_editor: None,
            account_saving: false,
            account_delete_pending: None,
            account_delete_text: String::new(),
            smtp_worker: None,
            queue: Queue::Action,
            mode: ViewMode::Inbox,
            scope: ListScope::Queue,
            folders: Vec::new(),
            contacts: Vec::new(),
            tasks: Vec::new(),
            drafts: Vec::new(),
            submissions: Vec::new(),
            composer: None,
            compose_account_candidates: Vec::new(),
            compose_return_screen: Screen::Mail,
            queue_cache: HashMap::new(),
            messages: Vec::new(),
            people: Vec::new(),
            tabs: Vec::new(),
            active_tab: None,
            loaded: HashMap::new(),
            rendered: HashMap::new(),
            restricted_overrides: HashSet::new(),
            search_input: String::new(),
            task_input: String::new(),
            loading_list: true,
            loading_reader: false,
            loading_people: false,
            status: format!("Opening {}", profile.display()),
        };
        let task = Task::perform(bootstrap(profile), UiMessage::Bootstrapped);
        (app, task)
    }

    fn active_message(&self) -> Option<&Message> {
        self.active_tab.and_then(|id| self.loaded.get(&id))
    }

    fn queue_count(&self, queue: Queue) -> usize {
        self.queue_cache.get(&queue).map_or(0, Vec::len)
    }

    fn contact(&self, id: ContactId) -> Option<&Contact> {
        self.contacts.iter().find(|contact| contact.id == id)
    }

    fn contact_for_address(&self, address: &str) -> Option<&Contact> {
        self.contacts.iter().find(|contact| {
            contact
                .addresses
                .iter()
                .any(|candidate| candidate.address.eq_ignore_ascii_case(address))
        })
    }

    fn reset_to_queue(&mut self) {
        self.scope = ListScope::Queue;
        self.messages = self
            .queue_cache
            .get(&self.queue)
            .cloned()
            .unwrap_or_default();
    }
}

#[derive(Clone)]
enum UiMessage {
    Tick,
    Bootstrapped(Result<Bootstrap, String>),
    OpenAccounts,
    AccountNew,
    AccountEdit(AccountId),
    AccountEditorLoaded(Result<AccountEditor, String>),
    AccountCancel,
    AccountFieldChanged(AccountField, String),
    AccountToggleImapSecurity,
    AccountToggleSmtpSecurity,
    AccountToggleAuthentication,
    AccountSave,
    AccountSaved(Result<AccountSaveOutput, String>),
    AccountSync(AccountId),
    AccountSynced(AccountId, Result<ImapAccountSyncReport, String>),
    AccountStatesLoaded(Result<HashMap<AccountId, ImapAccountSyncState>, String>),
    FoldersReloaded(Result<Vec<Folder>, String>),
    AccountDelete(AccountId),
    AccountDeleteTextChanged(String),
    AccountConfirmDelete,
    AccountCancelDelete,
    AccountDeleted(AccountId, Result<(), String>),
    SelectQueue(Queue),
    SelectMode(ViewMode),
    QueueLoaded(Queue, Result<Vec<MessageSummary>, String>),
    PeopleLoaded(Queue, Result<Vec<ContactMessageGroup>, String>),
    OpenPerson(ContactId),
    PersonMessagesLoaded(
        ContactId,
        String,
        Vec<String>,
        Result<Vec<MessageSummary>, String>,
    ),
    OpenFolder(FolderId),
    FolderLoaded(FolderId, String, Result<Vec<MessageSummary>, String>),
    SearchChanged(String),
    SearchSubmit,
    SearchLoaded(String, Result<Vec<MessageSummary>, String>),
    OpenMessage(MessageSummary),
    SelectTab(MessageId),
    CloseTab(MessageId),
    MessageLoaded(MessageId, Result<Box<Message>, String>),
    MessageRendered(Result<RenderedPixels, String>),
    ReadRestricted(MessageId),
    SetWork(ThreadId, ThreadWorkStatus),
    WorkSet(Result<String, String>),
    RouteThread(ThreadId, WarmRoute),
    RouteSet(Result<String, String>),
    StartCompose,
    ChooseComposeAccount(AccountId),
    Reply(MessageId, ReplyAudience),
    Forward(MessageId),
    ComposerOpened(ComposeMode, Result<Draft, String>),
    ComposeToChanged(String),
    ComposeCcChanged(String),
    ComposeBccChanged(String),
    ComposeSubjectChanged(String),
    ComposeBodyAction(text_editor::Action),
    ComposeAttachmentPathChanged(String),
    ComposeAddAttachment,
    ComposeAttachmentAdded(Result<Draft, String>),
    ComposeRemoveAttachment(lizard_mail_backend::DraftAttachmentId),
    ComposeAttachmentRemoved(Result<Draft, String>),
    ComposeSave(DraftSaveIntent),
    ComposeSaved(DraftSaveIntent, Result<Draft, String>),
    ComposeBack,
    ComposeSend,
    ComposeEnqueued(Result<Submission, String>),
    OpenOutgoing(OutgoingView),
    OutgoingLoaded(OutgoingView, Result<OutgoingData, String>),
    ResumeDraft(DraftId),
    DeleteDraft(DraftId, u32),
    DraftDeleted(DraftId, Result<(), String>),
    RetrySubmission(SubmissionId),
    CancelSubmission(SubmissionId),
    SubmissionChanged(Result<Submission, String>),
    TaskInputChanged(String),
    SaveTask(MessageId),
    TaskSaved(Result<MailTask, String>),
    CompleteTask(lizard_mail_backend::MailTaskId),
    TaskCompleted(Result<MailTask, String>),
}

impl fmt::Debug for UiMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Tick => "Tick",
            Self::Bootstrapped(_) => "Bootstrapped",
            Self::OpenAccounts => "OpenAccounts",
            Self::AccountNew => "AccountNew",
            Self::AccountEdit(_) => "AccountEdit",
            Self::AccountEditorLoaded(_) => "AccountEditorLoaded",
            Self::AccountCancel => "AccountCancel",
            Self::AccountFieldChanged(_, _) => "AccountFieldChanged",
            Self::AccountToggleImapSecurity => "AccountToggleImapSecurity",
            Self::AccountToggleSmtpSecurity => "AccountToggleSmtpSecurity",
            Self::AccountToggleAuthentication => "AccountToggleAuthentication",
            Self::AccountSave => "AccountSave",
            Self::AccountSaved(_) => "AccountSaved",
            Self::AccountSync(_) => "AccountSync",
            Self::AccountSynced(_, _) => "AccountSynced",
            Self::AccountStatesLoaded(_) => "AccountStatesLoaded",
            Self::FoldersReloaded(_) => "FoldersReloaded",
            Self::AccountDelete(_) => "AccountDelete",
            Self::AccountDeleteTextChanged(_) => "AccountDeleteTextChanged",
            Self::AccountConfirmDelete => "AccountConfirmDelete",
            Self::AccountCancelDelete => "AccountCancelDelete",
            Self::AccountDeleted(_, _) => "AccountDeleted",
            Self::SelectQueue(_) => "SelectQueue",
            Self::SelectMode(_) => "SelectMode",
            Self::QueueLoaded(_, _) => "QueueLoaded",
            Self::PeopleLoaded(_, _) => "PeopleLoaded",
            Self::OpenPerson(_) => "OpenPerson",
            Self::PersonMessagesLoaded(_, _, _, _) => "PersonMessagesLoaded",
            Self::OpenFolder(_) => "OpenFolder",
            Self::FolderLoaded(_, _, _) => "FolderLoaded",
            Self::SearchChanged(_) => "SearchChanged",
            Self::SearchSubmit => "SearchSubmit",
            Self::SearchLoaded(_, _) => "SearchLoaded",
            Self::OpenMessage(_) => "OpenMessage",
            Self::SelectTab(_) => "SelectTab",
            Self::CloseTab(_) => "CloseTab",
            Self::MessageLoaded(_, _) => "MessageLoaded",
            Self::MessageRendered(_) => "MessageRendered",
            Self::ReadRestricted(_) => "ReadRestricted",
            Self::SetWork(_, _) => "SetWork",
            Self::WorkSet(_) => "WorkSet",
            Self::RouteThread(_, _) => "RouteThread",
            Self::RouteSet(_) => "RouteSet",
            Self::StartCompose => "StartCompose",
            Self::ChooseComposeAccount(_) => "ChooseComposeAccount",
            Self::Reply(_, _) => "Reply",
            Self::Forward(_) => "Forward",
            Self::ComposerOpened(_, _) => "ComposerOpened",
            Self::ComposeToChanged(_) => "ComposeToChanged",
            Self::ComposeCcChanged(_) => "ComposeCcChanged",
            Self::ComposeBccChanged(_) => "ComposeBccChanged",
            Self::ComposeSubjectChanged(_) => "ComposeSubjectChanged",
            Self::ComposeBodyAction(_) => "ComposeBodyAction",
            Self::ComposeAttachmentPathChanged(_) => "ComposeAttachmentPathChanged",
            Self::ComposeAddAttachment => "ComposeAddAttachment",
            Self::ComposeAttachmentAdded(_) => "ComposeAttachmentAdded",
            Self::ComposeRemoveAttachment(_) => "ComposeRemoveAttachment",
            Self::ComposeAttachmentRemoved(_) => "ComposeAttachmentRemoved",
            Self::ComposeSave(_) => "ComposeSave",
            Self::ComposeSaved(_, _) => "ComposeSaved",
            Self::ComposeBack => "ComposeBack",
            Self::ComposeSend => "ComposeSend",
            Self::ComposeEnqueued(_) => "ComposeEnqueued",
            Self::OpenOutgoing(_) => "OpenOutgoing",
            Self::OutgoingLoaded(_, _) => "OutgoingLoaded",
            Self::ResumeDraft(_) => "ResumeDraft",
            Self::DeleteDraft(_, _) => "DeleteDraft",
            Self::DraftDeleted(_, _) => "DraftDeleted",
            Self::RetrySubmission(_) => "RetrySubmission",
            Self::CancelSubmission(_) => "CancelSubmission",
            Self::SubmissionChanged(_) => "SubmissionChanged",
            Self::TaskInputChanged(_) => "TaskInputChanged",
            Self::SaveTask(_) => "SaveTask",
            Self::TaskSaved(_) => "TaskSaved",
            Self::CompleteTask(_) => "CompleteTask",
            Self::TaskCompleted(_) => "TaskCompleted",
        };
        formatter.write_str(name)
    }
}

fn update(app: &mut App, message: UiMessage) -> Task<UiMessage> {
    match message {
        UiMessage::Tick => {
            let mut tasks = Vec::new();
            if app.last_auto_sync.elapsed() >= Duration::from_secs(5 * 60) {
                app.last_auto_sync = Instant::now();
                let ids = app
                    .accounts
                    .iter()
                    .map(|account| account.id)
                    .collect::<Vec<_>>();
                for id in ids {
                    queue_account_sync(app, id);
                }
                tasks.push(start_next_account_sync(app));
            }
            if !app.syncing_accounts.is_empty() {
                if let Some(backend) = app.backend.clone() {
                    let accounts = app.accounts.iter().map(|account| account.id).collect();
                    tasks.push(Task::perform(
                        load_account_states(backend, accounts),
                        UiMessage::AccountStatesLoaded,
                    ));
                }
            }
            if let (Screen::Outgoing(view), Some(backend)) = (app.screen, app.backend.clone()) {
                tasks.push(Task::perform(load_outgoing(backend), move |result| {
                    UiMessage::OutgoingLoaded(view, result)
                }));
            }
            if app.composer.as_ref().is_some_and(|composer| {
                composer.dirty
                    && !composer.busy
                    && composer.last_edit.elapsed() >= Duration::from_secs(2)
            }) {
                tasks.push(begin_save_compose(app, DraftSaveIntent::Stay));
            }
            Task::batch(tasks)
        }
        UiMessage::Bootstrapped(result) => {
            app.loading_list = false;
            let mut begin_sync = false;
            match result {
                Ok(data) => {
                    app.accounts = data.accounts;
                    app.smtp_accounts = data.smtp_accounts;
                    app.account_states = data.account_states;
                    app.folders = data.folders;
                    app.contacts = data.contacts;
                    app.tasks = data.tasks;
                    app.drafts = data.drafts;
                    app.submissions = data.submissions;
                    app.queue_cache = data.queues;
                    app.smtp_worker = Some(data.smtp_worker);
                    app.backend = Some(data.backend);
                    app.reset_to_queue();
                    app.status = if app.accounts.is_empty() {
                        app.account_editor = Some(AccountEditor::new());
                        app.screen = Screen::AccountEdit;
                        "Connect your first mail account".into()
                    } else {
                        let ids = app
                            .accounts
                            .iter()
                            .map(|account| account.id)
                            .collect::<Vec<_>>();
                        for id in ids {
                            queue_account_sync(app, id);
                        }
                        begin_sync = true;
                        format!("Ready · {} messages need action", app.messages.len())
                    };
                }
                Err(error) => app.status = format!("Could not open profile: {error}"),
            }
            if begin_sync {
                start_next_account_sync(app)
            } else {
                Task::none()
            }
        }
        UiMessage::OpenAccounts => {
            app.screen = Screen::Accounts;
            app.account_delete_pending = None;
            Task::none()
        }
        UiMessage::AccountNew => {
            app.account_editor = Some(AccountEditor::new());
            app.screen = Screen::AccountEdit;
            Task::none()
        }
        UiMessage::AccountEdit(id) => {
            if app.syncing_accounts.contains(&id) || app.sync_queue.contains(&id) {
                app.status =
                    "Wait for synchronization to finish before editing this account".into();
                return Task::none();
            }
            let Some(account) = app
                .accounts
                .iter()
                .find(|account| account.id == id)
                .cloned()
            else {
                return Task::none();
            };
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let smtp = app.smtp_accounts.get(&id).cloned();
            app.status = "Opening account settings…".into();
            Task::perform(
                load_account_editor(backend, account, smtp),
                UiMessage::AccountEditorLoaded,
            )
        }
        UiMessage::AccountEditorLoaded(result) => {
            match result {
                Ok(editor) => {
                    app.account_editor = Some(editor);
                    app.screen = Screen::AccountEdit;
                }
                Err(error) => app.status = format!("Could not open account settings: {error}"),
            }
            Task::none()
        }
        UiMessage::AccountCancel => {
            app.account_editor = None;
            app.screen = if app.accounts.is_empty() {
                Screen::AccountEdit
            } else {
                Screen::Accounts
            };
            if app.accounts.is_empty() {
                app.account_editor = Some(AccountEditor::new());
                app.status = "A mail account is required to synchronize mail".into();
            }
            Task::none()
        }
        UiMessage::AccountFieldChanged(field, value) => {
            if let Some(editor) = app.account_editor.as_mut() {
                match field {
                    AccountField::Name => editor.name = value,
                    AccountField::Username => editor.username = value,
                    AccountField::ImapHost => editor.imap_host = value,
                    AccountField::ImapPort => editor.imap_port = value,
                    AccountField::Secret => editor.secret = Zeroizing::new(value),
                    AccountField::TrustedAuthservIds => editor.trusted_authserv_ids = value,
                    AccountField::SmtpHost => editor.smtp_host = value,
                    AccountField::SmtpPort => editor.smtp_port = value,
                }
            }
            Task::none()
        }
        UiMessage::AccountToggleImapSecurity => {
            if let Some(editor) = app.account_editor.as_mut() {
                editor.imap_security = match editor.imap_security {
                    ImapSecurity::ImplicitTls => ImapSecurity::StartTls,
                    ImapSecurity::StartTls => ImapSecurity::ImplicitTls,
                };
                editor.imap_port = match editor.imap_security {
                    ImapSecurity::ImplicitTls => "993".into(),
                    ImapSecurity::StartTls => "143".into(),
                };
            }
            Task::none()
        }
        UiMessage::AccountToggleSmtpSecurity => {
            if let Some(editor) = app.account_editor.as_mut() {
                editor.smtp_security = match editor.smtp_security {
                    SmtpSecurity::ImplicitTls => SmtpSecurity::StartTls,
                    SmtpSecurity::StartTls => SmtpSecurity::ImplicitTls,
                };
                editor.smtp_port = match editor.smtp_security {
                    SmtpSecurity::ImplicitTls => "465".into(),
                    SmtpSecurity::StartTls => "587".into(),
                };
            }
            Task::none()
        }
        UiMessage::AccountToggleAuthentication => {
            if let Some(editor) = app.account_editor.as_mut() {
                editor.authentication = match editor.authentication {
                    AccountAuthentication::Password => AccountAuthentication::OAuthAccessToken,
                    AccountAuthentication::OAuthAccessToken => AccountAuthentication::Password,
                };
                editor.secret.clear();
            }
            Task::none()
        }
        UiMessage::AccountSave => {
            let (Some(backend), Some(editor)) = (app.backend.clone(), app.account_editor.clone())
            else {
                return Task::none();
            };
            if editor.account_id.is_some_and(|id| {
                app.syncing_accounts.contains(&id) || app.sync_queue.contains(&id)
            }) {
                app.status = "Wait for synchronization to finish before saving this account".into();
                return Task::none();
            }
            app.account_saving = true;
            app.status = "Saving account credentials securely…".into();
            Task::perform(save_account(backend, editor), UiMessage::AccountSaved)
        }
        UiMessage::AccountSaved(result) => {
            app.account_saving = false;
            match result {
                Ok(output) => {
                    let id = output.account.id;
                    app.accounts.retain(|account| account.id != id);
                    app.accounts.push(output.account);
                    app.accounts
                        .sort_by(|left, right| left.name.cmp(&right.name));
                    if let Some(smtp) = output.smtp {
                        app.smtp_accounts.insert(id, smtp);
                    } else {
                        app.smtp_accounts.remove(&id);
                    }
                    app.account_editor = None;
                    app.screen = Screen::Accounts;
                    app.status = output.warning.map_or_else(
                        || "Account saved · starting isolated synchronization".into(),
                        |warning| format!("Account saved with a warning: {warning}"),
                    );
                    queue_account_sync(app, id);
                    start_next_account_sync(app)
                }
                Err(error) => {
                    app.status = format!("Could not save account: {error}");
                    Task::none()
                }
            }
        }
        UiMessage::AccountSync(id) => {
            if app.syncing_accounts.contains(&id) || app.sync_queue.contains(&id) {
                app.status = "That account is already synchronizing".into();
                return Task::none();
            }
            queue_account_sync(app, id);
            if app.syncing_accounts.is_empty() {
                app.status = "Starting isolated mail synchronization…".into();
            } else {
                app.status = "Synchronization queued behind the active account".into();
            }
            start_next_account_sync(app)
        }
        UiMessage::AccountSynced(id, result) => {
            app.syncing_accounts.remove(&id);
            match result {
                Ok(report) => {
                    app.status = format!(
                        "Synchronization complete · {} folders · {} full messages downloaded",
                        report.folders.len(),
                        report.offline_downloaded_messages
                    )
                }
                Err(error) => app.status = format!("Synchronization failed: {error}"),
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let account_ids = app.accounts.iter().map(|account| account.id).collect();
            let mut tasks = vec![
                Task::perform(
                    load_account_states(backend.clone(), account_ids),
                    UiMessage::AccountStatesLoaded,
                ),
                Task::perform(load_folders(backend.clone()), UiMessage::FoldersReloaded),
                start_next_account_sync(app),
            ];
            for queue in Queue::ALL {
                tasks.push(Task::perform(
                    load_queue(backend.clone(), queue),
                    move |value| UiMessage::QueueLoaded(queue, value),
                ));
            }
            Task::batch(tasks)
        }
        UiMessage::AccountStatesLoaded(result) => {
            match result {
                Ok(states) => app.account_states = states,
                Err(error) => {
                    app.status = format!("Could not read synchronization progress: {error}")
                }
            }
            Task::none()
        }
        UiMessage::FoldersReloaded(result) => {
            match result {
                Ok(folders) => app.folders = folders,
                Err(error) => app.status = format!("Could not refresh folders: {error}"),
            }
            Task::none()
        }
        UiMessage::AccountDelete(id) => {
            if app.syncing_accounts.contains(&id) || app.sync_queue.contains(&id) {
                app.status =
                    "Wait for synchronization to finish before removing this account".into();
                return Task::none();
            }
            app.account_delete_pending = Some(id);
            app.account_delete_text.clear();
            Task::none()
        }
        UiMessage::AccountDeleteTextChanged(value) => {
            app.account_delete_text = value;
            Task::none()
        }
        UiMessage::AccountCancelDelete => {
            app.account_delete_pending = None;
            app.account_delete_text.clear();
            Task::none()
        }
        UiMessage::AccountConfirmDelete => {
            let (Some(backend), Some(id)) = (app.backend.clone(), app.account_delete_pending)
            else {
                return Task::none();
            };
            if app.syncing_accounts.contains(&id) || app.sync_queue.contains(&id) {
                app.status =
                    "Wait for synchronization to finish before removing this account".into();
                return Task::none();
            }
            let expected = app
                .accounts
                .iter()
                .find(|account| account.id == id)
                .map(|account| account.name.as_str());
            if expected != Some(app.account_delete_text.trim()) {
                app.status = "Type the account name exactly before removing it".into();
                return Task::none();
            }
            app.status = "Removing account and its stored credentials…".into();
            Task::perform(delete_account(backend, id), move |result| {
                UiMessage::AccountDeleted(id, result)
            })
        }
        UiMessage::AccountDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.accounts.retain(|account| account.id != id);
                    app.smtp_accounts.remove(&id);
                    app.account_states.remove(&id);
                    app.sync_queue.retain(|candidate| *candidate != id);
                    app.account_delete_pending = None;
                    app.account_delete_text.clear();
                    app.status = "Account and managed credentials removed".into();
                    if app.accounts.is_empty() {
                        app.account_editor = Some(AccountEditor::new());
                        app.screen = Screen::AccountEdit;
                    }
                }
                Err(error) => app.status = format!("Could not remove account: {error}"),
            }
            Task::none()
        }
        UiMessage::SelectQueue(queue) => {
            app.screen = Screen::Mail;
            app.queue = queue;
            app.mode = ViewMode::Inbox;
            app.reset_to_queue();
            app.status = queue.subtitle().into();
            Task::none()
        }
        UiMessage::SelectMode(mode) => {
            app.mode = mode;
            match mode {
                ViewMode::Inbox => {
                    app.reset_to_queue();
                    Task::none()
                }
                ViewMode::People => {
                    if !matches!(app.queue, Queue::Action | Queue::Fyi) {
                        app.mode = ViewMode::Inbox;
                        app.status = "People view is for known-sender mail".into();
                        return Task::none();
                    }
                    let Some(backend) = app.backend.clone() else {
                        return Task::none();
                    };
                    app.loading_people = true;
                    let queue = app.queue;
                    Task::perform(load_people(backend, queue), move |result| {
                        UiMessage::PeopleLoaded(queue, result)
                    })
                }
                ViewMode::Tasks => Task::none(),
            }
        }
        UiMessage::QueueLoaded(queue, result) => {
            app.loading_list = false;
            match result {
                Ok(messages) => {
                    app.queue_cache.insert(queue, messages.clone());
                    if app.queue == queue && matches!(app.scope, ListScope::Queue) {
                        app.messages = messages;
                    }
                    app.status = "Mail list refreshed".into();
                }
                Err(error) => app.status = format!("Could not refresh mail: {error}"),
            }
            Task::none()
        }
        UiMessage::PeopleLoaded(queue, result) => {
            app.loading_people = false;
            if app.queue != queue || app.mode != ViewMode::People {
                return Task::none();
            }
            match result {
                Ok(people) => {
                    app.people = people;
                    app.status = format!("{} known senders", app.people.len());
                }
                Err(error) => app.status = format!("Could not load people: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenPerson(id) => {
            let Some(contact) = app.contact(id).cloned() else {
                return Task::none();
            };
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let addresses = contact
                .addresses
                .iter()
                .map(|address| address.address.clone())
                .collect::<Vec<_>>();
            let name = contact.display_name;
            app.loading_list = true;
            Task::perform(
                load_person_messages(backend, app.queue, addresses.clone()),
                move |result| {
                    UiMessage::PersonMessagesLoaded(id, name.clone(), addresses.clone(), result)
                },
            )
        }
        UiMessage::PersonMessagesLoaded(_id, name, addresses, result) => {
            app.loading_list = false;
            match result {
                Ok(messages) => {
                    app.mode = ViewMode::Inbox;
                    app.scope = ListScope::Person(name.clone(), addresses);
                    app.messages = messages;
                    app.status = format!("Mail from {name}");
                }
                Err(error) => app.status = format!("Could not load contact mail: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenFolder(id) => {
            app.screen = Screen::Mail;
            let Some(folder) = app.folders.iter().find(|folder| folder.id == id).cloned() else {
                return Task::none();
            };
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.loading_list = true;
            Task::perform(load_folder(backend, id), move |result| {
                UiMessage::FolderLoaded(id, folder.name.clone(), result)
            })
        }
        UiMessage::FolderLoaded(id, name, result) => {
            app.loading_list = false;
            match result {
                Ok(messages) => {
                    app.mode = ViewMode::Inbox;
                    app.scope = ListScope::Folder(id, name.clone());
                    app.messages = messages;
                    app.status = format!("Folder · {name}");
                }
                Err(error) => app.status = format!("Could not load folder: {error}"),
            }
            Task::none()
        }
        UiMessage::SearchChanged(value) => {
            app.search_input = value;
            Task::none()
        }
        UiMessage::SearchSubmit => {
            let query = app.search_input.trim().to_owned();
            if query.is_empty() {
                app.reset_to_queue();
                app.status = "Search cleared".into();
                return Task::none();
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.loading_list = true;
            app.status = format!("Searching for {query}");
            Task::perform(search(backend, query.clone()), move |result| {
                UiMessage::SearchLoaded(query.clone(), result)
            })
        }
        UiMessage::SearchLoaded(query, result) => {
            app.loading_list = false;
            match result {
                Ok(messages) => {
                    app.mode = ViewMode::Inbox;
                    app.scope = ListScope::Search(query.clone());
                    app.messages = messages;
                    app.status = format!("{} results for {query}", app.messages.len());
                }
                Err(error) => app.status = format!("Search failed: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenMessage(summary) => {
            let id = summary.id;
            if let Some(position) = app.tabs.iter().position(|tab| tab.id == id) {
                let tab = app.tabs.remove(position);
                app.tabs.push(tab);
            } else {
                if app.tabs.len() == MAX_OPEN_TABS {
                    let removed = app.tabs.remove(0);
                    app.loaded.remove(&removed.id);
                    app.rendered.remove(&removed.id);
                    app.restricted_overrides.remove(&removed.id);
                }
                app.tabs.push(ReaderTab {
                    id,
                    subject: summary
                        .subject
                        .clone()
                        .unwrap_or_else(|| "(no subject)".into()),
                });
            }
            app.active_tab = Some(id);
            if app.loaded.contains_key(&id) {
                return maybe_render_active(app, id);
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.loading_reader = true;
            app.status = "Opening local verified copy…".into();
            Task::perform(load_message(backend, id), move |result| {
                UiMessage::MessageLoaded(id, result)
            })
        }
        UiMessage::SelectTab(id) => {
            app.active_tab = Some(id);
            if app.loaded.contains_key(&id) {
                return maybe_render_active(app, id);
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.loading_reader = true;
            Task::perform(load_message(backend, id), move |result| {
                UiMessage::MessageLoaded(id, result)
            })
        }
        UiMessage::CloseTab(id) => {
            let position = app.tabs.iter().position(|tab| tab.id == id);
            app.tabs.retain(|tab| tab.id != id);
            app.loaded.remove(&id);
            app.rendered.remove(&id);
            app.restricted_overrides.remove(&id);
            if app.active_tab == Some(id) {
                app.active_tab = position
                    .and_then(|index| {
                        app.tabs
                            .get(index.saturating_sub(1))
                            .or_else(|| app.tabs.last())
                    })
                    .map(|tab| tab.id);
            }
            Task::none()
        }
        UiMessage::MessageLoaded(id, result) => {
            app.loading_reader = false;
            match result {
                Ok(message) => {
                    app.status = "Opened verified local copy".into();
                    app.loaded.insert(id, *message);
                    maybe_render_active(app, id)
                }
                Err(error) => {
                    app.status = format!("Could not open message: {error}");
                    Task::none()
                }
            }
        }
        UiMessage::MessageRendered(result) => {
            app.loading_reader = false;
            match result {
                Ok(frame) => {
                    let handle = iced::widget::image::Handle::from_rgba(
                        frame.width,
                        frame.height,
                        frame.rgba,
                    );
                    app.rendered.insert(
                        frame.id,
                        RenderedMail {
                            handle,
                            width: frame.width,
                            height: frame.height,
                        },
                    );
                    app.status = "Rendered in the isolated Lizard worker".into();
                }
                Err(error) => app.status = format!("HTML render failed; showing text: {error}"),
            }
            Task::none()
        }
        UiMessage::ReadRestricted(id) => {
            app.restricted_overrides.insert(id);
            maybe_render_active(app, id)
        }
        UiMessage::SetWork(thread, status) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.status = "Saving conversation state…".into();
            Task::perform(set_work(backend, thread, status), UiMessage::WorkSet)
        }
        UiMessage::WorkSet(result) => finish_mutation(app, result),
        UiMessage::RouteThread(thread, route) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(route_thread(backend, thread, route), UiMessage::RouteSet)
        }
        UiMessage::RouteSet(result) => finish_mutation(app, result),
        UiMessage::StartCompose => {
            let candidates = app
                .accounts
                .iter()
                .filter(|account| account.kind == AccountKind::Imap && account.imap.is_some())
                .map(|account| account.id)
                .collect::<Vec<_>>();
            if candidates.is_empty() {
                app.status = "Connect a mail account before composing".into();
                app.account_editor = Some(AccountEditor::new());
                app.screen = Screen::AccountEdit;
                return Task::none();
            }
            app.compose_return_screen = app.screen;
            if candidates.len() == 1 {
                return create_new_composer(app, candidates[0]);
            }
            app.compose_account_candidates = candidates;
            app.screen = Screen::ComposeAccount;
            Task::none()
        }
        UiMessage::ChooseComposeAccount(id) => create_new_composer(app, id),
        UiMessage::Reply(id, audience) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            if app.loaded.get(&id).is_some_and(|message| {
                message_is_blocked(message) && !app.restricted_overrides.contains(&id)
            }) {
                app.status = "Read the restricted copy before choosing reply recipients".into();
                return Task::none();
            }
            let account = app
                .loaded
                .get(&id)
                .and_then(|message| message.instances.first())
                .map(|instance| instance.account_id);
            let Some(account) = account else {
                app.status = "This local message has no account to reply through".into();
                return Task::none();
            };
            app.compose_return_screen = Screen::Mail;
            let mode = if audience == ReplyAudience::All {
                ComposeMode::ReplyAll
            } else {
                ComposeMode::Reply
            };
            Task::perform(open_reply(backend, account, id, audience), move |result| {
                UiMessage::ComposerOpened(mode, result)
            })
        }
        UiMessage::Forward(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            if app.loaded.get(&id).is_some_and(|message| {
                message_is_blocked(message) && !app.restricted_overrides.contains(&id)
            }) {
                app.status = "Read the restricted copy before forwarding".into();
                return Task::none();
            }
            let Some(account) = app
                .loaded
                .get(&id)
                .and_then(|message| message.instances.first())
                .map(|instance| instance.account_id)
            else {
                app.status = "This local message has no account to forward through".into();
                return Task::none();
            };
            app.compose_return_screen = Screen::Mail;
            Task::perform(open_forward(backend, account, id), |result| {
                UiMessage::ComposerOpened(ComposeMode::Forward, result)
            })
        }
        UiMessage::ComposerOpened(mode, result) => {
            match result {
                Ok(draft) => {
                    app.drafts.retain(|candidate| candidate.id != draft.id);
                    app.drafts.push(draft.clone());
                    app.composer = Some(Composer::from_draft(draft, mode));
                    app.screen = Screen::Compose;
                    app.status = format!("{} draft opened", mode.title());
                }
                Err(error) => app.status = format!("Could not open composer: {error}"),
            }
            Task::none()
        }
        UiMessage::ComposeToChanged(value) => {
            update_composer_text(app, |composer| composer.to = value)
        }
        UiMessage::ComposeCcChanged(value) => {
            update_composer_text(app, |composer| composer.cc = value)
        }
        UiMessage::ComposeBccChanged(value) => {
            update_composer_text(app, |composer| composer.bcc = value)
        }
        UiMessage::ComposeSubjectChanged(value) => {
            update_composer_text(app, |composer| composer.subject = value)
        }
        UiMessage::ComposeBodyAction(action) => {
            if let Some(composer) = app.composer.as_mut() {
                composer.body.perform(action);
                composer.dirty = true;
                composer.last_edit = Instant::now();
            }
            Task::none()
        }
        UiMessage::ComposeAttachmentPathChanged(value) => {
            if let Some(composer) = app.composer.as_mut() {
                composer.attachment_path = value;
            }
            Task::none()
        }
        UiMessage::ComposeAddAttachment => {
            let (Some(backend), Some(composer)) = (app.backend.clone(), app.composer.as_mut())
            else {
                return Task::none();
            };
            if composer.attachment_path.trim().is_empty() || composer.busy {
                app.status = "Enter the path of a file to attach".into();
                return Task::none();
            }
            composer.busy = true;
            let path = PathBuf::from(composer.attachment_path.trim());
            let id = composer.draft.id;
            let revision = composer.draft.revision;
            Task::perform(
                add_draft_attachment(backend, id, revision, path),
                UiMessage::ComposeAttachmentAdded,
            )
        }
        UiMessage::ComposeAttachmentAdded(result) => {
            if let Some(composer) = app.composer.as_mut() {
                composer.busy = false;
                match result {
                    Ok(draft) => {
                        composer.draft = draft.clone();
                        composer.attachment_path.clear();
                        app.drafts.retain(|candidate| candidate.id != draft.id);
                        app.drafts.push(draft);
                        app.status = "Attachment added".into();
                    }
                    Err(error) => app.status = format!("Could not add attachment: {error}"),
                }
            }
            Task::none()
        }
        UiMessage::ComposeRemoveAttachment(attachment_id) => {
            let (Some(backend), Some(composer)) = (app.backend.clone(), app.composer.as_mut())
            else {
                return Task::none();
            };
            if composer.busy {
                return Task::none();
            }
            composer.busy = true;
            let id = composer.draft.id;
            let revision = composer.draft.revision;
            Task::perform(
                async move {
                    backend
                        .drafts()
                        .remove_attachment(id, revision, attachment_id)
                        .await
                        .map_err(|error| error.to_string())
                },
                UiMessage::ComposeAttachmentRemoved,
            )
        }
        UiMessage::ComposeAttachmentRemoved(result) => {
            if let Some(composer) = app.composer.as_mut() {
                composer.busy = false;
                match result {
                    Ok(draft) => {
                        composer.draft = draft.clone();
                        app.drafts.retain(|candidate| candidate.id != draft.id);
                        app.drafts.push(draft);
                        app.status = "Attachment removed".into();
                    }
                    Err(error) => app.status = format!("Could not remove attachment: {error}"),
                }
            }
            Task::none()
        }
        UiMessage::ComposeSave(intent) => begin_save_compose(app, intent),
        UiMessage::ComposeSaved(intent, result) => {
            let Some(composer) = app.composer.as_mut() else {
                return Task::none();
            };
            composer.busy = false;
            match result {
                Ok(draft) => {
                    composer.draft = draft.clone();
                    composer.dirty = false;
                    app.drafts.retain(|candidate| candidate.id != draft.id);
                    app.drafts.push(draft);
                    match intent {
                        DraftSaveIntent::Stay => app.status = "Draft autosaved".into(),
                        DraftSaveIntent::Review => {
                            if composer.draft.content.to_addresses.is_empty()
                                && composer.draft.content.cc_addresses.is_empty()
                                && composer.draft.content.bcc_addresses.is_empty()
                            {
                                app.status = "Add at least one recipient before reviewing".into();
                            } else {
                                app.screen = Screen::ComposeReview;
                                app.status =
                                    "Review recipients and attachments before sending".into();
                            }
                        }
                        DraftSaveIntent::Close => {
                            app.composer = None;
                            app.screen = app.compose_return_screen;
                            app.status = "Draft saved".into();
                        }
                    }
                }
                Err(error) => app.status = format!("Could not save draft: {error}"),
            }
            Task::none()
        }
        UiMessage::ComposeBack => {
            if app.screen == Screen::ComposeReview {
                app.screen = Screen::Compose;
                return Task::none();
            }
            if app.composer.as_ref().is_some_and(|composer| composer.dirty) {
                begin_save_compose(app, DraftSaveIntent::Close)
            } else {
                app.composer = None;
                app.screen = app.compose_return_screen;
                Task::none()
            }
        }
        UiMessage::ComposeSend => {
            let (Some(backend), Some(composer)) = (app.backend.clone(), app.composer.as_mut())
            else {
                return Task::none();
            };
            if composer.busy {
                return Task::none();
            }
            composer.busy = true;
            let id = composer.draft.id;
            let revision = composer.draft.revision;
            app.status = "Building a durable MIME snapshot…".into();
            Task::perform(
                enqueue_draft(backend, id, revision),
                UiMessage::ComposeEnqueued,
            )
        }
        UiMessage::ComposeEnqueued(result) => {
            if let Some(composer) = app.composer.as_mut() {
                composer.busy = false;
            }
            match result {
                Ok(submission) => {
                    app.drafts.retain(|draft| draft.id != submission.draft_id);
                    app.submissions
                        .retain(|candidate| candidate.id != submission.id);
                    app.submissions.insert(0, submission);
                    app.composer = None;
                    app.screen = app.compose_return_screen;
                    app.status = "Message queued for encrypted SMTP submission".into();
                }
                Err(error) => app.status = format!("Could not queue message: {error}"),
            }
            Task::none()
        }
        UiMessage::OpenOutgoing(view) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            app.screen = Screen::Outgoing(view);
            Task::perform(load_outgoing(backend), move |result| {
                UiMessage::OutgoingLoaded(view, result)
            })
        }
        UiMessage::OutgoingLoaded(view, result) => {
            if app.screen != Screen::Outgoing(view) {
                return Task::none();
            }
            match result {
                Ok(data) => {
                    app.drafts = data.drafts;
                    app.submissions = data.submissions;
                }
                Err(error) => app.status = format!("Could not load outgoing mail: {error}"),
            }
            Task::none()
        }
        UiMessage::ResumeDraft(id) => {
            let Some(draft) = app.drafts.iter().find(|draft| draft.id == id).cloned() else {
                return Task::none();
            };
            app.compose_return_screen = app.screen;
            app.composer = Some(Composer::from_draft(draft, ComposeMode::Resumed));
            app.screen = Screen::Compose;
            Task::none()
        }
        UiMessage::DeleteDraft(id, revision) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                async move {
                    backend
                        .drafts()
                        .delete(id, revision)
                        .await
                        .map_err(|error| error.to_string())
                },
                move |result| UiMessage::DraftDeleted(id, result),
            )
        }
        UiMessage::DraftDeleted(id, result) => {
            match result {
                Ok(()) => {
                    app.drafts.retain(|draft| draft.id != id);
                    app.status = "Draft deleted".into();
                }
                Err(error) => app.status = format!("Could not delete draft: {error}"),
            }
            Task::none()
        }
        UiMessage::RetrySubmission(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                async move {
                    backend
                        .outbox()
                        .retry(id)
                        .await
                        .map_err(|error| error.to_string())
                },
                UiMessage::SubmissionChanged,
            )
        }
        UiMessage::CancelSubmission(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(
                async move {
                    backend
                        .outbox()
                        .cancel(id)
                        .await
                        .map_err(|error| error.to_string())
                },
                UiMessage::SubmissionChanged,
            )
        }
        UiMessage::SubmissionChanged(result) => {
            match result {
                Ok(submission) => {
                    app.submissions
                        .retain(|candidate| candidate.id != submission.id);
                    app.submissions.insert(0, submission);
                    app.status = "Outbox updated".into();
                }
                Err(error) => app.status = format!("Could not update submission: {error}"),
            }
            Task::none()
        }
        UiMessage::TaskInputChanged(value) => {
            app.task_input = value;
            Task::none()
        }
        UiMessage::SaveTask(id) => {
            let description = app.task_input.trim().to_owned();
            if description.is_empty() {
                app.status = "Describe the thing you need to do first".into();
                return Task::none();
            }
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(save_task(backend, id, description), UiMessage::TaskSaved)
        }
        UiMessage::TaskSaved(result) => {
            match result {
                Ok(task) => {
                    app.tasks.retain(|candidate| candidate.id != task.id);
                    app.tasks.push(task);
                    app.task_input.clear();
                    app.status = "Added to your mail to-do list".into();
                }
                Err(error) => app.status = format!("Could not save task: {error}"),
            }
            Task::none()
        }
        UiMessage::CompleteTask(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            Task::perform(complete_task(backend, id), UiMessage::TaskCompleted)
        }
        UiMessage::TaskCompleted(result) => {
            match result {
                Ok(task) => {
                    app.tasks.retain(|candidate| candidate.id != task.id);
                    app.status = "Task completed".into();
                }
                Err(error) => app.status = format!("Could not complete task: {error}"),
            }
            Task::none()
        }
    }
}

fn view(app: &App) -> Element<'_, UiMessage> {
    let content: Element<'_, UiMessage> = match app.screen {
        Screen::Mail => row![message_list(app), reader(app)]
            .width(Length::Fill)
            .height(Length::Fill)
            .into(),
        Screen::Accounts => accounts_view(app),
        Screen::AccountEdit => account_editor_view(app),
        Screen::ComposeAccount => compose_account_view(app),
        Screen::Compose => compose_view(app),
        Screen::ComposeReview => compose_review_view(app),
        Screen::Outgoing(view) => outgoing_view(app, view),
    };
    let main = row![sidebar(app), content]
        .width(Length::Fill)
        .height(Length::Fill);
    let status = container(
        row![
            text(&app.status).size(12).color(MUTED),
            Space::with_width(Length::Fill),
            text(format!("Profile · {}", compact_path(&app.profile)))
                .size(11)
                .color(Color::from_rgb(0.39, 0.43, 0.50)),
        ]
        .align_y(alignment::Vertical::Center),
    )
    .height(Length::Fixed(26.0))
    .padding([4, 12])
    .style(panel(READER_CHROME, LINE));
    container(column![main, status])
        .width(Length::Fill)
        .height(Length::Fill)
        .style(panel(CANVAS, CANVAS))
        .into()
}

fn sidebar(app: &App) -> Element<'_, UiMessage> {
    let brand = row![
        container(text("L").size(22).color(Color::WHITE))
            .width(Length::Fixed(38.0))
            .height(Length::Fixed(38.0))
            .center_x(Length::Fixed(38.0))
            .center_y(Length::Fixed(38.0))
            .style(panel(ACTION, ACTION)),
        column![
            text("LIZARD").size(18).color(Color::WHITE),
            text("MAIL").size(10).color(MUTED)
        ]
        .spacing(0),
    ]
    .spacing(10)
    .align_y(alignment::Vertical::Center);
    let compose = button(
        row![text("+").size(22), text("New message").size(14)]
            .spacing(10)
            .align_y(alignment::Vertical::Center),
    )
    .padding([10, 14])
    .width(Length::Fill)
    .style(nav_button(true, ACTION))
    .on_press(UiMessage::StartCompose);
    let mut queues = column![text("WORKFLOWS").size(10).color(MUTED)].spacing(5);
    for queue in Queue::ALL {
        queues = queues.push(
            button(
                row![
                    text(queue.label()).size(14),
                    Space::with_width(Length::Fill),
                    count_badge(app.queue_count(queue), queue.accent())
                ]
                .align_y(alignment::Vertical::Center),
            )
            .width(Length::Fill)
            .padding([8, 10])
            .style(nav_button(
                app.queue == queue && matches!(app.scope, ListScope::Queue),
                queue.accent(),
            ))
            .on_press(UiMessage::SelectQueue(queue)),
        );
    }
    let mut folders = column![text("FOLDERS").size(10).color(MUTED)].spacing(3);
    for folder in app.folders.iter().take(8) {
        let selected = matches!(&app.scope, ListScope::Folder(id, _) if *id == folder.id);
        folders = folders.push(
            button(text(shorten(&folder.name, 24)).size(13))
                .width(Length::Fill)
                .padding([6, 10])
                .style(nav_button(selected, Color::from_rgb(0.36, 0.63, 0.83)))
                .on_press(UiMessage::OpenFolder(folder.id)),
        );
    }
    if app.folders.len() > 8 {
        folders = folders.push(
            text(format!("+ {} more", app.folders.len() - 8))
                .size(11)
                .color(MUTED),
        );
    }
    let outgoing = column![
        text("MAILBOX").size(10).color(MUTED),
        button(text(format!("Drafts  {}", app.drafts.len())).size(13))
            .width(Length::Fill)
            .padding([6, 10])
            .style(nav_button(
                matches!(app.screen, Screen::Outgoing(OutgoingView::Drafts)),
                FYI
            ))
            .on_press(UiMessage::OpenOutgoing(OutgoingView::Drafts)),
        button(
            text(format!(
                "Outbox  {}",
                pending_submission_count(&app.submissions)
            ))
            .size(13)
        )
        .width(Length::Fill)
        .padding([6, 10])
        .style(nav_button(
            matches!(app.screen, Screen::Outgoing(OutgoingView::Outbox)),
            COLD
        ))
        .on_press(UiMessage::OpenOutgoing(OutgoingView::Outbox)),
        button(text(format!("Sent  {}", sent_submission_count(&app.submissions))).size(13))
            .width(Length::Fill)
            .padding([6, 10])
            .style(nav_button(
                matches!(app.screen, Screen::Outgoing(OutgoingView::Sent)),
                SUCCESS
            ))
            .on_press(UiMessage::OpenOutgoing(OutgoingView::Sent)),
    ]
    .spacing(3);
    let account_copy = if app.accounts.is_empty() {
        "Add an account"
    } else if app.accounts.len() == 1 {
        "1 account"
    } else {
        "Accounts"
    };
    let account_button = button(text(account_copy).size(13))
        .width(Length::Fill)
        .padding([8, 10])
        .style(nav_button(
            matches!(app.screen, Screen::Accounts | Screen::AccountEdit),
            SUCCESS,
        ))
        .on_press(UiMessage::OpenAccounts);
    container(
        column![
            brand,
            compose,
            queues,
            horizontal_rule(1).style(rule_style(LINE)),
            scrollable(folders).height(Length::Fill),
            horizontal_rule(1).style(rule_style(LINE)),
            outgoing,
            account_button
        ]
        .spacing(16),
    )
    .padding(16)
    .width(Length::Fixed(220.0))
    .height(Length::Fill)
    .style(panel(SIDEBAR, LINE))
    .into()
}

fn management_header<'a>(title: &'a str, subtitle: &'a str) -> Element<'a, UiMessage> {
    container(
        column![
            text(title).size(26).color(Color::WHITE),
            text(subtitle).size(12).color(MUTED),
        ]
        .spacing(5),
    )
    .padding([20, 24])
    .width(Length::Fill)
    .style(panel(READER_CHROME, LINE))
    .into()
}

fn accounts_view(app: &App) -> Element<'_, UiMessage> {
    let mut cards = column![].spacing(10);
    if app.accounts.is_empty() {
        cards = cards.push(empty_state(
            "No mail accounts",
            "Connect an IMAP account to begin synchronizing mail.",
        ));
    }
    for account in &app.accounts {
        let imap = account.imap.as_ref();
        let address = imap
            .map(|settings| settings.username.as_str())
            .unwrap_or("local account");
        let server = imap
            .map(|settings| {
                format!(
                    "{}:{} · {}",
                    settings.host,
                    settings.port,
                    imap_security_label(settings.security)
                )
            })
            .unwrap_or_else(|| "Local storage".into());
        let state = app.account_states.get(&account.id);
        let state_copy = state
            .map(sync_state_label)
            .unwrap_or_else(|| "Not synchronized yet".into());
        let progress = state
            .filter(|state| state.hydration_total_messages > 0)
            .map(|state| {
                format!(
                    " · verified {}/{}",
                    state.hydration_completed_messages, state.hydration_total_messages
                )
            })
            .unwrap_or_default();
        let deleting = app.account_delete_pending == Some(account.id);
        let controls: Element<'_, UiMessage> = if deleting {
            column![
                text(format!(
                    "This removes local mail and managed credentials. Type {:?} to confirm.",
                    account.name
                ))
                .size(11)
                .color(DANGER),
                row![
                    text_input("Account name", &app.account_delete_text)
                        .on_input(UiMessage::AccountDeleteTextChanged)
                        .padding(7)
                        .size(11)
                        .style(search_style),
                    button(text("Cancel").size(11))
                        .padding([7, 10])
                        .style(nav_button(false, MUTED))
                        .on_press(UiMessage::AccountCancelDelete),
                    button(text("Remove account").size(11))
                        .padding([7, 10])
                        .style(nav_button(true, DANGER))
                        .on_press(UiMessage::AccountConfirmDelete),
                ]
                .spacing(7),
            ]
            .spacing(7)
            .into()
        } else {
            let sync_label = if app.syncing_accounts.contains(&account.id) {
                "Synchronizing…"
            } else {
                "Synchronize"
            };
            let mut sync = button(text(sync_label).size(11))
                .padding([7, 10])
                .style(nav_button(false, COLD));
            if !app.syncing_accounts.contains(&account.id) {
                sync = sync.on_press(UiMessage::AccountSync(account.id));
            }
            row![
                text(format!("{state_copy}{progress}"))
                    .size(11)
                    .color(MUTED),
                Space::with_width(Length::Fill),
                sync,
                button(text("Edit").size(11))
                    .padding([7, 10])
                    .style(nav_button(false, FYI))
                    .on_press(UiMessage::AccountEdit(account.id)),
                button(text("Remove").size(11))
                    .padding([7, 10])
                    .style(nav_button(false, DANGER))
                    .on_press(UiMessage::AccountDelete(account.id)),
            ]
            .spacing(7)
            .align_y(alignment::Vertical::Center)
            .into()
        };
        cards = cards.push(
            container(
                column![
                    row![
                        column![
                            text(&account.name).size(17).color(Color::WHITE),
                            text(address)
                                .size(12)
                                .color(Color::from_rgb(0.77, 0.80, 0.85)),
                            text(server).size(11).color(MUTED),
                        ]
                        .spacing(3),
                        Space::with_width(Length::Fill),
                        text(if app.smtp_accounts.contains_key(&account.id) {
                            "IMAP + SMTP"
                        } else {
                            "IMAP only"
                        })
                        .size(10)
                        .color(
                            if app.smtp_accounts.contains_key(&account.id) {
                                SUCCESS
                            } else {
                                FYI
                            }
                        ),
                    ],
                    controls,
                ]
                .spacing(12),
            )
            .padding(16)
            .width(Length::Fill)
            .style(panel(LIST_BG, LINE)),
        );
    }
    let controls = row![
        button(text("← Mail").size(12))
            .padding([8, 12])
            .style(nav_button(false, MUTED))
            .on_press(UiMessage::SelectQueue(app.queue)),
        Space::with_width(Length::Fill),
        button(text("+ Add account").size(12))
            .padding([9, 14])
            .style(nav_button(true, SUCCESS))
            .on_press(UiMessage::AccountNew),
    ];
    column![
        management_header("Accounts", "Credentials are stored in the OS keychain when available; synchronization runs in an isolated worker."),
        container(controls).padding([12, 24]).width(Length::Fill),
        scrollable(container(cards).padding(Padding { top: 0.0, right: 24.0, bottom: 24.0, left: 24.0 })).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn account_editor_view(app: &App) -> Element<'_, UiMessage> {
    let Some(editor) = app.account_editor.as_ref() else {
        return empty_state(
            "No account editor",
            "Return to Accounts and choose an account.",
        );
    };
    let title = if editor.account_id.is_some() {
        "Edit account"
    } else {
        "Connect mail account"
    };
    let secret_placeholder = if editor.account_id.is_some() {
        "Leave blank to keep the stored credential"
    } else {
        match editor.authentication {
            AccountAuthentication::Password => "Password or provider app password",
            AccountAuthentication::OAuthAccessToken => "OAuth access token",
        }
    };
    let form = column![
        form_field(
            "Account name",
            "Personal",
            &editor.name,
            AccountField::Name,
            false
        ),
        form_field(
            "Email / username",
            "you@example.com",
            &editor.username,
            AccountField::Username,
            false
        ),
        row![
            form_field(
                "IMAP server",
                "imap.example.com",
                &editor.imap_host,
                AccountField::ImapHost,
                false
            ),
            form_field(
                "Port",
                "993",
                &editor.imap_port,
                AccountField::ImapPort,
                false
            ),
        ]
        .spacing(10),
        row![
            setting_button(
                format!(
                    "IMAP security · {}",
                    imap_security_label(editor.imap_security)
                ),
                UiMessage::AccountToggleImapSecurity,
                COLD,
            ),
            setting_button(
                format!("Authentication · {}", editor.authentication.label()),
                UiMessage::AccountToggleAuthentication,
                FYI,
            ),
        ]
        .spacing(10),
        form_field(
            "Credential",
            secret_placeholder,
            editor.secret.as_str(),
            AccountField::Secret,
            true
        ),
        form_field(
            "Trusted delivery authentication services (optional, comma separated)",
            "mx.example.com",
            &editor.trusted_authserv_ids,
            AccountField::TrustedAuthservIds,
            false,
        ),
        horizontal_rule(1).style(rule_style(LINE)),
        text("Outgoing SMTP").size(16).color(Color::WHITE),
        text("Leave the server blank to save drafts without enabling sending.")
            .size(11)
            .color(MUTED),
        row![
            form_field(
                "SMTP server",
                "smtp.example.com",
                &editor.smtp_host,
                AccountField::SmtpHost,
                false
            ),
            form_field(
                "Port",
                "465",
                &editor.smtp_port,
                AccountField::SmtpPort,
                false
            ),
        ]
        .spacing(10),
        setting_button(
            format!(
                "SMTP security · {}",
                smtp_security_label(editor.smtp_security)
            ),
            UiMessage::AccountToggleSmtpSecurity,
            SUCCESS,
        ),
    ]
    .spacing(11);
    let mut save = button(
        text(if app.account_saving {
            "Saving…"
        } else {
            "Save and synchronize"
        })
        .size(12),
    )
    .padding([10, 16])
    .style(nav_button(true, SUCCESS));
    if !app.account_saving {
        save = save.on_press(UiMessage::AccountSave);
    }
    let controls = row![
        button(text("Cancel").size(12))
            .padding([10, 14])
            .style(nav_button(false, MUTED))
            .on_press(UiMessage::AccountCancel),
        Space::with_width(Length::Fill),
        save,
    ];
    column![
        management_header(
            title,
            "TLS is mandatory. Plaintext IMAP and SMTP are not representable."
        ),
        scrollable(
            container(column![form, controls].spacing(18))
                .padding(24)
                .max_width(850)
                .width(Length::Fill)
        )
        .height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn form_field<'a>(
    label: &'a str,
    placeholder: &'a str,
    value: &'a str,
    field: AccountField,
    secure: bool,
) -> Element<'a, UiMessage> {
    column![
        text(label).size(11).color(MUTED),
        text_input(placeholder, value)
            .on_input(move |value| UiMessage::AccountFieldChanged(field, value))
            .secure(secure)
            .padding(9)
            .size(13)
            .style(search_style),
    ]
    .spacing(4)
    .width(Length::Fill)
    .into()
}

fn setting_button(label: String, message: UiMessage, accent: Color) -> Element<'static, UiMessage> {
    button(text(label).size(11))
        .padding([9, 12])
        .style(nav_button(false, accent))
        .on_press(message)
        .into()
}

fn compose_account_view(app: &App) -> Element<'_, UiMessage> {
    let mut choices = column![].spacing(8);
    for id in &app.compose_account_candidates {
        if let Some(account) = app.accounts.iter().find(|account| account.id == *id) {
            let address = account
                .imap
                .as_ref()
                .map(|imap| imap.username.as_str())
                .unwrap_or("");
            choices = choices.push(
                button(row![
                    column![
                        text(&account.name).size(15),
                        text(address).size(11).color(MUTED)
                    ]
                    .spacing(2),
                    Space::with_width(Length::Fill),
                    text("Compose →").size(11),
                ])
                .padding(14)
                .width(Length::Fill)
                .style(nav_button(false, ACTION))
                .on_press(UiMessage::ChooseComposeAccount(*id)),
            );
        }
    }
    column![
        management_header(
            "Choose sending account",
            "The draft will use this account's identity and SMTP configuration."
        ),
        container(choices)
            .padding(24)
            .max_width(720)
            .width(Length::Fill),
        container(
            button(text("Cancel"))
                .padding([8, 12])
                .style(nav_button(false, MUTED))
                .on_press(UiMessage::ComposeBack)
        )
        .padding([0, 24]),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn compose_view(app: &App) -> Element<'_, UiMessage> {
    let Some(composer) = app.composer.as_ref() else {
        return empty_state(
            "No draft open",
            "Choose New message or resume a saved draft.",
        );
    };
    let account = app
        .accounts
        .iter()
        .find(|account| account.id == composer.draft.content.account_id);
    let from = account
        .and_then(|account| account.imap.as_ref())
        .map(|imap| imap.username.as_str())
        .unwrap_or("unknown account");
    let fields = column![
        text(format!("From · {from}")).size(11).color(MUTED),
        text_input("To — comma separated addresses", &composer.to)
            .on_input(UiMessage::ComposeToChanged)
            .padding(9)
            .size(13)
            .style(search_style),
        text_input("Cc", &composer.cc)
            .on_input(UiMessage::ComposeCcChanged)
            .padding(9)
            .size(13)
            .style(search_style),
        text_input("Bcc", &composer.bcc)
            .on_input(UiMessage::ComposeBccChanged)
            .padding(9)
            .size(13)
            .style(search_style),
        text_input("Subject", &composer.subject)
            .on_input(UiMessage::ComposeSubjectChanged)
            .padding(10)
            .size(15)
            .style(search_style),
        text_editor(&composer.body)
            .placeholder("Write your message…")
            .on_action(UiMessage::ComposeBodyAction)
            .height(Length::Fill)
            .padding(12),
    ]
    .spacing(8)
    .height(Length::Fill);
    let mut attachments = column![text("Attachments").size(12).color(MUTED)].spacing(5);
    for attachment in &composer.draft.attachments {
        attachments = attachments.push(
            row![
                text(format!(
                    "{} · {}",
                    attachment.name,
                    human_bytes(attachment.size_bytes)
                ))
                .size(11)
                .color(Color::WHITE),
                Space::with_width(Length::Fill),
                button(text("Remove").size(10))
                    .padding([5, 8])
                    .style(nav_button(false, DANGER))
                    .on_press(UiMessage::ComposeRemoveAttachment(attachment.id)),
            ]
            .align_y(alignment::Vertical::Center),
        );
    }
    attachments = attachments.push(
        row![
            text_input("/path/to/attachment.pdf", &composer.attachment_path)
                .on_input(UiMessage::ComposeAttachmentPathChanged)
                .padding(8)
                .size(11)
                .style(search_style),
            button(text("Attach file").size(11))
                .padding([8, 10])
                .style(nav_button(false, FYI))
                .on_press(UiMessage::ComposeAddAttachment),
        ]
        .spacing(7),
    );
    let mut save = button(
        text(if composer.busy {
            "Working…"
        } else {
            "Save draft"
        })
        .size(11),
    )
    .padding([8, 11])
    .style(nav_button(false, FYI));
    let mut review = button(text("Review send →").size(11))
        .padding([8, 12])
        .style(nav_button(true, ACTION));
    if !composer.busy {
        save = save.on_press(UiMessage::ComposeSave(DraftSaveIntent::Stay));
        review = review.on_press(UiMessage::ComposeSave(DraftSaveIntent::Review));
    }
    column![
        management_header(
            composer.mode.title(),
            "Drafts autosave after you pause. Attachments are streamed into bounded local storage."
        ),
        container(
            row![
                button(text("← Save and close").size(11))
                    .padding([8, 11])
                    .style(nav_button(false, MUTED))
                    .on_press(UiMessage::ComposeBack),
                Space::with_width(Length::Fill),
                save,
                review,
            ]
            .spacing(8)
        )
        .padding([10, 20])
        .width(Length::Fill),
        container(fields)
            .padding([0, 20])
            .height(Length::Fill)
            .width(Length::Fill),
        container(attachments)
            .padding(Padding {
                top: 10.0,
                right: 20.0,
                bottom: 18.0,
                left: 20.0
            })
            .width(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn compose_review_view(app: &App) -> Element<'_, UiMessage> {
    let Some(composer) = app.composer.as_ref() else {
        return empty_state("No draft open", "Return to the composer.");
    };
    let recipients = [
        (!composer.draft.content.to_addresses.is_empty())
            .then(|| format!("To · {}", composer.draft.content.to_addresses.join(", "))),
        (!composer.draft.content.cc_addresses.is_empty())
            .then(|| format!("Cc · {}", composer.draft.content.cc_addresses.join(", "))),
        (!composer.draft.content.bcc_addresses.is_empty())
            .then(|| format!("Bcc · {}", composer.draft.content.bcc_addresses.join(", "))),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join("\n");
    let attachment_copy = if composer.draft.attachments.is_empty() {
        "No attachments".into()
    } else {
        composer
            .draft
            .attachments
            .iter()
            .map(|attachment| {
                format!(
                    "{} ({})",
                    attachment.name,
                    human_bytes(attachment.size_bytes)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let smtp_ready = app
        .smtp_accounts
        .contains_key(&composer.draft.content.account_id);
    let mut send = button(
        text(if composer.busy {
            "Queueing…"
        } else {
            "Send message"
        })
        .size(13),
    )
    .padding([11, 18])
    .style(nav_button(true, SUCCESS));
    if !composer.busy && smtp_ready {
        send = send.on_press(UiMessage::ComposeSend);
    }
    let warning = if smtp_ready {
        "A durable MIME snapshot will enter the outbox. The SMTP worker retries transient failures without duplicating successful delivery."
    } else {
        "Sending is disabled because this account has no SMTP server. Go to Accounts to configure one."
    };
    column![
        management_header("Review before sending", "Verify recipients—especially Bcc—and attachment names before the message leaves your computer."),
        scrollable(
            container(
                column![
                    text(&composer.draft.content.subject).size(22).color(Color::WHITE),
                    text(recipients).size(13).color(Color::from_rgb(0.80, 0.83, 0.88)),
                    horizontal_rule(1).style(rule_style(LINE)),
                    text("Attachments").size(11).color(MUTED),
                    text(attachment_copy).size(12).color(Color::WHITE),
                    horizontal_rule(1).style(rule_style(LINE)),
                    text("Plain-text preview").size(11).color(MUTED),
                    text(shorten(&composer.draft.content.body_text, 4_000)).size(13).color(Color::WHITE),
                ]
                .spacing(12)
            )
            .padding(24)
            .max_width(900)
            .width(Length::Fill)
        )
        .height(Length::Fill),
        container(
            row![
                button(text("← Edit").size(12)).padding([10, 14]).style(nav_button(false, MUTED)).on_press(UiMessage::ComposeBack),
                text(warning).size(10).color(if smtp_ready { MUTED } else { DANGER }),
                Space::with_width(Length::Fill),
                send,
            ]
            .spacing(12)
            .align_y(alignment::Vertical::Center)
        )
        .padding([12, 20])
        .width(Length::Fill)
        .style(panel(READER_CHROME, LINE)),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn outgoing_view(app: &App, view: OutgoingView) -> Element<'_, UiMessage> {
    let tabs = row![
        outgoing_tab(OutgoingView::Drafts, view, app.drafts.len()),
        outgoing_tab(
            OutgoingView::Outbox,
            view,
            pending_submission_count(&app.submissions)
        ),
        outgoing_tab(
            OutgoingView::Sent,
            view,
            sent_submission_count(&app.submissions)
        ),
        Space::with_width(Length::Fill),
        button(text("← Mail").size(11))
            .padding([7, 10])
            .style(nav_button(false, MUTED))
            .on_press(UiMessage::SelectQueue(app.queue)),
    ]
    .spacing(6);
    let mut rows = column![].spacing(8);
    let mut has_rows = false;
    match view {
        OutgoingView::Drafts => {
            for draft in app
                .drafts
                .iter()
                .filter(|draft| draft.status == DraftStatus::Editing)
            {
                has_rows = true;
                rows = rows.push(draft_row(draft));
            }
        }
        OutgoingView::Outbox => {
            for submission in app
                .submissions
                .iter()
                .filter(|submission| submission.status != SubmissionStatus::Sent)
            {
                has_rows = true;
                rows = rows.push(submission_row(submission, false));
            }
        }
        OutgoingView::Sent => {
            for submission in app
                .submissions
                .iter()
                .filter(|submission| submission.status == SubmissionStatus::Sent)
            {
                has_rows = true;
                rows = rows.push(submission_row(submission, true));
            }
        }
    }
    let empty = match view {
        OutgoingView::Drafts => "No saved drafts.",
        OutgoingView::Outbox => "The outbox is clear.",
        OutgoingView::Sent => "No messages have been submitted from this profile yet.",
    };
    if !has_rows {
        rows = rows.push(empty_state(view.label(), empty));
    }
    column![
        management_header(view.label(), "Durable local sending state survives restarts and records ambiguous or failed delivery explicitly."),
        container(tabs).padding([10, 20]).width(Length::Fill),
        scrollable(container(rows).padding(Padding { top: 0.0, right: 20.0, bottom: 20.0, left: 20.0 })).height(Length::Fill),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn outgoing_tab(
    view: OutgoingView,
    active: OutgoingView,
    count: usize,
) -> Element<'static, UiMessage> {
    button(text(format!("{}  {count}", view.label())).size(12))
        .padding([8, 12])
        .style(nav_button(view == active, ACTION))
        .on_press(UiMessage::OpenOutgoing(view))
        .into()
}

fn draft_row(draft: &Draft) -> Element<'_, UiMessage> {
    container(
        row![
            column![
                text(if draft.content.subject.trim().is_empty() {
                    "(no subject)"
                } else {
                    &draft.content.subject
                })
                .size(15)
                .color(Color::WHITE),
                text(format!(
                    "To: {} · updated {}",
                    draft.content.to_addresses.join(", "),
                    format_full_time(draft.updated_at)
                ))
                .size(11)
                .color(MUTED),
            ]
            .spacing(3),
            Space::with_width(Length::Fill),
            button(text("Resume").size(11))
                .padding([7, 10])
                .style(nav_button(false, ACTION))
                .on_press(UiMessage::ResumeDraft(draft.id)),
            button(text("Delete").size(11))
                .padding([7, 10])
                .style(nav_button(false, DANGER))
                .on_press(UiMessage::DeleteDraft(draft.id, draft.revision)),
        ]
        .spacing(7)
        .align_y(alignment::Vertical::Center),
    )
    .padding(14)
    .width(Length::Fill)
    .style(panel(LIST_BG, LINE))
    .into()
}

fn submission_row(submission: &Submission, sent: bool) -> Element<'_, UiMessage> {
    let status = format!("{:?}", submission.status).replace('_', " ");
    let detail = submission
        .last_error
        .as_deref()
        .or(submission.smtp_response.as_deref())
        .unwrap_or("Awaiting the SMTP worker");
    let mut controls = row![].spacing(6);
    if !sent
        && matches!(
            submission.status,
            SubmissionStatus::Failed | SubmissionStatus::Cancelled
        )
    {
        controls = controls.push(
            button(text("Retry").size(11))
                .padding([7, 10])
                .style(nav_button(false, SUCCESS))
                .on_press(UiMessage::RetrySubmission(submission.id)),
        );
    }
    if !sent
        && matches!(
            submission.status,
            SubmissionStatus::Pending | SubmissionStatus::RetryScheduled | SubmissionStatus::Failed
        )
    {
        controls = controls.push(
            button(text("Cancel").size(11))
                .padding([7, 10])
                .style(nav_button(false, DANGER))
                .on_press(UiMessage::CancelSubmission(submission.id)),
        );
    }
    container(
        row![
            column![
                text(format!("{} · {}", status, submission.rfc_message_id))
                    .size(14)
                    .color(if sent { SUCCESS } else { Color::WHITE }),
                text(shorten(detail, 160)).size(11).color(MUTED),
                text(format!(
                    "attempts {} · {}",
                    submission.attempts,
                    format_full_time(submission.updated_at)
                ))
                .size(10)
                .color(MUTED),
            ]
            .spacing(3),
            Space::with_width(Length::Fill),
            controls,
        ]
        .align_y(alignment::Vertical::Center),
    )
    .padding(14)
    .width(Length::Fill)
    .style(panel(LIST_BG, LINE))
    .into()
}

fn message_list(app: &App) -> Element<'_, UiMessage> {
    let scope_title = match &app.scope {
        ListScope::Queue => app.mode.label().to_owned(),
        ListScope::Folder(_, name) => name.clone(),
        ListScope::Person(name, addresses) => format!(
            "{name} · {}",
            addresses.first().map(String::as_str).unwrap_or("")
        ),
        ListScope::Search(query) => format!("Search · {query}"),
    };
    let queue_tabs = Queue::ALL
        .into_iter()
        .fold(row![].spacing(4), |tabs, queue| {
            tabs.push(
                button(text(queue.label()).size(12))
                    .padding([6, 10])
                    .style(nav_button(app.queue == queue, queue.accent()))
                    .on_press(UiMessage::SelectQueue(queue)),
            )
        });
    let mode_tabs = [ViewMode::Inbox, ViewMode::People, ViewMode::Tasks]
        .into_iter()
        .fold(row![].spacing(4), |tabs, mode| {
            let enabled =
                mode != ViewMode::People || matches!(app.queue, Queue::Action | Queue::Fyi);
            let control = button(text(mode.label()).size(12))
                .padding([5, 9])
                .style(nav_button(app.mode == mode, app.queue.accent()));
            tabs.push(if enabled {
                control.on_press(UiMessage::SelectMode(mode))
            } else {
                control
            })
        });
    let search = text_input(
        "Search mail — from:, subject:, has:attachment…",
        &app.search_input,
    )
    .on_input(UiMessage::SearchChanged)
    .on_submit(UiMessage::SearchSubmit)
    .padding(9)
    .size(12)
    .style(search_style);
    let header = column![
        queue_tabs,
        row![
            column![
                text(scope_title).size(20).color(Color::WHITE),
                text(app.queue.subtitle())
                    .size(11)
                    .color(app.queue.accent())
            ]
            .spacing(2),
            Space::with_width(Length::Fill)
        ]
        .align_y(alignment::Vertical::Center),
        mode_tabs,
        search,
    ]
    .spacing(11);
    let body: Element<'_, UiMessage> = if app.loading_list || app.loading_people {
        container(text("Loading…").size(14).color(MUTED))
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    } else {
        match app.mode {
            ViewMode::Inbox => inbox_rows(app),
            ViewMode::People => people_rows(app),
            ViewMode::Tasks => task_rows(app),
        }
    };
    container(column![header, horizontal_rule(1).style(rule_style(LINE)), body].spacing(12))
        .padding([14, 12])
        .width(Length::Fixed(400.0))
        .height(Length::Fill)
        .style(panel(LIST_BG, LINE))
        .into()
}

fn inbox_rows(app: &App) -> Element<'_, UiMessage> {
    if app.messages.is_empty() {
        return empty_state(
            if matches!(app.scope, ListScope::Search(_)) {
                "Nothing matched this search"
            } else {
                "This view is clear"
            },
            "No message needs your attention here.",
        );
    }
    let mut rows = column![].spacing(5);
    for message in &app.messages {
        rows = rows.push(message_row(
            app,
            message,
            app.active_tab == Some(message.id),
        ));
    }
    scrollable(rows).height(Length::Fill).into()
}

fn message_row<'a>(
    app: &'a App,
    message: &'a MessageSummary,
    selected: bool,
) -> Element<'a, UiMessage> {
    let from_address = message.from_address.as_deref().unwrap_or("Unknown sender");
    let sender = if message.inbox_class == InboxClass::Warm {
        app.contact_for_address(from_address)
            .map(|contact| contact.display_name.as_str())
            .or(message.from_name.as_deref())
            .unwrap_or(from_address)
    } else {
        from_address
    };
    let accent = inbox_accent(message.inbox_class);
    let weight_color = if message.is_read {
        Color::from_rgb(0.70, 0.73, 0.78)
    } else {
        Color::WHITE
    };
    let dot = if message.is_read { "·" } else { "●" };
    let attachment = if message.has_attachment {
        "  +file"
    } else {
        ""
    };
    let subject = message.subject.as_deref().unwrap_or("(no subject)");
    button(
        row![
            text(dot).size(10).color(accent),
            column![
                row![
                    text(shorten(sender, 29)).size(13).color(weight_color),
                    Space::with_width(Length::Fill),
                    text(format_time(message.received_at)).size(10).color(MUTED)
                ],
                text(shorten(subject, 47)).size(13).color(weight_color),
                text(format!("{}{}", shorten(&message.preview, 58), attachment))
                    .size(11)
                    .color(MUTED),
            ]
            .spacing(3),
        ]
        .spacing(8),
    )
    .padding([9, 8])
    .width(Length::Fill)
    .style(message_button(selected, accent))
    .on_press(UiMessage::OpenMessage(message.clone()))
    .into()
}

fn people_rows(app: &App) -> Element<'_, UiMessage> {
    if app.people.is_empty() {
        return empty_state(
            "No known senders in this view",
            "Mail is grouped only by its exact From address.",
        );
    }
    let mut rows = column![].spacing(6);
    for person in &app.people {
        let name = app
            .contact(person.contact_id)
            .map(|contact| contact.display_name.as_str())
            .unwrap_or(person.latest_from_address.as_str());
        let unread = if person.unread_count == 0 {
            "all handled".into()
        } else {
            format!("{} unread", person.unread_count)
        };
        rows = rows.push(
            button(
                row![
                    container(text(initials(name)).size(13).color(Color::WHITE))
                        .width(Length::Fixed(36.0))
                        .height(Length::Fixed(36.0))
                        .center_x(Length::Fixed(36.0))
                        .center_y(Length::Fixed(36.0))
                        .style(panel(app.queue.accent(), app.queue.accent())),
                    column![
                        row![
                            text(shorten(name, 29))
                                .size(14)
                                .color(if person.unread_count > 0 {
                                    Color::WHITE
                                } else {
                                    Color::from_rgb(0.61, 0.64, 0.69)
                                }),
                            Space::with_width(Length::Fill),
                            text(format_time(person.latest_received_at))
                                .size(10)
                                .color(MUTED)
                        ],
                        text(format!("{} · {} messages", unread, person.message_count))
                            .size(11)
                            .color(if person.unread_count > 0 {
                                app.queue.accent()
                            } else {
                                MUTED
                            }),
                    ]
                    .spacing(4),
                ]
                .spacing(10)
                .align_y(alignment::Vertical::Center),
            )
            .padding(9)
            .width(Length::Fill)
            .style(message_button(false, app.queue.accent()))
            .on_press(UiMessage::OpenPerson(person.contact_id)),
        );
    }
    scrollable(rows).height(Length::Fill).into()
}

fn task_rows(app: &App) -> Element<'_, UiMessage> {
    if app.tasks.is_empty() {
        return empty_state(
            "Your mail to-do list is clear",
            "Open a message and add a one-line next action.",
        );
    }
    let mut rows = column![].spacing(7);
    for task in &app.tasks {
        rows = rows.push(
            container(
                column![
                    button(text(&task.description).size(13).color(Color::WHITE))
                        .padding(0)
                        .style(transparent_button)
                        .on_press(UiMessage::OpenMessage(task.message.clone())),
                    text(format!(
                        "{} · {}",
                        task.message
                            .from_address
                            .as_deref()
                            .unwrap_or("unknown sender"),
                        task.message.subject.as_deref().unwrap_or("(no subject)")
                    ))
                    .size(11)
                    .color(MUTED),
                    button(text("Mark task done").size(11))
                        .padding([5, 8])
                        .style(nav_button(false, SUCCESS))
                        .on_press(UiMessage::CompleteTask(task.id)),
                ]
                .spacing(7),
            )
            .padding(10)
            .width(Length::Fill)
            .style(panel(Color::from_rgb(0.095, 0.115, 0.15), LINE)),
        );
    }
    scrollable(rows).height(Length::Fill).into()
}

fn reader(app: &App) -> Element<'_, UiMessage> {
    let content: Element<'_, UiMessage> = if let Some(message) = app.active_message() {
        reader_message(app, message)
    } else if app.loading_reader {
        container(text("Opening local verified copy…").size(15).color(MUTED))
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    } else {
        reader_empty(app)
    };
    container(column![reader_tabs(app), content])
        .width(Length::Fill)
        .height(Length::Fill)
        .style(panel(READER_CHROME, LINE))
        .into()
}

fn reader_tabs(app: &App) -> Element<'_, UiMessage> {
    let mut tabs = row![].spacing(2);
    if app.tabs.is_empty() {
        tabs = tabs.push(
            container(text("No message open").size(11).color(MUTED))
                .padding([7, 12])
                .width(Length::Fill),
        );
    } else {
        for tab in &app.tabs {
            let active = app.active_tab == Some(tab.id);
            tabs = tabs.push(
                row![
                    button(text(shorten(&tab.subject, 24)).size(11))
                        .padding([7, 10])
                        .style(tab_button(active))
                        .on_press(UiMessage::SelectTab(tab.id)),
                    button(text("×").size(12))
                        .padding([7, 6])
                        .style(tab_button(active))
                        .on_press(UiMessage::CloseTab(tab.id)),
                ]
                .spacing(0),
            );
        }
        tabs = tabs.push(Space::with_width(Length::Fill));
    }
    container(tabs)
        .height(Length::Fixed(34.0))
        .width(Length::Fill)
        .style(panel(Color::from_rgb(0.043, 0.052, 0.071), LINE))
        .into()
}

fn reader_empty(app: &App) -> Element<'_, UiMessage> {
    let accent = app.queue.accent();
    container(
        column![
            container(text("L").size(38).color(Color::WHITE))
                .width(Length::Fixed(72.0))
                .height(Length::Fixed(72.0))
                .center_x(Length::Fixed(72.0))
                .center_y(Length::Fixed(72.0))
                .style(panel(accent, accent)),
            text("Choose a message").size(24).color(Color::WHITE),
            text("It will open in a tab, so you can keep several threads at hand.")
                .size(13)
                .color(MUTED),
        ]
        .spacing(12)
        .align_x(alignment::Horizontal::Center),
    )
    .center_x(Length::Fill)
    .center_y(Length::Fill)
    .into()
}

fn reader_message<'a>(app: &'a App, message: &'a Message) -> Element<'a, UiMessage> {
    let blocked =
        message_is_blocked(message) && !app.restricted_overrides.contains(&message.summary.id);
    let identity = identity_presentation(app, message);
    let accent = inbox_accent(message.summary.inbox_class);
    let dkim = dkim_summary(message);
    let dkim_color = match message.dkim.status {
        DkimAuthenticationStatus::Pass => SUCCESS,
        DkimAuthenticationStatus::Failed => DANGER,
        DkimAuthenticationStatus::Unsigned | DkimAuthenticationStatus::TemporaryFailure => FYI,
        DkimAuthenticationStatus::NotEvaluated => MUTED,
    };
    let route_action = if app.queue == Queue::Action {
        reader_action(
            "Move to FYI",
            FYI,
            UiMessage::RouteThread(message.summary.thread_id, WarmRoute::Fyi),
        )
    } else {
        reader_action(
            "Move to Action",
            ACTION,
            UiMessage::RouteThread(message.summary.thread_id, WarmRoute::Action),
        )
    };
    let header = container(
        column![
            row![
                column![
                    text(message.summary.subject.as_deref().unwrap_or("(no subject)"))
                        .size(22)
                        .color(INK),
                    text(identity.primary).size(14).color(INK),
                    text(identity.secondary)
                        .size(11)
                        .color(Color::from_rgb(0.38, 0.40, 0.43))
                ]
                .spacing(4),
                Space::with_width(Length::Fill),
                text(format_full_time(message.summary.received_at))
                    .size(11)
                    .color(Color::from_rgb(0.39, 0.40, 0.43)),
            ]
            .align_y(alignment::Vertical::Top),
            row![
                container(text(dkim).size(11).color(dkim_color))
                    .padding([5, 8])
                    .style(panel(
                        Color::from_rgba(dkim_color.r, dkim_color.g, dkim_color.b, 0.10),
                        dkim_color
                    )),
                Space::with_width(Length::Fill),
                reader_action(
                    "Reply",
                    ACTION,
                    UiMessage::Reply(message.summary.id, ReplyAudience::Sender),
                ),
                reader_action(
                    "Reply all",
                    ACTION,
                    UiMessage::Reply(message.summary.id, ReplyAudience::All),
                ),
                reader_action("Forward", FYI, UiMessage::Forward(message.summary.id)),
                reader_action(
                    "Done",
                    SUCCESS,
                    UiMessage::SetWork(message.summary.thread_id, ThreadWorkStatus::Done)
                ),
                reader_action(
                    "Waiting",
                    FYI,
                    UiMessage::SetWork(message.summary.thread_id, ThreadWorkStatus::Waiting)
                ),
                reader_action(
                    "Later",
                    COLD,
                    UiMessage::SetWork(message.summary.thread_id, ThreadWorkStatus::Snoozed)
                ),
                route_action,
            ]
            .spacing(6)
            .align_y(alignment::Vertical::Center),
        ]
        .spacing(12),
    )
    .padding([16, 20])
    .width(Length::Fill)
    .style(panel(PAPER, accent));
    let task_box = row![
        text_input("Add a one-line next action…", &app.task_input)
            .on_input(UiMessage::TaskInputChanged)
            .on_submit(UiMessage::SaveTask(message.summary.id))
            .padding(8)
            .size(12)
            .style(search_style),
        button(text("Add to-do").size(11))
            .padding([8, 10])
            .style(nav_button(true, ACTION))
            .on_press(UiMessage::SaveTask(message.summary.id)),
    ]
    .spacing(7);
    let body: Element<'_, UiMessage> = if blocked {
        restricted_view(message)
    } else if let Some(rendered) = app.rendered.get(&message.summary.id) {
        scrollable(
            column![
                safety_findings(message),
                image_widget(rendered.handle.clone())
                    .width(Length::Fill)
                    .height(Length::Fixed(
                        rendered.height as f32 * (760.0 / rendered.width as f32).min(1.0)
                    )),
            ]
            .spacing(0),
        )
        .height(Length::Fill)
        .into()
    } else if app.loading_reader {
        container(
            text("Rendering in an isolated process…")
                .size(14)
                .color(MUTED),
        )
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .into()
    } else {
        scrollable(
            column![
                safety_findings(message),
                container(text(&message.body_text).size(14).color(INK))
                    .padding(24)
                    .width(Length::Fill)
                    .style(panel(PAPER, PAPER)),
            ]
            .spacing(0),
        )
        .height(Length::Fill)
        .into()
    };
    column![header, task_box, body]
        .spacing(0)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn restricted_view(message: &Message) -> Element<'_, UiMessage> {
    let domain = message
        .summary
        .from_address
        .as_deref()
        .and_then(|address| address.rsplit_once('@').map(|(_, domain)| domain))
        .unwrap_or("the visible sender");
    let explanations = message
        .findings
        .iter()
        .filter(|finding| {
            finding.dismissed_at.is_none() && finding.severity >= FindingSeverity::Warning
        })
        .take(5)
        .fold(column![].spacing(7), |content, finding| {
            content.push(
                container(
                    text(finding.text.as_deref().unwrap_or(finding.code.as_str()))
                        .size(12)
                        .color(INK),
                )
                .padding(9)
                .width(Length::Fill)
                .style(panel(Color::from_rgb(1.0, 0.91, 0.68), FYI)),
            )
        });
    container(column![
        text("This message needs a deliberate choice").size(23).color(DANGER),
        text(format!("The message claims to be from {domain}, but its security evidence is unsafe or contradictory.")).size(14).color(INK),
        explanations,
        text("The safest option is to close this message. If you continue, links remain ordinary untrusted message content.").size(12).color(Color::from_rgb(0.34, 0.35, 0.37)),
        button(text("Read restricted copy").size(13)).padding([10, 14]).style(nav_button(true, DANGER)).on_press(UiMessage::ReadRestricted(message.summary.id)),
    ].spacing(16)).padding(28).width(Length::Fill).height(Length::Fill).style(panel(Color::from_rgb(1.0, 0.96, 0.82), DANGER)).into()
}

fn safety_findings(message: &Message) -> Element<'_, UiMessage> {
    let active = message
        .findings
        .iter()
        .filter(|finding| finding.dismissed_at.is_none())
        .collect::<Vec<_>>();
    if active.is_empty() {
        return Space::with_height(Length::Shrink).into();
    }
    let highest = active
        .iter()
        .map(|finding| finding.severity)
        .max()
        .unwrap_or(FindingSeverity::Information);
    let color = match highest {
        FindingSeverity::Information => COLD,
        FindingSeverity::Warning => FYI,
        FindingSeverity::Danger => DANGER,
    };
    let mut content = column![text(format!("Safety · {} finding(s)", active.len()))
        .size(12)
        .color(color)]
    .spacing(4);
    for finding in active.into_iter().take(4) {
        content = content.push(
            text(finding.text.as_deref().unwrap_or(finding.code.as_str()))
                .size(11)
                .color(INK),
        );
    }
    container(content)
        .padding([9, 16])
        .width(Length::Fill)
        .style(panel(Color::from_rgb(1.0, 0.94, 0.79), color))
        .into()
}

struct IdentityPresentation {
    primary: String,
    secondary: String,
}

fn identity_presentation(app: &App, message: &Message) -> IdentityPresentation {
    let address = message
        .summary
        .from_address
        .as_deref()
        .unwrap_or("missing From address");
    if message.summary.inbox_class == InboxClass::Warm {
        if let Some(contact) = app.contact_for_address(address) {
            return IdentityPresentation {
                primary: contact.display_name.clone(),
                secondary: address.to_owned(),
            };
        }
    }
    let claim = message
        .summary
        .from_name
        .as_deref()
        .filter(|name| !name.trim().is_empty())
        .map(|name| format!("This address claims to be {name}"))
        .unwrap_or_else(|| "Not in your contacts".into());
    IdentityPresentation {
        primary: address.to_owned(),
        secondary: claim,
    }
}

fn message_is_blocked(message: &Message) -> bool {
    message.dkim.status == DkimAuthenticationStatus::Failed
        || message.findings.iter().any(|finding| {
            finding.dismissed_at.is_none()
                && finding.presentation == FindingPresentation::OpenInterstitial
                && finding.severity >= FindingSeverity::Warning
        })
}

fn dkim_summary(message: &Message) -> String {
    if let Some(signature) = message.dkim.signatures.iter().find(|signature| {
        signature.status == DkimSignatureStatus::Pass && signature.from_domain_aligned == Some(true)
    }) {
        return format!(
            "Signed by {}",
            signature
                .signing_domain
                .as_deref()
                .unwrap_or("an unknown domain")
        );
    }
    if let Some(signature) = message.dkim.signatures.first() {
        let domain = signature
            .signing_domain
            .as_deref()
            .unwrap_or("unknown domain");
        return match signature.status {
            DkimSignatureStatus::Pass => {
                format!("{domain} signed it, but not for the visible From domain")
            }
            DkimSignatureStatus::Fail => format!("Signature claiming {domain} failed"),
            DkimSignatureStatus::Neutral | DkimSignatureStatus::PermanentError => {
                format!("Signature claiming {domain} did not verify")
            }
            DkimSignatureStatus::TemporaryError => format!("Could not verify {domain} yet"),
        };
    }
    match message.dkim.status {
        DkimAuthenticationStatus::Unsigned => "Unsigned — the sender site did not sign it".into(),
        DkimAuthenticationStatus::Pass => {
            "A signature passed without proving the visible sender".into()
        }
        DkimAuthenticationStatus::Failed => "A DKIM signature failed verification".into(),
        DkimAuthenticationStatus::TemporaryFailure => {
            "Signature verification is temporarily unavailable".into()
        }
        DkimAuthenticationStatus::NotEvaluated => "Signature has not been evaluated".into(),
    }
}

fn maybe_render_active(app: &mut App, id: MessageId) -> Task<UiMessage> {
    if app.rendered.contains_key(&id) {
        return Task::none();
    }
    let Some(message) = app.loaded.get(&id) else {
        return Task::none();
    };
    if message_is_blocked(message) && !app.restricted_overrides.contains(&id) {
        return Task::none();
    }
    let html = email_document(message);
    app.loading_reader = true;
    Task::perform(render_mail(id, html), UiMessage::MessageRendered)
}

fn finish_mutation(app: &mut App, result: Result<String, String>) -> Task<UiMessage> {
    match result {
        Ok(status) => app.status = status,
        Err(error) => {
            app.status = format!("Could not save change: {error}");
            return Task::none();
        }
    }
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    let queue = app.queue;
    app.loading_list = true;
    Task::perform(load_queue(backend, queue), move |result| {
        UiMessage::QueueLoaded(queue, result)
    })
}

fn subscription(_: &App) -> Subscription<UiMessage> {
    time::every(Duration::from_secs(1)).map(|_| UiMessage::Tick)
}

fn queue_account_sync(app: &mut App, id: AccountId) {
    if !app.syncing_accounts.contains(&id) && !app.sync_queue.contains(&id) {
        app.sync_queue.push_back(id);
    }
}

fn start_next_account_sync(app: &mut App) -> Task<UiMessage> {
    if !app.syncing_accounts.is_empty() {
        return Task::none();
    }
    let Some(id) = app.sync_queue.pop_front() else {
        return Task::none();
    };
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    app.syncing_accounts.insert(id);
    Task::perform(sync_account(backend, id), move |result| {
        UiMessage::AccountSynced(id, result)
    })
}

fn create_new_composer(app: &mut App, account_id: AccountId) -> Task<UiMessage> {
    let Some(backend) = app.backend.clone() else {
        return Task::none();
    };
    app.status = "Creating durable draft…".into();
    Task::perform(create_new_draft(backend, account_id), |result| {
        UiMessage::ComposerOpened(ComposeMode::New, result)
    })
}

fn update_composer_text(app: &mut App, update: impl FnOnce(&mut Composer)) -> Task<UiMessage> {
    if let Some(composer) = app.composer.as_mut() {
        update(composer);
        composer.dirty = true;
        composer.last_edit = Instant::now();
    }
    Task::none()
}

fn begin_save_compose(app: &mut App, intent: DraftSaveIntent) -> Task<UiMessage> {
    let (Some(backend), Some(composer)) = (app.backend.clone(), app.composer.as_mut()) else {
        return Task::none();
    };
    if composer.busy {
        return Task::none();
    }
    let to = match parse_recipient_list(&composer.to) {
        Ok(value) => value,
        Err(error) => {
            app.status = error;
            return Task::none();
        }
    };
    let cc = match parse_recipient_list(&composer.cc) {
        Ok(value) => value,
        Err(error) => {
            app.status = error;
            return Task::none();
        }
    };
    let bcc = match parse_recipient_list(&composer.bcc) {
        Ok(value) => value,
        Err(error) => {
            app.status = error;
            return Task::none();
        }
    };
    let mut content = composer.draft.content.clone();
    content.to_addresses = to;
    content.cc_addresses = cc;
    content.bcc_addresses = bcc;
    content.subject = composer.subject.clone();
    content.body_text = composer.body.text().trim_end_matches('\n').to_owned();
    content.body_html = None;
    let id = composer.draft.id;
    let revision = composer.draft.revision;
    composer.busy = true;
    Task::perform(save_draft(backend, id, revision, content), move |result| {
        UiMessage::ComposeSaved(intent, result)
    })
}

async fn save_account(
    backend: Backend,
    mut editor: AccountEditor,
) -> Result<AccountSaveOutput, String> {
    let name = editor.name.trim().to_owned();
    let username = editor.username.trim().to_owned();
    let host = editor.imap_host.trim().to_owned();
    if name.is_empty() || username.is_empty() || host.is_empty() {
        return Err("Account name, email/username, and IMAP server are required".into());
    }
    let imap_port = parse_port(&editor.imap_port, "IMAP")?;
    let smtp_host = editor.smtp_host.trim().to_owned();
    let smtp_port = if smtp_host.is_empty() {
        None
    } else {
        Some(parse_port(&editor.smtp_port, "SMTP")?)
    };
    let trusted_authserv_ids = parse_trusted_authserv_ids(&editor.trusted_authserv_ids)?;
    let authentication_changed = editor
        .original_authentication
        .is_some_and(|original| original != editor.authentication);
    if (editor.account_id.is_none() || authentication_changed) && editor.secret.is_empty() {
        return Err(format!(
            "Enter the {}",
            editor.authentication.label().to_ascii_lowercase()
        ));
    }
    let account_value = NewAccount {
        name,
        kind: AccountKind::Imap,
        credential_ref: editor.credential_ref.clone(),
        imap: Some(ImapSettings {
            host,
            port: imap_port,
            username: username.clone(),
            security: editor.imap_security,
        }),
    };
    let account = if let Some(id) = editor.account_id {
        let mut saved = backend
            .accounts()
            .update(id, account_value)
            .await
            .map_err(|error| error.to_string())?;
        if !editor.secret.is_empty() {
            let secret = std::mem::take(&mut *editor.secret);
            saved = backend
                .accounts()
                .set_credential(id, editor.authentication.credential(secret))
                .await
                .map_err(|error| error.to_string())?;
        }
        saved
    } else {
        let secret = std::mem::take(&mut *editor.secret);
        backend
            .accounts()
            .add_with_credential(
                NewAccount {
                    credential_ref: None,
                    ..account_value
                },
                editor.authentication.credential(secret),
            )
            .await
            .map_err(|error| error.to_string())?
    };
    let mut warning = None;
    let account = match backend
        .accounts()
        .set_trusted_authserv_ids(account.id, trusted_authserv_ids)
        .await
    {
        Ok(account) => account,
        Err(error) => {
            record_warning(
                &mut warning,
                format!("trusted authentication services were not saved: {error}"),
            );
            account
        }
    };
    let smtp = if smtp_host.is_empty() {
        if editor.had_smtp {
            if let Err(error) = backend.sending().remove_smtp(account.id).await {
                record_warning(&mut warning, format!("SMTP removal failed: {error}"));
                let smtp = backend.sending().smtp_account(account.id).await.ok();
                return Ok(AccountSaveOutput {
                    account,
                    smtp,
                    warning,
                });
            }
        }
        None
    } else if let Some(credential_ref) = account.credential_ref.clone() {
        let smtp_port = smtp_port.ok_or_else(|| "SMTP port is required".to_owned())?;
        let settings = SmtpSettings {
            host: smtp_host,
            port: smtp_port,
            username,
            security: editor.smtp_security,
            auth: match editor.authentication {
                AccountAuthentication::Password => SmtpAuthMethod::Password,
                AccountAuthentication::OAuthAccessToken => SmtpAuthMethod::XOAuth2,
            },
        };
        match backend
            .sending()
            .configure_smtp(account.id, settings, credential_ref)
            .await
        {
            Ok(smtp) => Some(smtp),
            Err(error) => {
                record_warning(&mut warning, format!("SMTP was not configured: {error}"));
                backend.sending().smtp_account(account.id).await.ok()
            }
        }
    } else {
        record_warning(
            &mut warning,
            "the account has no credential reference for SMTP",
        );
        None
    };
    Ok(AccountSaveOutput {
        account,
        smtp,
        warning,
    })
}

fn record_warning(warning: &mut Option<String>, message: impl Into<String>) {
    let message = message.into();
    match warning {
        Some(existing) => {
            existing.push_str("; ");
            existing.push_str(&message);
        }
        None => *warning = Some(message),
    }
}

async fn load_account_editor(
    backend: Backend,
    account: Account,
    smtp: Option<SmtpAccount>,
) -> Result<AccountEditor, String> {
    let authentication = match account.credential_ref.as_deref() {
        Some(reference) => match backend
            .credentials()
            .resolve(reference)
            .await
            .map_err(|error| error.to_string())?
        {
            ImapCredential::Password(_) => AccountAuthentication::Password,
            ImapCredential::OAuth2 { .. } => AccountAuthentication::OAuthAccessToken,
        },
        None => AccountAuthentication::Password,
    };
    AccountEditor::from_account(&account, authentication, smtp.as_ref())
        .ok_or_else(|| "account is missing IMAP settings".into())
}

async fn sync_account(
    backend: Backend,
    account_id: AccountId,
) -> Result<ImapAccountSyncReport, String> {
    backend
        .managed_imap_account_engine(ImapAccountEngineConfig::default())
        .map_err(|error| error.to_string())?
        .sync_once(account_id)
        .await
        .map_err(|error| error.to_string())
}

async fn load_account_states(
    backend: Backend,
    account_ids: Vec<AccountId>,
) -> Result<HashMap<AccountId, ImapAccountSyncState>, String> {
    let engine = backend
        .managed_imap_account_engine_in_process(ImapAccountEngineConfig::default())
        .map_err(|error| error.to_string())?;
    let mut states = HashMap::new();
    for id in account_ids {
        let state = engine.state(id).await.map_err(|error| error.to_string())?;
        states.insert(id, state);
    }
    Ok(states)
}

async fn delete_account(backend: Backend, id: AccountId) -> Result<(), String> {
    backend
        .accounts()
        .remove(id)
        .await
        .map_err(|error| error.to_string())
}

async fn create_new_draft(backend: Backend, account_id: AccountId) -> Result<Draft, String> {
    backend
        .drafts()
        .create(DraftContent {
            account_id,
            identity_id: None,
            thread_id: ThreadId::new(),
            parent_message_id: None,
            to_addresses: Vec::new(),
            cc_addresses: Vec::new(),
            bcc_addresses: Vec::new(),
            subject: String::new(),
            body_text: String::new(),
            body_html: None,
            in_reply_to: None,
            references: Vec::new(),
        })
        .await
        .map_err(|error| error.to_string())
}

async fn open_reply(
    backend: Backend,
    account_id: AccountId,
    message_id: MessageId,
    audience: ReplyAudience,
) -> Result<Draft, String> {
    if let Some(draft) = backend
        .drafts()
        .editing_reply(account_id, message_id)
        .await
        .map_err(|error| error.to_string())?
    {
        return Ok(draft);
    }
    backend
        .drafts()
        .create_reply(account_id, message_id, audience)
        .await
        .map_err(|error| error.to_string())
}

async fn open_forward(
    backend: Backend,
    account_id: AccountId,
    message_id: MessageId,
) -> Result<Draft, String> {
    backend
        .drafts()
        .create_forward(account_id, message_id, SendingLimits::default())
        .await
        .map_err(|error| error.to_string())
}

async fn save_draft(
    backend: Backend,
    id: DraftId,
    revision: u32,
    content: DraftContent,
) -> Result<Draft, String> {
    backend
        .drafts()
        .save(id, revision, content)
        .await
        .map_err(|error| error.to_string())
}

async fn add_draft_attachment(
    backend: Backend,
    id: DraftId,
    revision: u32,
    path: PathBuf,
) -> Result<Draft, String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| "attachment path has no file name".to_owned())?
        .to_owned();
    let mut file = tokio::fs::File::open(&path)
        .await
        .map_err(|error| format!("could not open {}: {error}", path.display()))?;
    backend
        .drafts()
        .add_attachment(
            id,
            revision,
            NewDraftAttachment {
                name,
                media_type: media_type_for_path(&path).into(),
                disposition: DraftAttachmentDisposition::Attachment,
                content_id: None,
            },
            &mut file,
            SendingLimits::default(),
        )
        .await
        .map_err(|error| error.to_string())
}

async fn enqueue_draft(backend: Backend, id: DraftId, revision: u32) -> Result<Submission, String> {
    backend
        .outbox()
        .enqueue(id, revision, SendingLimits::default())
        .await
        .map_err(|error| error.to_string())
}

async fn load_outgoing(backend: Backend) -> Result<OutgoingData, String> {
    let drafts_api = backend.drafts();
    let outbox = backend.outbox();
    let (drafts, submissions) =
        tokio::try_join!(drafts_api.list(), outbox.list()).map_err(|error| error.to_string())?;
    Ok(OutgoingData {
        drafts: drafts
            .into_iter()
            .filter(|draft| draft.status == DraftStatus::Editing)
            .collect(),
        submissions,
    })
}

async fn bootstrap(profile: PathBuf) -> Result<Bootstrap, String> {
    let backend = Backend::open(BackendConfig::new(profile))
        .await
        .map_err(|error| error.to_string())?;
    let accounts = async {
        backend
            .accounts()
            .list()
            .await
            .map_err(|error| error.to_string())
    };
    let folders = async {
        backend
            .folders()
            .list(None)
            .await
            .map_err(|error| error.to_string())
    };
    let contacts = async {
        backend
            .contacts()
            .list()
            .await
            .map_err(|error| error.to_string())
    };
    let tasks = async {
        backend
            .mail_tasks()
            .list(Some(MailTaskStatus::Open), 500)
            .await
            .map_err(|error| error.to_string())
    };
    let drafts = async {
        backend
            .drafts()
            .list()
            .await
            .map_err(|error| error.to_string())
    };
    let submissions = async {
        backend
            .outbox()
            .list()
            .await
            .map_err(|error| error.to_string())
    };
    let action = load_queue(backend.clone(), Queue::Action);
    let fyi = load_queue(backend.clone(), Queue::Fyi);
    let cold = load_queue(backend.clone(), Queue::Cold);
    let spam = load_queue(backend.clone(), Queue::Spam);
    let (accounts, folders, contacts, tasks, drafts, submissions, action, fyi, cold, spam) =
        tokio::try_join!(
            accounts,
            folders,
            contacts,
            tasks,
            drafts,
            submissions,
            action,
            fyi,
            cold,
            spam
        )
        .map_err(|error| error.to_string())?;
    let mut smtp_accounts = HashMap::new();
    for account in &accounts {
        if let Ok(smtp) = backend.sending().smtp_account(account.id).await {
            smtp_accounts.insert(account.id, smtp);
        }
    }
    let account_ids = accounts.iter().map(|account| account.id).collect();
    let account_states = load_account_states(backend.clone(), account_ids).await?;
    let smtp_engine = backend
        .managed_smtp_engine(SmtpEngineConfig::default())
        .await
        .map_err(|error| error.to_string())?;
    let cancellation = CancellationToken::new();
    let worker = tokio::spawn(async move {
        let _ = smtp_engine.run(cancellation).await;
    });
    let smtp_worker = Arc::new(BackgroundWorker(worker.abort_handle()));
    drop(worker);
    Ok(Bootstrap {
        backend,
        accounts,
        smtp_accounts,
        account_states,
        folders,
        contacts,
        tasks,
        drafts: drafts
            .into_iter()
            .filter(|draft| draft.status == DraftStatus::Editing)
            .collect(),
        submissions,
        queues: HashMap::from([
            (Queue::Action, action),
            (Queue::Fyi, fyi),
            (Queue::Cold, cold),
            (Queue::Spam, spam),
        ]),
        smtp_worker,
    })
}

async fn load_queue(backend: Backend, queue: Queue) -> Result<Vec<MessageSummary>, String> {
    backend
        .messages()
        .list(MessageFilter {
            workflow: Some(queue.workflow()),
            page_size: MAX_LIST_MESSAGES,
            ..MessageFilter::default()
        })
        .await
        .map(|page| page.items)
        .map_err(|error| error.to_string())
}

async fn load_people(backend: Backend, queue: Queue) -> Result<Vec<ContactMessageGroup>, String> {
    backend
        .messages()
        .contact_message_groups(ContactMessageGroupFilter {
            workflow: Some(queue.workflow()),
            ..ContactMessageGroupFilter::default()
        })
        .await
        .map_err(|error| error.to_string())
}

async fn load_person_messages(
    backend: Backend,
    queue: Queue,
    addresses: Vec<String>,
) -> Result<Vec<MessageSummary>, String> {
    backend
        .messages()
        .list(MessageFilter {
            workflow: Some(queue.workflow()),
            from_addresses: addresses,
            page_size: MAX_LIST_MESSAGES,
            ..MessageFilter::default()
        })
        .await
        .map(|page| page.items)
        .map_err(|error| error.to_string())
}

async fn load_folder(backend: Backend, id: FolderId) -> Result<Vec<MessageSummary>, String> {
    backend
        .messages()
        .list(MessageFilter {
            folder_id: Some(id),
            page_size: MAX_LIST_MESSAGES,
            ..MessageFilter::default()
        })
        .await
        .map(|page| page.items)
        .map_err(|error| error.to_string())
}

async fn load_folders(backend: Backend) -> Result<Vec<Folder>, String> {
    backend
        .folders()
        .list(None)
        .await
        .map_err(|error| error.to_string())
}

async fn search(backend: Backend, query: String) -> Result<Vec<MessageSummary>, String> {
    backend
        .search()
        .search(SearchRequest {
            query,
            page_size: MAX_LIST_MESSAGES,
            cursor: None,
        })
        .await
        .map(|page| page.items)
        .map_err(|error| error.to_string())
}

async fn load_message(backend: Backend, id: MessageId) -> Result<Box<Message>, String> {
    backend
        .messages()
        .get(id)
        .await
        .map(Box::new)
        .map_err(|error| error.to_string())
}

async fn render_mail(id: MessageId, html: String) -> Result<RenderedPixels, String> {
    tokio::task::spawn_blocking(move || {
        let frame = render_isolated(&RenderJob::new(html, RENDER_WIDTH, RENDER_HEIGHT))
            .map_err(|error| error.to_string())?;
        Ok(RenderedPixels {
            id,
            rgba: frame.rgba,
            width: frame.width,
            height: frame.height,
        })
    })
    .await
    .map_err(|error| format!("renderer task failed: {error}"))?
}

async fn set_work(
    backend: Backend,
    thread: ThreadId,
    status: ThreadWorkStatus,
) -> Result<String, String> {
    let snoozed_until =
        (status == ThreadWorkStatus::Snoozed).then(|| Utc::now().timestamp() + 24 * 60 * 60);
    backend
        .threads()
        .set_work_state(thread, status, snoozed_until)
        .await
        .map_err(|error| error.to_string())?;
    Ok(match status {
        ThreadWorkStatus::Active => "Conversation is active".into(),
        ThreadWorkStatus::Waiting => "Moved to Waiting".into(),
        ThreadWorkStatus::Snoozed => "Snoozed until tomorrow".into(),
        ThreadWorkStatus::Done => "Marked done".into(),
    })
}

async fn route_thread(
    backend: Backend,
    thread: ThreadId,
    route: WarmRoute,
) -> Result<String, String> {
    backend
        .threads()
        .set_route_override(thread, Some(route))
        .await
        .map_err(|error| error.to_string())?;
    Ok(match route {
        WarmRoute::Action => "Moved conversation to Action".into(),
        WarmRoute::Fyi => "Moved conversation to FYI".into(),
    })
}

async fn save_task(
    backend: Backend,
    message: MessageId,
    description: String,
) -> Result<MailTask, String> {
    backend
        .mail_tasks()
        .upsert(NewMailTask {
            message_id: message,
            description,
        })
        .await
        .map_err(|error| error.to_string())
}

async fn complete_task(
    backend: Backend,
    id: lizard_mail_backend::MailTaskId,
) -> Result<MailTask, String> {
    backend
        .mail_tasks()
        .set_status(id, MailTaskStatus::Done)
        .await
        .map_err(|error| error.to_string())
}

fn email_document(message: &Message) -> String {
    let body = message
        .body_html
        .clone()
        .unwrap_or_else(|| format!("<pre>{}</pre>", escape_html(&message.body_text)));
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><style>
html,body{{margin:0;padding:0;background:#f7f4ec;color:#20242b}}
body{{padding:28px;font:16px/1.55 system-ui,sans-serif;overflow-wrap:anywhere}}
img{{max-width:100%;height:auto}} table{{max-width:100%;border-collapse:collapse}}
a{{color:#1459a6;text-decoration:underline}} pre{{white-space:pre-wrap;font:15px/1.55 monospace}}
blockquote{{border-left:3px solid #c9c2b4;margin-left:0;padding-left:16px;color:#555}}
</style></head><body>{body}</body></html>"#
    )
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn profile_from_args() -> PathBuf {
    let mut arguments = env::args_os().skip(1);
    while let Some(argument) = arguments.next() {
        if argument == "--profile" {
            if let Some(path) = arguments.next() {
                return PathBuf::from(path);
            }
        } else if !argument.to_string_lossy().starts_with('-') {
            return PathBuf::from(argument);
        }
    }
    default_profile_dir()
}

fn default_profile_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    if let Some(base) = env::var_os("LOCALAPPDATA") {
        return PathBuf::from(base).join("Lizard Mail");
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("Lizard Mail");
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    if let Some(base) = env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(base).join("lizard-mail");
    }
    env::var_os("HOME").map_or_else(
        || PathBuf::from(".lizard-mail"),
        |home| PathBuf::from(home).join(".local/share/lizard-mail"),
    )
}

fn format_time(timestamp: i64) -> String {
    Local
        .timestamp_opt(timestamp, 0)
        .single()
        .map(|value| value.format("%b %-d").to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn format_full_time(timestamp: i64) -> String {
    Local
        .timestamp_opt(timestamp, 0)
        .single()
        .map(|value| value.format("%a, %b %-d · %-I:%M %p").to_string())
        .unwrap_or_else(|| "unknown time".into())
}

fn parse_port(value: &str, protocol: &str) -> Result<u16, String> {
    value
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| format!("{protocol} port must be a number from 1 through 65535"))
}

fn parse_recipient_list(value: &str) -> Result<Vec<String>, String> {
    let mut recipients = Vec::new();
    for raw in value.split([',', ';']) {
        let address = raw.trim();
        if address.is_empty() {
            continue;
        }
        if address.len() > 320 || address.chars().any(char::is_control) || !address.contains('@') {
            return Err(format!("Invalid recipient address: {address:?}"));
        }
        if !recipients
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(address))
        {
            recipients.push(address.to_owned());
        }
    }
    Ok(recipients)
}

fn parse_trusted_authserv_ids(value: &str) -> Result<Vec<String>, String> {
    let mut values = Vec::new();
    for raw in value.split(',') {
        let normalized = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            continue;
        }
        if normalized.len() > 255
            || !normalized.is_ascii()
            || normalized
                .bytes()
                .any(|byte| !byte.is_ascii_alphanumeric() && !matches!(byte, b'.' | b'-' | b'_'))
        {
            return Err(format!(
                "Trusted authentication service ID {raw:?} is invalid"
            ));
        }
        if !values.contains(&normalized) {
            values.push(normalized);
        }
    }
    if values.len() > 32 {
        return Err("At most 32 trusted authentication service IDs may be configured".into());
    }
    values.sort_unstable();
    Ok(values)
}

const fn imap_security_label(value: ImapSecurity) -> &'static str {
    match value {
        ImapSecurity::ImplicitTls => "TLS",
        ImapSecurity::StartTls => "STARTTLS",
    }
}

const fn smtp_security_label(value: SmtpSecurity) -> &'static str {
    match value {
        SmtpSecurity::ImplicitTls => "TLS",
        SmtpSecurity::StartTls => "STARTTLS",
    }
}

fn sync_state_label(state: &ImapAccountSyncState) -> String {
    match state.status {
        ImapAccountSyncStatus::Idle => "Idle".into(),
        ImapAccountSyncStatus::Connecting => "Connecting securely…".into(),
        ImapAccountSyncStatus::Authenticating => "Authenticating…".into(),
        ImapAccountSyncStatus::Discovering => "Discovering mailboxes…".into(),
        ImapAccountSyncStatus::Synchronizing => "Synchronizing newest headers first…".into(),
        ImapAccountSyncStatus::Hydrating => "Downloading and verifying local copies…".into(),
        ImapAccountSyncStatus::Waiting => "Waiting for server changes".into(),
        ImapAccountSyncStatus::Backoff => "Waiting before retry".into(),
        ImapAccountSyncStatus::Error => state.last_error.as_ref().map_or_else(
            || "Synchronization error".into(),
            |error| format!("Error · {}", shorten(error, 90)),
        ),
        ImapAccountSyncStatus::Stopped => "Stopped".into(),
    }
}

fn pending_submission_count(values: &[Submission]) -> usize {
    values
        .iter()
        .filter(|submission| submission.status != SubmissionStatus::Sent)
        .count()
}

fn sent_submission_count(values: &[Submission]) -> usize {
    values
        .iter()
        .filter(|submission| submission.status == SubmissionStatus::Sent)
        .count()
}

fn human_bytes(value: u64) -> String {
    if value >= 1024 * 1024 {
        format!("{:.1} MiB", value as f64 / (1024.0 * 1024.0))
    } else if value >= 1024 {
        format!("{:.1} KiB", value as f64 / 1024.0)
    } else {
        format!("{value} B")
    }
}

fn media_type_for_path(path: &std::path::Path) -> &'static str {
    match path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("txt" | "log" | "md") => "text/plain",
        Some("html" | "htm") => "text/html",
        Some("csv") => "text/csv",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("ics") => "text/calendar",
        Some("eml") => "message/rfc822",
        Some("doc") => "application/msword",
        Some("docx") => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Some("xls") => "application/vnd.ms-excel",
        Some("xlsx") => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        Some("ppt") => "application/vnd.ms-powerpoint",
        Some("pptx") => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    }
}

fn shorten(value: &str, maximum: usize) -> String {
    if value.chars().count() <= maximum {
        return value.to_owned();
    }
    value
        .chars()
        .take(maximum.saturating_sub(1))
        .chain(std::iter::once('…'))
        .collect()
}

fn initials(name: &str) -> String {
    let mut words = name
        .split_whitespace()
        .filter_map(|word| word.chars().next());
    match (words.next(), words.next()) {
        (Some(first), Some(second)) => format!("{}{}", first.to_uppercase(), second.to_uppercase()),
        (Some(first), None) => first.to_uppercase().to_string(),
        _ => "?".into(),
    }
}

fn compact_path(path: &std::path::Path) -> String {
    shorten(&path.display().to_string(), 48)
}

const fn inbox_accent(class: InboxClass) -> Color {
    match class {
        InboxClass::Warm => ACTION,
        InboxClass::Cold => COLD,
        InboxClass::Spam => SPAM,
    }
}

fn empty_state<'a>(title: &'a str, copy: &'a str) -> Element<'a, UiMessage> {
    container(
        column![
            text(title).size(17).color(Color::WHITE),
            text(copy).size(12).color(MUTED)
        ]
        .spacing(7)
        .align_x(alignment::Horizontal::Center),
    )
    .center_x(Length::Fill)
    .center_y(Length::Fill)
    .into()
}

fn count_badge(count: usize, accent: Color) -> Element<'static, UiMessage> {
    container(
        text(if count >= MAX_LIST_MESSAGES {
            format!("{count}+")
        } else {
            count.to_string()
        })
        .size(10)
        .color(Color::WHITE),
    )
    .padding([3, 7])
    .style(panel(accent, accent))
    .into()
}

fn reader_action(
    label: &'static str,
    accent: Color,
    message: UiMessage,
) -> Element<'static, UiMessage> {
    button(text(label).size(11))
        .padding([7, 9])
        .style(nav_button(false, accent))
        .on_press(message)
        .into()
}

fn panel(background: Color, line: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        text_color: None,
        background: Some(Background::Color(background)),
        border: Border {
            color: line,
            width: 1.0,
            radius: border::Radius::from(0.0),
        },
        shadow: Shadow::default(),
    }
}

fn nav_button(active: bool, accent: Color) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hover = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let background = if active {
            Color::from_rgba(accent.r, accent.g, accent.b, 0.22)
        } else if hover {
            Color::from_rgba(accent.r, accent.g, accent.b, 0.12)
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(Background::Color(background)),
            text_color: if active {
                Color::WHITE
            } else {
                Color::from_rgb(0.76, 0.79, 0.84)
            },
            border: Border {
                color: if active { accent } else { Color::TRANSPARENT },
                width: 1.0,
                radius: border::Radius::from(6.0),
            },
            shadow: Shadow::default(),
        }
    }
}

fn message_button(
    selected: bool,
    accent: Color,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hover = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if selected {
                Color::from_rgba(accent.r, accent.g, accent.b, 0.18)
            } else if hover {
                Color::from_rgb(0.105, 0.127, 0.165)
            } else {
                Color::from_rgb(0.086, 0.106, 0.141)
            })),
            text_color: Color::WHITE,
            border: Border {
                color: if selected { accent } else { LINE },
                width: 1.0,
                radius: border::Radius::from(7.0),
            },
            shadow: Shadow::default(),
        }
    }
}

fn tab_button(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| button::Style {
        background: Some(Background::Color(if active {
            LIST_BG
        } else if status == button::Status::Hovered {
            Color::from_rgb(0.09, 0.108, 0.143)
        } else {
            Color::from_rgb(0.052, 0.063, 0.084)
        })),
        text_color: if active { Color::WHITE } else { MUTED },
        border: Border {
            color: if active { ACTION } else { LINE },
            width: if active { 1.0 } else { 0.5 },
            radius: border::Radius::from(0.0).top(5.0),
        },
        shadow: Shadow::default(),
    }
}

fn transparent_button(_: &Theme, status: button::Status) -> button::Style {
    button::Style {
        background: None,
        text_color: if status == button::Status::Hovered {
            ACTION
        } else {
            Color::WHITE
        },
        border: Border::default(),
        shadow: Shadow::default(),
    }
}

fn search_style(_: &Theme, status: text_input::Status) -> text_input::Style {
    let focused = matches!(status, text_input::Status::Focused);
    text_input::Style {
        background: Background::Color(Color::from_rgb(0.055, 0.069, 0.094)),
        border: Border {
            color: if focused { COLD } else { LINE },
            width: 1.0,
            radius: border::Radius::from(6.0),
        },
        icon: MUTED,
        placeholder: Color::from_rgb(0.42, 0.46, 0.53),
        value: Color::WHITE,
        selection: Color::from_rgba(COLD.r, COLD.g, COLD.b, 0.35),
    }
}

fn rule_style(color: Color) -> impl Fn(&Theme) -> iced::widget::rule::Style {
    move |_| iced::widget::rule::Style {
        color,
        width: 1,
        radius: border::Radius::from(0.0),
        fill_mode: iced::widget::rule::FillMode::Full,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_escaped_before_rendering() {
        assert_eq!(
            escape_html("<script>& \"quote\""),
            "&lt;script&gt;&amp; &quot;quote&quot;"
        );
    }

    #[test]
    fn shortening_is_unicode_safe() {
        assert_eq!(shorten("Abigail Marie", 8), "Abigail…");
        assert_eq!(shorten("郵便", 8), "郵便");
    }

    #[test]
    fn workflow_mapping_is_stable() {
        assert_eq!(Queue::Action.workflow(), WorkflowView::WarmAction);
        assert_eq!(Queue::Fyi.workflow(), WorkflowView::WarmFyi);
        assert_eq!(Queue::Cold.workflow(), WorkflowView::ColdReview);
        assert_eq!(Queue::Spam.workflow(), WorkflowView::SpamQuarantine);
    }

    #[test]
    fn an_empty_profile_bootstraps_without_onboarding_state() {
        let profile = tempfile::tempdir().expect("temporary profile");
        let runtime = tokio::runtime::Runtime::new().expect("test runtime");
        let data = runtime
            .block_on(bootstrap(profile.path().to_owned()))
            .expect("empty profile should open");
        assert!(data.accounts.is_empty());
        assert!(data.folders.is_empty());
        assert!(data.contacts.is_empty());
        assert!(data.tasks.is_empty());
        assert!(data.drafts.is_empty());
        assert!(data.submissions.is_empty());
        assert!(Queue::ALL
            .into_iter()
            .all(|queue| data.queues.get(&queue).is_some_and(Vec::is_empty)));
    }

    #[test]
    fn recipient_and_authserv_inputs_are_bounded_and_deduplicated() {
        assert_eq!(
            parse_recipient_list("alice@example.com; ALICE@example.com, bob@example.net")
                .expect("valid recipients"),
            vec!["alice@example.com", "bob@example.net"]
        );
        assert!(parse_recipient_list("not an address").is_err());
        assert_eq!(
            parse_trusted_authserv_ids("MX.Example.COM., mx.example.com")
                .expect("valid authserv IDs"),
            vec!["mx.example.com"]
        );
        assert!(parse_trusted_authserv_ids("bad auth service").is_err());
    }

    #[test]
    fn account_setup_and_sending_state_are_durable() {
        let profile = tempfile::tempdir().expect("temporary profile");
        let runtime = tokio::runtime::Runtime::new().expect("test runtime");
        runtime.block_on(async {
            let backend = Backend::open(BackendConfig::new(profile.path()))
                .await
                .expect("open profile");
            let mut editor = AccountEditor::new();
            editor.name = "Test account".into();
            editor.username = "me@example.com".into();
            editor.imap_host = "imap.example.com".into();
            editor.smtp_host = "smtp.example.com".into();
            editor.secret = Zeroizing::new("correct horse battery staple".into());
            let saved = save_account(backend.clone(), editor)
                .await
                .expect("save account");
            assert_eq!(saved.account.name, "Test account");
            assert!(saved.smtp.is_some());

            let mut draft = create_new_draft(backend.clone(), saved.account.id)
                .await
                .expect("create draft");
            let mut content = draft.content.clone();
            content.to_addresses = vec!["friend@example.net".into()];
            content.subject = "Durable hello".into();
            content.body_text = "Hello from the GUI".into();
            draft = save_draft(backend.clone(), draft.id, draft.revision, content)
                .await
                .expect("save draft");
            let submission = enqueue_draft(backend.clone(), draft.id, draft.revision)
                .await
                .expect("queue draft");
            assert_eq!(submission.status, SubmissionStatus::Pending);
            assert_eq!(backend.outbox().list().await.expect("list outbox").len(), 1);
            assert!(backend
                .drafts()
                .list()
                .await
                .expect("list drafts")
                .iter()
                .any(
                    |candidate| candidate.id == draft.id && candidate.status == DraftStatus::Queued
                ));
        });
    }
}
