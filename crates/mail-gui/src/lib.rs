use chrono::{Local, TimeZone, Utc};
use iced::{
    alignment, border,
    widget::{
        button, column, container, horizontal_rule, image as image_widget, row, scrollable, text,
        text_input, Space,
    },
    Background, Border, Color, Element, Length, Shadow, Size, Task, Theme,
};
use lizard::runtime::{render_isolated, RenderJob};
use lizard_mail_backend::{
    Backend, BackendConfig, Contact, ContactId, ContactMessageGroup, ContactMessageGroupFilter,
    DkimAuthenticationStatus, DkimSignatureStatus, FindingPresentation, FindingSeverity, Folder,
    FolderId, InboxClass, MailTask, MailTaskStatus, Message, MessageFilter, MessageId,
    MessageSummary, NewMailTask, ReplyAudience, SearchRequest, ThreadId, ThreadWorkStatus,
    WarmRoute, WorkflowView,
};
use std::{
    collections::{HashMap, HashSet},
    env, fmt,
    path::PathBuf,
};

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
struct Bootstrap {
    backend: Backend,
    accounts: usize,
    folders: Vec<Folder>,
    contacts: Vec<Contact>,
    tasks: Vec<MailTask>,
    queues: HashMap<Queue, Vec<MessageSummary>>,
}

struct App {
    profile: PathBuf,
    backend: Option<Backend>,
    accounts: usize,
    queue: Queue,
    mode: ViewMode,
    scope: ListScope,
    folders: Vec<Folder>,
    contacts: Vec<Contact>,
    tasks: Vec<MailTask>,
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
            accounts: 0,
            queue: Queue::Action,
            mode: ViewMode::Inbox,
            scope: ListScope::Queue,
            folders: Vec::new(),
            contacts: Vec::new(),
            tasks: Vec::new(),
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
    Bootstrapped(Result<Bootstrap, String>),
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
    Reply(MessageId),
    ReplyCreated(Result<String, String>),
    TaskInputChanged(String),
    SaveTask(MessageId),
    TaskSaved(Result<MailTask, String>),
    CompleteTask(lizard_mail_backend::MailTaskId),
    TaskCompleted(Result<MailTask, String>),
    ShowStatus(String),
}

impl fmt::Debug for UiMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Bootstrapped(_) => "Bootstrapped",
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
            Self::Reply(_) => "Reply",
            Self::ReplyCreated(_) => "ReplyCreated",
            Self::TaskInputChanged(_) => "TaskInputChanged",
            Self::SaveTask(_) => "SaveTask",
            Self::TaskSaved(_) => "TaskSaved",
            Self::CompleteTask(_) => "CompleteTask",
            Self::TaskCompleted(_) => "TaskCompleted",
            Self::ShowStatus(_) => "ShowStatus",
        };
        formatter.write_str(name)
    }
}

fn update(app: &mut App, message: UiMessage) -> Task<UiMessage> {
    match message {
        UiMessage::Bootstrapped(result) => {
            app.loading_list = false;
            match result {
                Ok(data) => {
                    app.accounts = data.accounts;
                    app.folders = data.folders;
                    app.contacts = data.contacts;
                    app.tasks = data.tasks;
                    app.queue_cache = data.queues;
                    app.backend = Some(data.backend);
                    app.reset_to_queue();
                    app.status = if app.accounts == 0 {
                        "No mail account yet — add one from Accounts".into()
                    } else {
                        format!("Ready · {} messages need action", app.messages.len())
                    };
                }
                Err(error) => app.status = format!("Could not open profile: {error}"),
            }
            Task::none()
        }
        UiMessage::SelectQueue(queue) => {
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
        UiMessage::Reply(id) => {
            let Some(backend) = app.backend.clone() else {
                return Task::none();
            };
            let account = app
                .loaded
                .get(&id)
                .and_then(|message| message.instances.first())
                .map(|instance| instance.account_id);
            let Some(account) = account else {
                app.status = "This local message has no account to reply through".into();
                return Task::none();
            };
            Task::perform(create_reply(backend, account, id), UiMessage::ReplyCreated)
        }
        UiMessage::ReplyCreated(result) => {
            app.status = result.unwrap_or_else(|error| format!("Could not create reply: {error}"));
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
        UiMessage::ShowStatus(status) => {
            app.status = status;
            Task::none()
        }
    }
}

fn view(app: &App) -> Element<'_, UiMessage> {
    let main = row![sidebar(app), message_list(app), reader(app)]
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
    .on_press(UiMessage::ShowStatus(
        "Composer will open as a new message tab".into(),
    ));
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
    let account_copy = if app.accounts == 0 {
        "Add an account"
    } else if app.accounts == 1 {
        "1 account"
    } else {
        "Accounts"
    };
    let account_button = button(text(account_copy).size(13))
        .width(Length::Fill)
        .padding([8, 10])
        .style(nav_button(false, SUCCESS))
        .on_press(UiMessage::ShowStatus(
            "Account management is available in the TUI and backend".into(),
        ));
    container(
        column![
            brand,
            compose,
            queues,
            horizontal_rule(1).style(rule_style(LINE)),
            scrollable(folders).height(Length::Fill),
            horizontal_rule(1).style(rule_style(LINE)),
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
                reader_action("Reply", ACTION, UiMessage::Reply(message.summary.id)),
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
    let action = load_queue(backend.clone(), Queue::Action);
    let fyi = load_queue(backend.clone(), Queue::Fyi);
    let cold = load_queue(backend.clone(), Queue::Cold);
    let spam = load_queue(backend.clone(), Queue::Spam);
    let (accounts, folders, contacts, tasks, action, fyi, cold, spam) =
        tokio::try_join!(accounts, folders, contacts, tasks, action, fyi, cold, spam)
            .map_err(|error| error.to_string())?;
    Ok(Bootstrap {
        backend,
        accounts: accounts.len(),
        folders,
        contacts,
        tasks,
        queues: HashMap::from([
            (Queue::Action, action),
            (Queue::Fyi, fyi),
            (Queue::Cold, cold),
            (Queue::Spam, spam),
        ]),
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

async fn create_reply(
    backend: Backend,
    account: lizard_mail_backend::AccountId,
    message: MessageId,
) -> Result<String, String> {
    let draft = backend
        .drafts()
        .create_reply(account, message, ReplyAudience::Sender)
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!("Reply draft created · {}", draft.id))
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
        assert_eq!(data.accounts, 0);
        assert!(data.folders.is_empty());
        assert!(data.contacts.is_empty());
        assert!(data.tasks.is_empty());
        assert!(Queue::ALL
            .into_iter()
            .all(|queue| data.queues.get(&queue).is_some_and(Vec::is_empty)));
    }
}
