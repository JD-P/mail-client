use super::{
    panel, reader_action, App, LoadedMail, Screen, UiMessage, COLD, DANGER, FYI, INK, LINE, PAPER,
    SUCCESS,
};
use iced::{
    widget::{column, container, row, text},
    Element, Length, Task,
};
use lizard::runtime::EncodedRemoteImage;
use lizard_mail_backend::{
    remote_images::{
        fetch_approved_images, RemoteImagePreference, RemoteImagePrompt, RemoteImagePromptAnswer,
    },
    InboxClass, MessageId, RemoteContentPolicy,
};
use std::sync::Arc;

pub(super) const LOAD_IMAGES: &str = "Load images and send read receipt";
pub(super) const fn policy_label(policy: RemoteContentPolicy) -> &'static str {
    match policy {
        RemoteContentPolicy::Ask => "Ask",
        RemoteContentPolicy::Allow => "Always",
        RemoteContentPolicy::Block => "Block",
    }
}

const HELP: &str = "Loading these images connects your computer to servers chosen by the sender. Assume the sender can tell that you opened the email. That acts like a read receipt. Lizard loads images only, including image backgrounds, and blocks external stylesheets.";

pub(super) struct RemoteImages {
    pub preference: RemoteImagePreference,
    pub sources: Vec<String>,
    pub phase: ImagePhase,
    pub prompt: Option<RemoteImagePrompt>,
}

pub(super) enum ImagePhase {
    Waiting,
    Fetching(u64),
    Ready {
        images: Arc<Vec<EncodedRemoteImage>>,
        shown: usize,
    },
    Failed,
}

impl RemoteImages {
    pub fn new(preference: RemoteImagePreference) -> Self {
        Self {
            preference,
            sources: Vec::new(),
            phase: ImagePhase::Waiting,
            prompt: None,
        }
    }

    pub fn render_images(&self) -> Arc<Vec<EncodedRemoteImage>> {
        match &self.phase {
            ImagePhase::Ready { images, .. }
                if self.preference.policy != RemoteContentPolicy::Block =>
            {
                Arc::clone(images)
            }
            _ => Arc::default(),
        }
    }

    pub fn auto_load(&self) -> bool {
        self.preference.policy != RemoteContentPolicy::Block
            && (self.preference.policy == RemoteContentPolicy::Allow
                || self.preference.manual_override)
            && matches!(self.phase, ImagePhase::Waiting)
    }
}

pub(super) fn eligible(mail: &LoadedMail) -> bool {
    !mail.needs_sender_review()
        && mail.message.summary.inbox_class != InboxClass::Spam
        && !super::message_is_blocked(&mail.message)
        && mail.message.provider_dkim_pass().is_none()
        && mail.message.body_html.is_some()
}

#[derive(Clone)]
pub(super) struct AuthorizedImages {
    prompt: Option<RemoteImagePrompt>,
    preference: RemoteImagePreference,
}

pub(super) fn start(app: &mut App, id: MessageId, manual: bool) -> Task<UiMessage> {
    let (Some(backend), Some(mail)) = (app.backend.clone(), app.loaded.get_mut(&id)) else {
        return Task::none();
    };
    if app.screen != Screen::Mail || app.active_tab != Some(id) || !eligible(mail) {
        return Task::none();
    }
    let html = mail.message.body_html.clone();
    let remote = &mut mail.remote;
    if remote.sources.is_empty()
        || remote.preference.policy == RemoteContentPolicy::Block
        || matches!(
            remote.phase,
            ImagePhase::Fetching(_) | ImagePhase::Ready { .. }
        )
        || (!manual && !remote.auto_load())
    {
        return Task::none();
    }
    app.remote_request += 1;
    let request = app.remote_request;
    remote.phase = ImagePhase::Fetching(request);
    Task::perform(
        async move {
            // Consult the current From address, trust, and settings before a
            // network request so an older tab cannot resurrect old consent.
            let (message, actionable_once, preference) =
                super::load_message(backend.clone(), id).await?;
            if message.summary.inbox_class == InboxClass::Spam
                || (message.summary.inbox_class == InboxClass::Cold && !actionable_once)
                || super::message_is_blocked(&message)
                || message.provider_dkim_pass().is_some()
                || message.body_html.is_none()
                || preference.policy == RemoteContentPolicy::Block
            {
                return Err("Remote images are blocked for this message".into());
            }
            if message.body_html != html {
                return Err("This message changed. Reopen it before loading its images.".into());
            }
            if !manual
                && preference.policy != RemoteContentPolicy::Allow
                && !preference.manual_override
            {
                return Err("This sender no longer has automatic image loading enabled".into());
            }
            let prompt = if manual {
                backend
                    .enable_remote_images_once(id)
                    .await
                    .map_err(|error| error.to_string())?
            } else {
                None
            };
            Ok(AuthorizedImages {
                prompt,
                preference: RemoteImagePreference {
                    manual_override: manual || preference.manual_override,
                    ..preference
                },
            })
        },
        move |result| UiMessage::RemoteImagesAuthorized(id, request, result),
    )
}

pub(super) fn authorized(
    app: &mut App,
    id: MessageId,
    request: u64,
    result: Result<AuthorizedImages, String>,
) -> Task<UiMessage> {
    let Some(mail) = app.loaded.get_mut(&id) else {
        return Task::none();
    };
    if !matches!(mail.remote.phase, ImagePhase::Fetching(active) if active == request) {
        return Task::none();
    }
    match result {
        Ok(authorized)
            if eligible(mail) && mail.remote.preference.policy != RemoteContentPolicy::Block =>
        {
            mail.remote.preference = authorized.preference;
            mail.remote.prompt = authorized.prompt;
            let sources = mail.remote.sources.clone();
            Task::perform(
                async move {
                    let images = fetch_approved_images(sources)
                        .await
                        .into_iter()
                        .map(|image| EncodedRemoteImage::new(image.source, &image.bytes))
                        .collect();
                    Arc::new(images)
                },
                move |images| UiMessage::RemoteImagesFetched(id, request, images),
            )
        }
        Ok(_) => {
            mail.remote.phase = ImagePhase::Failed;
            Task::none()
        }
        Err(error) => {
            mail.remote.phase = ImagePhase::Failed;
            app.status = error;
            Task::none()
        }
    }
}

pub(super) fn received(
    app: &mut App,
    id: MessageId,
    request: u64,
    images: Arc<Vec<EncodedRemoteImage>>,
) -> Task<UiMessage> {
    let Some(mail) = app.loaded.get_mut(&id) else {
        return Task::none();
    };
    if !matches!(mail.remote.phase, ImagePhase::Fetching(active) if active == request) {
        return Task::none();
    }
    if images.is_empty() {
        mail.remote.phase = ImagePhase::Failed;
        return Task::none();
    }
    mail.remote.phase = ImagePhase::Ready { images, shown: 0 };
    app.rendered.remove(&id);
    if app.active_tab == Some(id) {
        return super::maybe_render_active(app, id);
    }
    Task::none()
}

pub(super) fn answer(
    app: &mut App,
    id: MessageId,
    answer: Option<RemoteImagePromptAnswer>,
) -> Task<UiMessage> {
    if app.active_tab != Some(id) {
        return Task::none();
    }
    let Some(prompt) = app
        .loaded
        .get_mut(&id)
        .and_then(|mail| mail.remote.prompt.take())
    else {
        return Task::none();
    };
    let (Some(answer), Some(backend)) = (answer, app.backend.clone()) else {
        return Task::none();
    };
    let contact_id = prompt.contact_id;
    let sender = prompt.sender.clone();
    Task::perform(
        async move {
            backend
                .answer_remote_image_prompt(&prompt, answer)
                .await
                .map_err(|error| error.to_string())?;
            backend
                .contacts()
                .relationship(contact_id)
                .await
                .map_err(|error| error.to_string())
        },
        move |result| UiMessage::RemoteImagePromptSaved(sender.clone(), result),
    )
}

pub(super) fn footer(mail: &LoadedMail) -> Option<Element<'static, UiMessage>> {
    if !eligible(mail)
        || mail.remote.sources.is_empty()
        || mail.remote.preference.policy == RemoteContentPolicy::Block
    {
        return None;
    }
    let id = mail.message.summary.id;
    let load_images = || reader_action(LOAD_IMAGES, HELP, COLD, UiMessage::LoadRemoteImages(id));
    let mut contents = column![].spacing(6);
    match &mail.remote.phase {
        ImagePhase::Waiting => {
            contents = contents.push(
                row![
                    text("This message contains remote images.")
                        .size(12)
                        .color(INK),
                    load_images()
                ]
                .spacing(8)
                .align_y(iced::alignment::Vertical::Center)
                .wrap(),
            )
        }
        ImagePhase::Fetching(_) => {
            contents = contents.push(text("Loading remote images…").size(12).color(INK));
        }
        ImagePhase::Failed => {
            contents = contents.push(
                row![
                    text("Remote images could not be loaded.")
                        .size(12)
                        .color(DANGER),
                    load_images()
                ]
                .spacing(8)
                .align_y(iced::alignment::Vertical::Center)
                .wrap(),
            )
        }
        ImagePhase::Ready { shown, .. } if *shown < mail.remote.sources.len() => {
            contents = contents.push(
                text(format!(
                    "{} of {} remote images available",
                    shown,
                    mail.remote.sources.len(),
                ))
                .size(12)
                .color(INK),
            );
        }
        ImagePhase::Ready { .. } => {}
    }
    if let Some(prompt) = &mail.remote.prompt {
        contents = contents.push(text(format!(
            "You enabled remote images in {} of the last {} messages from {}. Always load images from this contact?",
            prompt.enabled, prompt.recent, super::safe_single_line(&prompt.sender),
        )).size(12).color(INK)).push(row![
            reader_action(
                "Always load",
                "Load images automatically in future mail from this contact.",
                SUCCESS,
                UiMessage::AnswerRemoteImagePrompt(id, Some(RemoteImagePromptAnswer::Always)),
            ),
            reader_action(
                "No",
                "Keep the current setting and allow this suggestion to appear again.",
                FYI,
                UiMessage::AnswerRemoteImagePrompt(id, None),
            ),
            reader_action(
                "No, and don’t ask again",
                "Keep the current setting and stop showing this suggestion for this contact.",
                FYI,
                UiMessage::AnswerRemoteImagePrompt(id, Some(RemoteImagePromptAnswer::NeverAskAgain)),
            ),
        ].spacing(6).wrap());
    } else if matches!(&mail.remote.phase, ImagePhase::Ready { shown, .. } if *shown == mail.remote.sources.len())
    {
        return None;
    }
    Some(
        container(contents)
            .padding([9, 14])
            .width(Length::Fill)
            .style(panel(PAPER, LINE))
            .into(),
    )
}
