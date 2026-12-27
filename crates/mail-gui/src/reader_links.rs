use super::{finding_level, finding_summary, message_is_blocked, UiMessage, INK, LINE, PAPER};
use iced::{
    widget::{column, container, text},
    Element, Length,
};
use lizard::{core::Rect, runtime::ReaderLink};
use lizard_mail_backend::{
    DkimAuthenticationStatus, FindingSeverity, FindingTargetKind, InboxClass, Message,
};
use std::{collections::HashMap, sync::Arc};

const PREVIEW_URL_LIMIT: usize = 360;
const PREVIEW_FINDINGS_LIMIT: usize = 4;

#[derive(Debug)]
pub(super) struct Details {
    pub destination: String,
    pub findings: Vec<(FindingSeverity, String)>,
    pub disabled: Option<&'static str>,
}

impl Details {
    pub fn review_required(&self) -> bool {
        !self.findings.is_empty() || self.destination.chars().count() > PREVIEW_URL_LIMIT
    }
}

#[derive(Clone)]
pub(super) struct HitTarget {
    pub details: Arc<Details>,
    pub rectangles: Vec<Rect>,
}

pub(super) fn message_link_block(message: &Message) -> Option<&'static str> {
    match message.summary.inbox_class {
        InboxClass::Spam => Some(
            "Links in Spam can be copied. Opening is disabled; after rescue, normal Blue or Warm restrictions apply.",
        ),
        InboxClass::Cold => {
            Some("Links in the Blue inbox can be copied. Opening is disabled.")
        }
        InboxClass::Warm if message_is_blocked(message) => {
            Some("Opening links is disabled in restricted messages.")
        }
        InboxClass::Warm if message.provider_dkim_pass().is_some() => Some(
            "Your provider reported a DKIM pass. Parr Mail could not verify it locally. You can copy link addresses.",
        ),
        InboxClass::Warm if message.dkim.status != DkimAuthenticationStatus::Pass => {
            Some("Opening links requires a verified DKIM signature.")
        }
        InboxClass::Warm => None,
    }
}

pub(super) fn details(message: &Message) -> Vec<Arc<Details>> {
    let blocked = message_link_block(message);
    let mut by_destination = HashMap::new();
    let mut by_id = HashMap::new();
    let mut details = Vec::<Details>::new();
    for link in &message.links {
        let index = *by_destination
            .entry(link.destination.as_str())
            .or_insert_with(|| {
                let index = details.len();
                let http = matches!(link.scheme.as_str(), "http" | "https")
                    && link.host.is_some()
                    && (link.destination.starts_with("http://")
                        || link.destination.starts_with("https://"));
                details.push(Details {
                    destination: link.destination.clone(),
                    findings: Vec::new(),
                    disabled: blocked
                        .or_else(|| (!http).then_some("Only HTTP and HTTPS links can be opened.")),
                });
                index
            });
        by_id.insert(link.id.as_str(), index);
    }
    for finding in message.findings.iter().filter(|finding| {
        finding.dismissed_at.is_none() && finding.target_kind == FindingTargetKind::Link
    }) {
        let by_target = finding
            .target_id
            .as_deref()
            .and_then(|id| by_id.get(id))
            .copied();
        let by_evidence = finding
            .evidence
            .get("destination")
            .and_then(|value| value.as_str())
            .and_then(|destination| by_destination.get(destination.trim()))
            .copied();
        let summary = finding_summary(finding);
        if by_target.is_none() && by_evidence.is_none() {
            for link in &mut details {
                link.findings.push((
                    finding.severity,
                    format!("Link could not be identified: {summary}"),
                ));
            }
        } else {
            for index in by_target
                .into_iter()
                .chain(by_evidence.filter(|index| Some(*index) != by_target))
            {
                details[index]
                    .findings
                    .push((finding.severity, summary.clone()));
            }
        }
    }
    details
        .into_iter()
        .map(|mut link| {
            link.findings
                .sort_by_key(|(severity, _)| std::cmp::Reverse(*severity));
            link.findings.dedup();
            Arc::new(link)
        })
        .collect()
}

pub(super) fn map_geometry(links: &[Arc<Details>], geometry: Vec<ReaderLink>) -> Vec<HitTarget> {
    let by_destination = links
        .iter()
        .map(|link| (link.destination.as_str(), link))
        .collect::<HashMap<_, _>>();
    geometry
        .into_iter()
        .filter_map(|region| {
            Some(HitTarget {
                details: Arc::clone(by_destination.get(region.destination.as_str())?),
                rectangles: region.rectangles,
            })
        })
        .collect()
}

pub(super) fn display_destination(destination: &str) -> String {
    let mut displayed = String::new();
    for character in destination.chars() {
        if character.is_control()
            || matches!(character, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        {
            displayed.extend(character.escape_unicode());
        } else {
            displayed.push(character);
        }
    }
    displayed
}

pub(super) fn hover_card(link: &Details) -> Element<'static, UiMessage> {
    let mut body = column![
        text("Link destination").size(12).color(INK),
        text(display_destination(&super::shorten(
            &link.destination,
            PREVIEW_URL_LIMIT
        )))
        .wrapping(text::Wrapping::Glyph)
        .size(13)
        .color(INK),
    ]
    .spacing(5);
    for (severity, summary) in link.findings.iter().take(PREVIEW_FINDINGS_LIMIT) {
        let (label, color) = finding_level(*severity);
        body = body.push(
            text(format!("{label}: {}", super::shorten(summary, 180)))
                .size(12)
                .color(color),
        );
    }
    if let Some(reason) = link.disabled {
        body = body.push(text(reason).size(12).color(INK));
        body = body.push(text("Right-click to copy the address.").size(11).color(INK));
    } else if link.review_required() {
        body = body.push(
            text("Click to review the full link details.")
                .size(11)
                .color(INK),
        );
    }
    container(body)
        .padding(10)
        .width(Length::Fixed(380.0))
        .style(super::panel(PAPER, LINE))
        .into()
}
