use super::{panel, shorten, UiMessage, INK, LINE, PAPER};
use iced::{
    widget::{container, text, tooltip},
    Element,
};
use lizard_mail_backend::{security_explanations, FindingSeverity, HeuristicFinding, Message};

pub(super) fn hover<'a>(
    current: impl Into<Element<'a, UiMessage>>,
    explanation: String,
) -> Element<'a, UiMessage> {
    tooltip(
        current,
        container(text(shorten(&explanation, 1_200)).size(12).color(INK)).max_width(420),
        tooltip::Position::FollowCursor,
    )
    .padding(10)
    .style(panel(PAPER, LINE))
    .into()
}

pub(super) fn signature_explanation(message: &Message) -> String {
    let mut explanation = security_explanations::dkim_summary(message);
    if let Some(delivery) = message.findings.iter().find(|finding| {
        finding.dismissed_at.is_none() && finding.code == "unsigned_dkim_provider_verified"
    }) {
        explanation.push_str("\n\n");
        explanation.push_str(&security_explanations::finding_summary(delivery));
    }
    explanation.push_str("\n\nDKIM checks whether a domain signed the email. A passing signature only supports the visible From address when the signing domain matches it.");
    explanation
}

pub(super) fn severity_explanation(severity: FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Danger => "High risk means the evidence points to a serious security concern. Verify the sender or request independently before acting.",
        FindingSeverity::Warning => "Caution means something about the sender, content, or destination needs a closer look before you act.",
        FindingSeverity::Information => "A notice provides context for your decision. It does not establish that the message is safe.",
    }
}

pub(super) fn finding_explanation(finding: &HeuristicFinding) -> String {
    let meaning = match finding.code.as_str() {
        "ambiguous_sender_header" | "malformed_sender_header" | "sender_from_mismatch" =>
            "Check the sender through an address you already know before saving a contact or replying.",
        "reply_to_mismatch" => "Reply-To can send your reply to an address other than the one in From. Check the destination in the composer before sending.",
        "unaligned_dkim" | "missing_aligned_dkim" | "unsigned_dkim_provider_verified" =>
            "Delivery evidence and DKIM answer different questions. A provider may verify the sending server even when the From domain did not sign the message.",
        "remote_tracking_resource" =>
            "Loading remote resources can tell a sender when you opened the message and expose network information.",
        "misleading_link_text" | "misleading_userinfo" | "embedded_popular_link_domain" |
        "confusable_popular_link_domain" | "ascii_confusable_domain" | "unicode_confusable_domain" |
        "invisible_or_bidi_domain" =>
            "A familiar-looking label can hide a different destination. Read the full address before deciding whether to use it.",
        _ => severity_explanation(finding.severity),
    };
    format!(
        "{}\n\n{meaning}",
        security_explanations::finding_summary(finding)
    )
}
