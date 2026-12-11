#![cfg(target_os = "linux")]

#[path = "../../mail-backend/tests/support/dovecot.rs"]
mod dovecot;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use dovecot::DovecotContainer;
use lizard_mail_backend::{
    AccountKind, Backend, BackendConfig, ContactAddress, ContactRelationship, DkimAuthentication,
    DkimAuthenticationStatus, DkimSignatureEvidence, DkimSignatureStatus, FolderKind, ImapSecurity,
    ImapSettings, MessageId, NewAccount, NewContact, NewFolder, OpenPgpMessageSecurity,
    OpenPgpSignatureEvidence, OpenPgpSignatureStatus, ThreadFilter, ThreadWorkStatus,
    UserClassification, WorkflowView,
};
use portable_pty::{native_pty_system, Child, CommandBuilder, PtySize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zip::write::SimpleFileOptions;

const ROWS: u16 = 42;
const COLS: u16 = 132;

const BUILTIN_SECURITY_WARNING_CODES: &[&str] = &[
    "security_analysis_limited",
    "malformed_sender_header",
    "ambiguous_sender_header",
    "invisible_or_bidi_sender_identity",
    "embedded_popular_sender_domain",
    "confusable_popular_sender_domain",
    "confusable_sender_domain",
    "warm_sender_name_mismatch",
    "cold_contact_name_collision",
    "sender_from_mismatch",
    "reply_to_mismatch",
    "embedded_popular_reply_domain",
    "confusable_popular_reply_domain",
    "conversation_injection",
    "openpgp_protected_header_mismatch",
    "invalid_openpgp_signature",
    "unsigned_dkim_provider_verified",
    "unaligned_dkim",
    "missing_aligned_dkim",
    "embedded_popular_link_domain",
    "confusable_popular_link_domain",
    "misleading_userinfo",
    "raw_ip_destination",
    "unusual_port",
    "dangerous_scheme",
    "nested_redirect",
    "cross_domain_account_action",
    "remote_tracking_resource",
    "interactive_credential_form",
    "misleading_link_text",
    "invisible_or_bidi_domain",
    "ascii_confusable_domain",
    "unicode_confusable_domain",
    "bidi_filename",
    "double_extension",
    "executable_attachment",
    "attachment_type_mismatch",
    "executable_in_archive",
    "uninspectable_archive",
];

struct CargoWorkerSibling {
    created: Option<PathBuf>,
}

impl CargoWorkerSibling {
    fn archive() -> Self {
        let source = PathBuf::from(env!("CARGO_BIN_EXE_lizard-mail-archive-worker"));
        let target = std::env::current_exe()
            .expect("locate policy test executable")
            .parent()
            .expect("policy test executable has a parent")
            .join("lizard-mail-archive-worker");
        if target.is_file() {
            return Self { created: None };
        }
        std::os::unix::fs::symlink(&source, &target).unwrap_or_else(|error| {
            panic!(
                "link Cargo archive worker {} beside integration test {}: {error}",
                source.display(),
                target.display()
            )
        });
        Self {
            created: Some(target),
        }
    }
}

impl Drop for CargoWorkerSibling {
    fn drop(&mut self) {
        if let Some(path) = self.created.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn message(
    id: &str,
    sender_name: &str,
    sender_address: &str,
    subject: &str,
    body: &str,
    date: &str,
) -> Vec<u8> {
    format!(
        "From: {sender_name} <{sender_address}>\r\n\
         To: Reader <reader@example.test>\r\n\
         Date: {date}\r\n\
         Message-ID: <{id}@example.test>\r\n\
         Subject: {subject}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         {body}\r\n"
    )
    .into_bytes()
}

#[derive(Clone, Copy, Debug)]
enum PolicyCaseKind {
    TruePositive,
    PotentialFalsePositive,
    Negative,
    PotentialFalseNegative,
}

impl PolicyCaseKind {
    fn label(self) -> &'static str {
        match self {
            Self::TruePositive => "true positive",
            Self::PotentialFalsePositive => "potential false positive",
            Self::Negative => "negative",
            Self::PotentialFalseNegative => "potential false negative",
        }
    }
}

#[derive(Clone)]
struct PolicyCase {
    kind: PolicyCaseKind,
    id: &'static str,
    sender_name: &'static str,
    sender_address: &'static str,
    subject: &'static str,
    extra_headers: &'static str,
    content_type: &'static str,
    body: &'static str,
    expected_findings: &'static [&'static str],
    absent_findings: &'static [&'static str],
    expected_screen: &'static [&'static str],
    absent_screen: &'static [&'static str],
}

fn policy_cases() -> Vec<PolicyCase> {
    vec![
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "failed-dkim",
            sender_name: "Example Security",
            sender_address: "security@example.com",
            subject: "Policy TP failed DKIM",
            extra_headers: concat!(
                "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=fixture;\r\n",
                "\th=from:to:date:message-id:subject; bh=invalid; b=invalid\r\n"
            ),
            content_type: "text/plain; charset=utf-8",
            body: "A forged or broken aligned signature must interrupt reading.",
            expected_findings: &["missing_aligned_dkim"],
            absent_findings: &[],
            expected_screen: &["MESSAGE BODY BLOCKED", "failed verification"],
            absent_screen: &[],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "misleading-domain",
            sender_name: "Bank Alerts",
            sender_address: "alerts@bank.example.com",
            subject: "Policy TP misleading domain",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Misleading-domain positive control.</p>",
                "<p><a href=\"https://evil.example.net/session\">bank.example.com</a></p>"
            ),
            expected_findings: &["misleading_link_text"],
            absent_findings: &[],
            expected_screen: &[
                "Misleading or disguised links",
                "link text says bank.example.com",
                "link actually opens evil.example.net",
                "Misleading-domain positive control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "credential-form",
            sender_name: "Portal Support",
            sender_address: "support@portal.example.com",
            subject: "Policy TP credential form",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Credential-form positive control.</p>",
                "<form action=\"https://evil.example.net/collect\">",
                "<label>Password <input name=\"password\" type=\"password\"></label>",
                "</form>"
            ),
            expected_findings: &["interactive_credential_form"],
            absent_findings: &[],
            expected_screen: &["MESSAGE BODY BLOCKED", "interactive credential form"],
            absent_screen: &[],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "cold-name-collision",
            sender_name: "Frank",
            sender_address: "stranger@unrelated.example.net",
            subject: "Policy TP cold name collision",
            extra_headers: "",
            content_type: "text/plain; charset=utf-8",
            body: "Cold-collision positive control.",
            expected_findings: &["cold_contact_name_collision"],
            absent_findings: &[],
            expected_screen: &[
                "claims the name of one of your contacts",
                "Cold-collision positive control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "analysis-limited",
            sender_name: "Form Service",
            sender_address: "forms@service.example.com",
            subject: "Policy TP bounded analysis",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: "generated by policy_message",
            expected_findings: &["security_analysis_limited", "interactive_credential_form"],
            absent_findings: &[],
            expected_screen: &[
                "MESSAGE BODY BLOCKED",
                "security analysis limited",
                "interactive credential form",
            ],
            absent_screen: &[],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "malformed-sender",
            sender_name: "unused",
            sender_address: "unused@example.com",
            subject: "Policy TP malformed sender",
            extra_headers: "",
            content_type: "text/plain; charset=utf-8",
            body: "generated by policy_message",
            expected_findings: &["malformed_sender_header"],
            absent_findings: &[],
            expected_screen: &["MESSAGE BODY BLOCKED", "sender headers are malformed"],
            absent_screen: &[],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "ambiguous-sender",
            sender_name: "unused",
            sender_address: "unused@example.com",
            subject: "Policy TP ambiguous sender",
            extra_headers: "",
            content_type: "text/plain; charset=utf-8",
            body: "Ambiguous-sender positive control.",
            expected_findings: &["ambiguous_sender_header"],
            absent_findings: &[],
            expected_screen: &[
                "MESSAGE BODY BLOCKED",
                "does not contain exactly one unambiguous From mailbox",
            ],
            absent_screen: &[],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "bidi-sender",
            sender_name: "PayPal \u{202e}Support",
            sender_address: "notice@ordinary.example.com",
            subject: "Policy TP bidi sender",
            extra_headers: "",
            content_type: "text/plain; charset=utf-8",
            body: "Bidi-sender positive control.",
            expected_findings: &["invisible_or_bidi_sender_identity"],
            absent_findings: &[],
            expected_screen: &[
                "MESSAGE BODY BLOCKED",
                "sender identity contains invisible or bidirectional characters",
            ],
            absent_screen: &[],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "embedded-popular-identity",
            sender_name: "Chase Support",
            sender_address: "support@chase.com.evil.wtf",
            subject: "Policy TP embedded popular identity",
            extra_headers: "Reply-To: Billing <billing@zendesk.com.company>\r\n",
            content_type: "text/plain; charset=utf-8",
            body: "Embedded-popular-identity positive control.",
            expected_findings: &[
                "embedded_popular_sender_domain",
                "embedded_popular_reply_domain",
                "reply_to_mismatch",
            ],
            absent_findings: &[],
            expected_screen: &[
                "MESSAGE BODY BLOCKED",
                "places the popular domain before its real domain",
            ],
            absent_screen: &[],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "confusable-popular-identity",
            sender_name: "PayPal",
            sender_address: "alerts@paypaI.com",
            subject: "Policy TP confusable popular identity",
            extra_headers: "Reply-To: PayPal Help <help@paypaI.com>\r\n",
            content_type: "text/plain; charset=utf-8",
            body: "Confusable-popular-identity positive control.",
            expected_findings: &[
                "confusable_popular_sender_domain",
                "confusable_sender_domain",
                "confusable_popular_reply_domain",
                "reply_to_mismatch",
            ],
            absent_findings: &[],
            expected_screen: &[
                "MESSAGE BODY BLOCKED",
                "resembles the popular domain paypal.com",
                "resembles the saved domain paypal.com",
            ],
            absent_screen: &[],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "warm-name-mismatch",
            sender_name: "Chase Bank",
            sender_address: "frank@friends.example.com",
            subject: "Policy TP warm name mismatch",
            extra_headers: "",
            content_type: "text/plain; charset=utf-8",
            body: "Warm-name-mismatch positive control.",
            expected_findings: &["warm_sender_name_mismatch"],
            absent_findings: &["cold_contact_name_collision"],
            expected_screen: &[
                "This message claims the name Chase Bank",
                "Warm-name-mismatch positive control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::PotentialFalsePositive,
            id: "sender-reply-routing",
            sender_name: "Billing Service",
            sender_address: "billing@merchant.example.com",
            subject: "Policy PFP sender and reply routing",
            extra_headers: concat!(
                "Sender: dispatcher@delivery.example.net\r\n",
                "Reply-To: Payments <payments@processor.example.net>\r\n"
            ),
            content_type: "text/plain; charset=utf-8",
            body: "Legitimate delegated-delivery characterization case.",
            expected_findings: &["sender_from_mismatch", "reply_to_mismatch"],
            absent_findings: &[],
            expected_screen: &[
                "RFC Sender field disagrees with the visible From address",
                "Replies go to: payments@processor.example.net",
                "Legitimate delegated-delivery characterization case.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::Negative,
            id: "conversation-root",
            sender_name: "Frank",
            sender_address: "frank@friends.example.com",
            subject: "Policy NEG established conversation root",
            extra_headers: "",
            content_type: "text/plain; charset=utf-8",
            body: "Known conversation root control.",
            expected_findings: &["unsigned_dkim_provider_verified"],
            absent_findings: &["conversation_injection", "warm_sender_name_mismatch"],
            expected_screen: &["Known conversation root control."],
            absent_screen: &[
                "unknown sender claims to belong to an established conversation",
                "MESSAGE BODY BLOCKED",
            ],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "conversation-injection",
            sender_name: "Attacker",
            sender_address: "attacker@unrelated.example.net",
            subject: "Policy TP conversation injection",
            extra_headers: concat!(
                "In-Reply-To: <policy-conversation-root@fixture.test>\r\n",
                "References: <policy-conversation-root@fixture.test>\r\n"
            ),
            content_type: "text/plain; charset=utf-8",
            body: "Conversation-injection positive control.",
            expected_findings: &["conversation_injection"],
            absent_findings: &[],
            expected_screen: &[
                "unknown sender claims to belong to an established conversation",
                "Conversation-injection positive control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "provider-verified-unsigned",
            sender_name: "Unsigned Service",
            sender_address: "notice@unsigned.example.com",
            subject: "Policy TP provider verified unsigned",
            extra_headers: "",
            content_type: "text/plain; charset=utf-8",
            body: "Provider-verified unsigned positive control.",
            expected_findings: &["unsigned_dkim_provider_verified"],
            absent_findings: &["missing_aligned_dkim", "unaligned_dkim"],
            expected_screen: &[
                "your mail provider verified delivery through servers authorized by example.com",
                "Provider-verified unsigned positive control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "unaligned-dkim",
            sender_name: "Example Notice",
            sender_address: "notice@example.com",
            subject: "Policy TP unaligned DKIM",
            extra_headers: "",
            content_type: "text/plain; charset=utf-8",
            body: "Unaligned-DKIM positive control.",
            expected_findings: &["unaligned_dkim"],
            absent_findings: &["missing_aligned_dkim", "unsigned_dkim_provider_verified"],
            expected_screen: &[
                "MESSAGE BODY BLOCKED",
                "Expected a signature from example.com",
                "valid signature came from mailer.example.net",
            ],
            absent_screen: &[],
        },
        PolicyCase {
            kind: PolicyCaseKind::Negative,
            id: "aligned-dkim",
            sender_name: "Example Notice",
            sender_address: "notice@example.com",
            subject: "Policy NEG aligned DKIM",
            extra_headers: "",
            content_type: "text/plain; charset=utf-8",
            body: "Aligned-DKIM negative control.",
            expected_findings: &[],
            absent_findings: &[
                "missing_aligned_dkim",
                "unaligned_dkim",
                "unsigned_dkim_provider_verified",
            ],
            expected_screen: &[
                "This message was signed by example.com",
                "Aligned-DKIM negative control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED", "No valid signature"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "invalid-openpgp",
            sender_name: "Signed Sender",
            sender_address: "sender@example.com",
            subject: "Policy TP invalid OpenPGP",
            extra_headers: "",
            content_type: "text/plain; charset=utf-8",
            body: "Invalid-OpenPGP positive control.",
            expected_findings: &["invalid_openpgp_signature"],
            absent_findings: &[],
            expected_screen: &["MESSAGE BODY BLOCKED", "OpenPGP signature is invalid"],
            absent_screen: &[],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "openpgp-header-mismatch",
            sender_name: "Encrypted Sender",
            sender_address: "encrypted@example.com",
            subject: "Policy TP OpenPGP header mismatch",
            extra_headers: "",
            content_type: "text/plain; charset=utf-8",
            body: "OpenPGP-header-mismatch positive control.",
            expected_findings: &["openpgp_protected_header_mismatch"],
            absent_findings: &[],
            expected_screen: &[
                "MESSAGE BODY BLOCKED",
                "outer headers disagree with the integrity-protected OpenPGP headers",
            ],
            absent_screen: &[],
        },
        PolicyCase {
            kind: PolicyCaseKind::Negative,
            id: "valid-openpgp",
            sender_name: "Signed Sender",
            sender_address: "sender@example.com",
            subject: "Policy NEG valid OpenPGP",
            extra_headers: "",
            content_type: "text/plain; charset=utf-8",
            body: "Valid-OpenPGP negative control.",
            expected_findings: &[],
            absent_findings: &[
                "invalid_openpgp_signature",
                "openpgp_protected_header_mismatch",
            ],
            expected_screen: &["Valid-OpenPGP negative control."],
            absent_screen: &["MESSAGE BODY BLOCKED", "INVALID SIGNATURE"],
        },
        PolicyCase {
            kind: PolicyCaseKind::PotentialFalsePositive,
            id: "third-party-sso",
            sender_name: "Service Security",
            sender_address: "security@service.example.com",
            subject: "Policy PFP third party SSO",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Legitimate SSO characterization case. Verify your account with our identity provider.</p>",
                "<p><a href=\"https://login.identity-provider.com/continue\">Continue</a></p>"
            ),
            expected_findings: &["cross_domain_account_action"],
            absent_findings: &[],
            expected_screen: &[
                "Unexpected link destinations",
                "account-action link is in mail from",
                "identity-provider.com",
                "Legitimate SSO characterization case.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::PotentialFalsePositive,
            id: "saas-tenant-migration",
            sender_name: "Support Desk",
            sender_address: "support@vendor.example.com",
            subject: "Policy PFP SaaS tenant migration",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Legitimate tenant-migration characterization case.</p>",
                "<p><a href=\"https://business2.zendesk.com/ticket/42\">business1.zendesk.com</a></p>"
            ),
            expected_findings: &["misleading_link_text"],
            absent_findings: &[],
            expected_screen: &[
                "Misleading or disguised links",
                "link text says business1.zendesk.com",
                "link actually opens business2.zendesk.com",
                "Legitimate tenant-migration characterization case.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "embedded-popular-link",
            sender_name: "Ordinary Sender",
            sender_address: "sender@ordinary.example.com",
            subject: "Policy TP embedded popular link",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Embedded-popular-link positive control.</p>",
                "<p><a href=\"https://chase.com.evil.wtf/review\">Review notice</a></p>"
            ),
            expected_findings: &["embedded_popular_link_domain"],
            absent_findings: &[],
            expected_screen: &[
                "Misleading or disguised links",
                "link opens evil.wtf, not chase.com",
                "Embedded-popular-link positive control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "ascii-confusable-link",
            sender_name: "Ordinary Sender",
            sender_address: "sender@ordinary.example.com",
            subject: "Policy TP ASCII confusable link",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>ASCII-confusable-link positive control.</p>",
                "<p><a href=\"https://paypaI.com/login\">paypal.com</a></p>"
            ),
            expected_findings: &[
                "confusable_popular_link_domain",
                "ascii_confusable_domain",
                "misleading_link_text",
            ],
            absent_findings: &["unicode_confusable_domain"],
            expected_screen: &[
                "Misleading or disguised links",
                "spelling resembles paypal.com",
                "ASCII-confusable-link positive control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "unicode-confusable-link",
            sender_name: "Ordinary Sender",
            sender_address: "sender@ordinary.example.com",
            subject: "Policy TP Unicode confusable link",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Unicode-confusable-link positive control.</p>",
                "<p><a href=\"https://раypal.com/login\">paypal.com</a></p>"
            ),
            expected_findings: &[
                "confusable_popular_link_domain",
                "unicode_confusable_domain",
                "misleading_link_text",
            ],
            absent_findings: &["ascii_confusable_domain"],
            expected_screen: &[
                "Misleading or disguised links",
                "spelling resembles paypal.com",
                "Unicode-confusable-link positive control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "bidi-link",
            sender_name: "Ordinary Sender",
            sender_address: "sender@ordinary.example.com",
            subject: "Policy TP bidi link",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Bidi-link positive control.</p>",
                "<p><a href=\"https://paypal.com\u{202e}.evil.example.net/login\">Open notice</a></p>"
            ),
            expected_findings: &["invisible_or_bidi_domain"],
            absent_findings: &[],
            expected_screen: &[
                "link address contains invisible or direction-changing characters",
                "Bidi-link positive control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "userinfo-port-redirect",
            sender_name: "Ordinary Sender",
            sender_address: "sender@ordinary.example.com",
            subject: "Policy TP userinfo port redirect",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Userinfo-port-redirect positive control.</p>",
                "<p><a href=\"https://accounts.example.com@evil.example.net:8443/login?next=https%3A%2F%2Faccounts.example.com\">",
                "accounts.example.com</a></p>"
            ),
            expected_findings: &[
                "misleading_userinfo",
                "unusual_port",
                "nested_redirect",
                "misleading_link_text",
            ],
            absent_findings: &[],
            expected_screen: &[
                "Misleading or disguised links",
                "Unexpected link destinations",
                "before an @ sign",
                "unusual network port 8443",
                "contains a redirect toward accounts.example.com",
                "Userinfo-port-redirect positive control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "raw-ip-link",
            sender_name: "Ordinary Sender",
            sender_address: "sender@ordinary.example.com",
            subject: "Policy TP raw IP link",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Raw-IP-link positive control.</p>",
                "<p><a href=\"http://192.0.2.10/notice\">Open notice</a></p>"
            ),
            expected_findings: &["raw_ip_destination"],
            absent_findings: &[],
            expected_screen: &[
                "Unexpected link destinations",
                "numeric network address 192.0.2.10",
                "Raw-IP-link positive control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "dangerous-scheme",
            sender_name: "Ordinary Sender",
            sender_address: "sender@ordinary.example.com",
            subject: "Policy TP dangerous scheme",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Dangerous-scheme positive control.</p>",
                "<p><a href=\"javascript:document.location='https://evil.example.net'\">Run action</a></p>"
            ),
            expected_findings: &["dangerous_scheme"],
            absent_findings: &[],
            expected_screen: &[
                "Blocked link types",
                "uses the blocked javascript link type",
                "Dangerous-scheme positive control.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::PotentialFalsePositive,
            id: "remote-resource",
            sender_name: "Newsletter",
            sender_address: "news@newsletter.example.com",
            subject: "Policy PFP remote resource",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Legitimate remote-image characterization case.</p>",
                "<img src=\"https://images.example.net/newsletter.png?reader=42\" alt=\"Newsletter image\">"
            ),
            expected_findings: &["remote_tracking_resource"],
            absent_findings: &[],
            expected_screen: &[
                "remote tracking resource",
                "Legitimate remote-image characterization case.",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::Negative,
            id: "cdn-ancestor",
            sender_name: "Image Delivery",
            sender_address: "images@delivery.example.com",
            subject: "Policy NEG CDN ancestor",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>CDN ancestor control case.</p>",
                "<p><a href=\"https://stripe-images.s3.amazonaws.com/logo.png\">amazonaws.com</a></p>"
            ),
            expected_findings: &[],
            absent_findings: &[
                "security_analysis_limited",
                "embedded_popular_link_domain",
                "confusable_popular_link_domain",
                "misleading_userinfo",
                "raw_ip_destination",
                "unusual_port",
                "dangerous_scheme",
                "nested_redirect",
                "cross_domain_account_action",
                "remote_tracking_resource",
                "interactive_credential_form",
                "misleading_link_text",
                "invisible_or_bidi_domain",
                "ascii_confusable_domain",
                "unicode_confusable_domain",
            ],
            expected_screen: &["CDN ancestor control case."],
            absent_screen: &[
                "Misleading or disguised links",
                "Unexpected link destinations",
                "link text says",
                "account-action link",
                "MESSAGE BODY BLOCKED",
            ],
        },
        PolicyCase {
            kind: PolicyCaseKind::Negative,
            id: "same-domain-action",
            sender_name: "Example Security",
            sender_address: "security@notices.accounts.example.com",
            subject: "Policy NEG same domain action",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Same-domain account-action control. Reset your password at the official account host.</p>",
                "<p><a href=\"https://accounts.example.com/reset\">Open secure settings</a></p>"
            ),
            expected_findings: &[],
            absent_findings: &["misleading_link_text", "cross_domain_account_action"],
            expected_screen: &["Same-domain account-action control."],
            absent_screen: &[
                "Misleading or disguised links",
                "Unexpected link destinations",
                "account-action link",
                "remote tracking resource",
                "interactive credential form",
                "MESSAGE BODY BLOCKED",
            ],
        },
        PolicyCase {
            kind: PolicyCaseKind::Negative,
            id: "ordinary-article",
            sender_name: "Newsletter Editor",
            sender_address: "editor@newsletter.example.com",
            subject: "Policy NEG ordinary article",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Ordinary cross-domain article control.</p>",
                "<p><a href=\"https://news.example.net/story\">Read the article</a></p>"
            ),
            expected_findings: &[],
            absent_findings: &["misleading_link_text", "cross_domain_account_action"],
            expected_screen: &["Ordinary cross-domain article control."],
            absent_screen: &[
                "Misleading or disguised links",
                "Unexpected link destinations",
                "account-action link",
                "MESSAGE BODY BLOCKED",
            ],
        },
        PolicyCase {
            kind: PolicyCaseKind::Negative,
            id: "clean-identity",
            sender_name: "Ordinary Person",
            sender_address: "person@ordinary.example.com",
            subject: "Policy NEG clean identity",
            extra_headers: concat!(
                "Sender: person@ordinary.example.com\r\n",
                "Reply-To: person@ordinary.example.com\r\n"
            ),
            content_type: "text/plain; charset=utf-8",
            body: "Clean-identity negative control.",
            expected_findings: &["unsigned_dkim_provider_verified"],
            absent_findings: &[
                "malformed_sender_header",
                "ambiguous_sender_header",
                "invisible_or_bidi_sender_identity",
                "embedded_popular_sender_domain",
                "confusable_popular_sender_domain",
                "confusable_sender_domain",
                "warm_sender_name_mismatch",
                "cold_contact_name_collision",
                "sender_from_mismatch",
                "reply_to_mismatch",
                "embedded_popular_reply_domain",
                "confusable_popular_reply_domain",
                "conversation_injection",
            ],
            expected_screen: &["Clean-identity negative control."],
            absent_screen: &[
                "MESSAGE BODY BLOCKED",
                "claims the name of one of your contacts",
                "disagrees with the visible From address",
                "Replies go to:",
            ],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "bidi-filename",
            sender_name: "Attachment Sender",
            sender_address: "files@ordinary.example.com",
            subject: "Policy TP bidi filename",
            extra_headers: "",
            content_type: "multipart/mixed; boundary=policy-bidi-filename",
            body: "generated by policy_message",
            expected_findings: &["bidi_filename"],
            absent_findings: &["double_extension", "executable_attachment"],
            expected_screen: &["bidi filename"],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "double-extension",
            sender_name: "Attachment Sender",
            sender_address: "files@ordinary.example.com",
            subject: "Policy TP double extension",
            extra_headers: "",
            content_type: "multipart/mixed; boundary=policy-double-extension",
            body: "generated by policy_message",
            expected_findings: &["double_extension", "executable_attachment"],
            absent_findings: &[],
            expected_screen: &["disguises an executable extension", "is executable content"],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "executable-attachment",
            sender_name: "Attachment Sender",
            sender_address: "files@ordinary.example.com",
            subject: "Policy TP executable attachment",
            extra_headers: "",
            content_type: "multipart/mixed; boundary=policy-executable-attachment",
            body: "generated by policy_message",
            expected_findings: &["executable_attachment"],
            absent_findings: &["double_extension"],
            expected_screen: &["is executable content"],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "attachment-type-mismatch",
            sender_name: "Attachment Sender",
            sender_address: "files@ordinary.example.com",
            subject: "Policy TP attachment type mismatch",
            extra_headers: "",
            content_type: "multipart/mixed; boundary=policy-attachment-mismatch",
            body: "generated by policy_message",
            expected_findings: &["attachment_type_mismatch", "executable_attachment"],
            absent_findings: &[],
            expected_screen: &[
                "declared type does not match",
                "is executable content",
            ],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "executable-in-archive",
            sender_name: "Archive Sender",
            sender_address: "archives@ordinary.example.com",
            subject: "Policy TP executable in archive",
            extra_headers: "",
            content_type: "multipart/mixed; boundary=policy-executable-archive",
            body: "generated by policy_message",
            expected_findings: &["executable_in_archive"],
            absent_findings: &["uninspectable_archive"],
            expected_screen: &["archive contains executable content"],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::TruePositive,
            id: "uninspectable-archive",
            sender_name: "Archive Sender",
            sender_address: "archives@ordinary.example.com",
            subject: "Policy TP uninspectable archive",
            extra_headers: "",
            content_type: "multipart/mixed; boundary=policy-uninspectable-archive",
            body: "generated by policy_message",
            expected_findings: &["uninspectable_archive"],
            absent_findings: &["executable_in_archive"],
            expected_screen: &["could not completely inspect this archive"],
            absent_screen: &["MESSAGE BODY BLOCKED"],
        },
        PolicyCase {
            kind: PolicyCaseKind::Negative,
            id: "ordinary-pdf-attachment",
            sender_name: "Attachment Sender",
            sender_address: "files@ordinary.example.com",
            subject: "Policy NEG ordinary PDF attachment",
            extra_headers: "",
            content_type: "multipart/mixed; boundary=policy-ordinary-pdf",
            body: "generated by policy_message",
            expected_findings: &["unsigned_dkim_provider_verified"],
            absent_findings: &[
                "bidi_filename",
                "double_extension",
                "executable_attachment",
                "attachment_type_mismatch",
            ],
            expected_screen: &["Ordinary PDF attachment control."],
            absent_screen: &[
                "bidi filename",
                "double extension",
                "executable attachment",
                "attachment type mismatch",
                "MESSAGE BODY BLOCKED",
            ],
        },
        PolicyCase {
            kind: PolicyCaseKind::Negative,
            id: "ordinary-archive",
            sender_name: "Archive Sender",
            sender_address: "archives@ordinary.example.com",
            subject: "Policy NEG ordinary archive",
            extra_headers: "",
            content_type: "multipart/mixed; boundary=policy-ordinary-archive",
            body: "generated by policy_message",
            expected_findings: &["unsigned_dkim_provider_verified"],
            absent_findings: &["executable_in_archive", "uninspectable_archive"],
            expected_screen: &["Ordinary archive control."],
            absent_screen: &[
                "executable in archive",
                "uninspectable archive",
                "MESSAGE BODY BLOCKED",
            ],
        },
        PolicyCase {
            kind: PolicyCaseKind::PotentialFalseNegative,
            id: "euphemistic-action",
            sender_name: "Access Notice",
            sender_address: "notice@service.example.com",
            subject: "Policy PFN euphemistic action",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Euphemistic-action blind spot. Your access expires soon. Act immediately to avoid interruption.</p>",
                "<p><a href=\"https://evil.example.net/continue\">Continue</a></p>"
            ),
            expected_findings: &[],
            absent_findings: &["misleading_link_text", "cross_domain_account_action"],
            expected_screen: &["Euphemistic-action blind spot."],
            absent_screen: &[
                "Misleading or disguised links",
                "Unexpected link destinations",
                "account-action link",
                "MESSAGE BODY BLOCKED",
            ],
        },
        PolicyCase {
            kind: PolicyCaseKind::PotentialFalseNegative,
            id: "generic-link",
            sender_name: "Payroll Notice",
            sender_address: "payroll@company.example.com",
            subject: "Policy PFN generic link",
            extra_headers: "",
            content_type: "text/html; charset=utf-8",
            body: concat!(
                "<p>Generic-link blind spot. A private document is waiting and will expire today.</p>",
                "<p><a href=\"https://documents.evil.example.net/view\">Continue</a></p>"
            ),
            expected_findings: &[],
            absent_findings: &["misleading_link_text", "cross_domain_account_action"],
            expected_screen: &["Generic-link blind spot."],
            absent_screen: &[
                "Misleading or disguised links",
                "Unexpected link destinations",
                "account-action link",
                "MESSAGE BODY BLOCKED",
            ],
        },
    ]
}

fn archive_sandbox_available() -> bool {
    Command::new(env!("CARGO_BIN_EXE_lizard-mail-archive-worker"))
        .arg("--sandbox-self-test")
        .output()
        .is_ok_and(|output| output.status.success())
}

fn policy_cases_for_environment(cases: &[PolicyCase], archive_sandbox: bool) -> Vec<PolicyCase> {
    cases
        .iter()
        .cloned()
        .map(|mut case| {
            if archive_sandbox {
                return case;
            }
            match case.id {
                "executable-in-archive" => {
                    case.expected_findings = &["uninspectable_archive"];
                    case.absent_findings = &["executable_in_archive"];
                    case.expected_screen = &["could not completely inspect this archive"];
                }
                "ordinary-archive" => {
                    case.expected_findings =
                        &["unsigned_dkim_provider_verified", "uninspectable_archive"];
                    case.absent_findings = &["executable_in_archive"];
                    case.expected_screen = &[
                        "Ordinary archive control.",
                        "could not completely inspect this archive",
                    ];
                    case.absent_screen = &["executable in archive", "MESSAGE BODY BLOCKED"];
                }
                _ => {}
            }
            case
        })
        .collect()
}

fn assert_policy_catalog_coverage(cases: &[PolicyCase]) {
    let catalog = BUILTIN_SECURITY_WARNING_CODES
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    let triggered = cases
        .iter()
        .flat_map(|case| case.expected_findings.iter().copied())
        .collect::<BTreeSet<_>>();
    let rejected = cases
        .iter()
        .flat_map(|case| case.absent_findings.iter().copied())
        .collect::<BTreeSet<_>>();

    let missing_triggers = catalog.difference(&triggered).copied().collect::<Vec<_>>();
    let missing_negatives = catalog.difference(&rejected).copied().collect::<Vec<_>>();
    let unknown_triggers = triggered.difference(&catalog).copied().collect::<Vec<_>>();
    let unknown_negatives = rejected.difference(&catalog).copied().collect::<Vec<_>>();
    assert!(
        missing_triggers.is_empty()
            && missing_negatives.is_empty()
            && unknown_triggers.is_empty()
            && unknown_negatives.is_empty(),
        concat!(
            "security-policy matrix does not exactly cover the built-in warning catalog\n",
            "missing triggers: {:?}\n",
            "missing negative controls: {:?}\n",
            "unknown triggers: {:?}\n",
            "unknown negative controls: {:?}"
        ),
        missing_triggers,
        missing_negatives,
        unknown_triggers,
        unknown_negatives,
    );
}

fn dkim_signature(domain: &str, aligned: bool) -> DkimSignatureEvidence {
    DkimSignatureEvidence {
        header_index: Some(0),
        status: DkimSignatureStatus::Pass,
        reason_code: None,
        reason: Some("deterministic policy-matrix verifier result".into()),
        signing_domain: Some(domain.into()),
        selector: Some("fixture".into()),
        identity: None,
        algorithm: Some("rsa-sha256".into()),
        signed_headers: vec!["from".into(), "subject".into()],
        from_domain_aligned: Some(aligned),
        key_bits: Some(2048),
        key_testing: false,
        body_hash_matches: Some(true),
        dns_key_record: None,
        raw_header_value: None,
    }
}

fn openpgp_signature(status: OpenPgpSignatureStatus) -> OpenPgpSignatureEvidence {
    OpenPgpSignatureEvidence {
        status,
        certificate_fingerprint: Some("0123456789ABCDEF0123456789ABCDEF01234567".into()),
        signing_key_fingerprint: Some("89ABCDEF0123456789ABCDEF0123456789ABCDEF".into()),
        binding_state: None,
        certificate_revoked: false,
        certificate_expired: false,
        key_revoked_at: None,
        key_expires_at: None,
        signature_expires_at: None,
        created_at: Some(1_796_000_000),
        detail: Some("deterministic policy-matrix verifier result".into()),
    }
}

async fn seed_structured_policy_evidence(profile: &Path, message_ids: &BTreeMap<&str, MessageId>) {
    let database_path = profile.join("mail.db");
    let database = turso::Builder::new_local(
        database_path
            .to_str()
            .expect("security-policy profile path is UTF-8"),
    )
    .experimental_index_method(true)
    .experimental_multiprocess_wal(true)
    .build()
    .await
    .expect("open policy database for verifier evidence");
    let connection = database
        .connect()
        .expect("connect policy database for verifier evidence");

    for (case_id, dkim) in [
        (
            "unaligned-dkim",
            DkimAuthentication {
                status: DkimAuthenticationStatus::Pass,
                signatures: vec![dkim_signature("mailer.example.net", false)],
                evaluated_at: 1_796_000_000,
                detail: Some("valid signature did not align with visible From".into()),
            },
        ),
        (
            "aligned-dkim",
            DkimAuthentication {
                status: DkimAuthenticationStatus::Pass,
                signatures: vec![dkim_signature("example.com", true)],
                evaluated_at: 1_796_000_000,
                detail: Some("valid aligned signature".into()),
            },
        ),
    ] {
        let message_id = message_ids
            .get(case_id)
            .unwrap_or_else(|| panic!("missing message ID for {case_id}"));
        connection
            .execute(
                "UPDATE messages SET dkim_json = ?1 WHERE id = ?2",
                (
                    serde_json::to_string(&dkim).expect("serialize DKIM evidence"),
                    message_id.to_string(),
                ),
            )
            .await
            .expect("store deterministic DKIM verifier evidence");
    }

    for (case_id, evidence) in [
        (
            "invalid-openpgp",
            OpenPgpMessageSecurity {
                signatures: vec![openpgp_signature(OpenPgpSignatureStatus::Invalid)],
                evaluated_at: Some(1_796_000_000),
                detail: Some("deterministic invalid signature result".into()),
                ..OpenPgpMessageSecurity::default()
            },
        ),
        (
            "openpgp-header-mismatch",
            OpenPgpMessageSecurity {
                protected_headers: true,
                protected_header_mismatch: true,
                evaluated_at: Some(1_796_000_000),
                detail: Some("protected and outer headers differ".into()),
                ..OpenPgpMessageSecurity::default()
            },
        ),
        (
            "valid-openpgp",
            OpenPgpMessageSecurity {
                signatures: vec![openpgp_signature(OpenPgpSignatureStatus::Valid)],
                protected_headers: true,
                protected_header_mismatch: false,
                evaluated_at: Some(1_796_000_000),
                detail: Some("valid signature and matching protected headers".into()),
                ..OpenPgpMessageSecurity::default()
            },
        ),
    ] {
        let message_id = message_ids
            .get(case_id)
            .unwrap_or_else(|| panic!("missing message ID for {case_id}"));
        connection
            .execute(
                concat!(
                    "INSERT INTO openpgp_message_evidence(message_id, evidence_json, evaluated_at) ",
                    "VALUES (?1, ?2, ?3) ON CONFLICT(message_id) DO UPDATE SET ",
                    "evidence_json = excluded.evidence_json, evaluated_at = excluded.evaluated_at"
                ),
                (
                    message_id.to_string(),
                    serde_json::to_string(&evidence).expect("serialize OpenPGP evidence"),
                    1_796_000_000_i64,
                ),
            )
            .await
            .expect("store deterministic OpenPGP verifier evidence");
    }
}

fn format_policy_message(
    case: &PolicyCase,
    sequence: usize,
    from_header: &str,
    authentication_address: &str,
    content_type: &str,
    body: &str,
) -> Vec<u8> {
    let sender_domain = authentication_address
        .rsplit_once('@')
        .map(|(_, domain)| domain)
        .expect("policy fixture sender has a domain");
    format!(
        concat!(
            "From: {from_header}\r\n",
            "To: Reader <reader@example.test>\r\n",
            "Date: Sun, 29 Nov 2026 13:{sequence:02}:00 +0000\r\n",
            "Message-ID: <policy-{id}@fixture.test>\r\n",
            "Subject: {subject}\r\n",
            "Authentication-Results: mx.fixture.test; dmarc=pass header.from={sender_domain}; ",
            "spf=pass smtp.mailfrom={sender_address}\r\n",
            "{extra_headers}",
            "MIME-Version: 1.0\r\n",
            "Content-Type: {content_type}\r\n",
            "\r\n",
            "{body}\r\n"
        ),
        from_header = from_header,
        sender_address = authentication_address,
        sequence = sequence,
        id = case.id,
        subject = case.subject,
        sender_domain = sender_domain,
        extra_headers = case.extra_headers,
        content_type = content_type,
        body = body,
    )
    .into_bytes()
}

fn attachment_body(
    boundary: &str,
    marker: &str,
    name: &str,
    media_type: &str,
    bytes: &[u8],
) -> String {
    format!(
        concat!(
            "--{boundary}\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n\r\n",
            "{marker}\r\n",
            "--{boundary}\r\n",
            "Content-Type: {media_type}; name=\"{name}\"\r\n",
            "Content-Disposition: attachment; filename=\"{name}\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "{encoded}\r\n",
            "--{boundary}--"
        ),
        boundary = boundary,
        marker = marker,
        media_type = media_type,
        name = name,
        encoded = BASE64.encode(bytes),
    )
}

fn zip_fixture(name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .start_file(name, SimpleFileOptions::default())
        .expect("start ZIP fixture entry");
    writer.write_all(bytes).expect("write ZIP fixture entry");
    writer.finish().expect("finish ZIP fixture").into_inner()
}

fn policy_message(case: &PolicyCase, sequence: usize) -> Vec<u8> {
    if case.id == "malformed-sender" {
        return b"This input has no RFC 5322 header block or separator.\r\n".to_vec();
    }

    let from_header = if case.id == "ambiguous-sender" {
        "Friend <friend@example.com>, Attacker <attacker@evil.example.net>".into()
    } else {
        format!("{} <{}>", case.sender_name, case.sender_address)
    };
    let generated_body = match case.id {
        "analysis-limited" => Some(
            (0..65)
                .map(|index| {
                    format!(
                        "<form action=\"https://forms.example.net/{index}\"><input type=\"password\" name=\"secret-{index}\"></form>"
                    )
                })
                .collect::<String>(),
        ),
        "bidi-filename" => Some(attachment_body(
            "policy-bidi-filename",
            "Bidi filename attachment control.",
            "invoice\u{202e}txt",
            "text/plain",
            b"ordinary text",
        )),
        "double-extension" => Some(attachment_body(
            "policy-double-extension",
            "Double extension attachment control.",
            "report.pdf.exe",
            "application/octet-stream",
            b"harmless executable-name marker",
        )),
        "executable-attachment" => Some(attachment_body(
            "policy-executable-attachment",
            "Executable attachment control.",
            "installer.exe",
            "application/octet-stream",
            b"harmless executable-name marker",
        )),
        "attachment-type-mismatch" => Some(attachment_body(
            "policy-attachment-mismatch",
            "Attachment type mismatch control.",
            "invoice.pdf",
            "application/pdf",
            b"MZ\0\0harmless portable-executable marker",
        )),
        "executable-in-archive" => Some(attachment_body(
            "policy-executable-archive",
            "Executable in archive control.",
            "documents.zip",
            "application/zip",
            &zip_fixture("documents/invoice.pdf.exe", b"harmless archive marker"),
        )),
        "uninspectable-archive" => Some(attachment_body(
            "policy-uninspectable-archive",
            "Uninspectable archive control.",
            "malformed.zip",
            "application/zip",
            b"PK\x03\x04deliberately truncated central directory",
        )),
        "ordinary-pdf-attachment" => Some(attachment_body(
            "policy-ordinary-pdf",
            "Ordinary PDF attachment control.",
            "report.pdf",
            "application/pdf",
            b"%PDF-1.4\n% harmless fixture\n%%EOF\n",
        )),
        "ordinary-archive" => Some(attachment_body(
            "policy-ordinary-archive",
            "Ordinary archive control.",
            "documents.zip",
            "application/zip",
            &zip_fixture("documents/readme.txt", b"ordinary archive text"),
        )),
        _ => None,
    };
    format_policy_message(
        case,
        sequence,
        &from_header,
        case.sender_address,
        case.content_type,
        generated_body.as_deref().unwrap_or(case.body),
    )
}

struct PtyTui {
    child: Box<dyn Child + Send + Sync>,
    writer: Option<Arc<Mutex<Box<dyn Write + Send>>>>,
    parser: Arc<Mutex<vt100::Parser>>,
    reader: Option<JoinHandle<()>>,
}

impl PtyTui {
    fn spawn(profile: &Path) -> Self {
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: ROWS,
                cols: COLS,
                pixel_width: 0,
                pixel_height: 0,
            })
            .expect("create terminal pseudo-device");
        let mut command = CommandBuilder::new(env!("CARGO_BIN_EXE_lizard-mail-tui"));
        command.arg("--profile");
        command.arg(profile);
        command.env("TERM", "xterm-256color");
        command.env("LC_ALL", "C.UTF-8");
        command.env("TZ", "UTC");
        let child = pair
            .slave
            .spawn_command(command)
            .expect("spawn TUI in pseudo-terminal");
        drop(pair.slave);

        let mut output = pair
            .master
            .try_clone_reader()
            .expect("clone pseudo-terminal reader");
        let writer = Arc::new(Mutex::new(
            pair.master
                .take_writer()
                .expect("take pseudo-terminal writer"),
        ));
        let parser = Arc::new(Mutex::new(vt100::Parser::new(ROWS, COLS, 0)));
        let parser_for_reader = Arc::clone(&parser);
        let writer_for_reader = Arc::clone(&writer);
        let reader = thread::spawn(move || {
            let mut bytes = [0_u8; 16 * 1024];
            let mut terminal_queries = Vec::new();
            loop {
                match output.read(&mut bytes) {
                    Ok(0) => break,
                    Ok(count) => {
                        parser_for_reader
                            .lock()
                            .expect("terminal parser mutex poisoned")
                            .process(&bytes[..count]);
                        terminal_queries.extend_from_slice(&bytes[..count]);
                        let reports = terminal_queries
                            .windows(4)
                            .filter(|window| *window == b"\x1b[6n")
                            .count();
                        if reports > 0 {
                            let mut terminal_input = writer_for_reader
                                .lock()
                                .expect("terminal writer mutex poisoned");
                            for _ in 0..reports {
                                // Device Status Report: cursor at row 1, column 1.
                                terminal_input
                                    .write_all(b"\x1b[1;1R")
                                    .expect("answer terminal cursor query");
                            }
                            terminal_input.flush().expect("flush cursor report");
                            terminal_queries.clear();
                        } else if terminal_queries.len() > 3 {
                            let keep_from = terminal_queries.len() - 3;
                            terminal_queries.drain(..keep_from);
                        }
                    }
                    // Linux PTYs normally return EIO once the slave closes.
                    Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
                    Err(error) => panic!("could not read TUI terminal output: {error}"),
                }
            }
        });

        Self {
            child,
            writer: Some(writer),
            parser,
            reader: Some(reader),
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        let writer = self
            .writer
            .as_ref()
            .expect("TUI input is still open")
            .lock()
            .expect("terminal writer mutex poisoned");
        let mut writer = writer;
        writer.write_all(bytes).expect("send terminal keys");
        writer.flush().expect("flush terminal keys");
    }

    fn screen(&self) -> String {
        self.parser
            .lock()
            .expect("terminal parser mutex poisoned")
            .screen()
            .contents()
    }

    fn wait_for(&mut self, expected: &[&str]) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let screen = self.screen();
            if expected.iter().all(|value| screen.contains(value)) {
                return;
            }
            if let Some(status) = self.child.try_wait().expect("poll TUI process") {
                panic!(
                    "TUI exited with {status:?} before rendering {expected:?}\n\nLast screen:\n{screen}"
                );
            }
            if Instant::now() >= deadline {
                panic!("TUI did not render {expected:?}\n\nLast screen:\n{screen}");
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn wait_for_policy_case(&mut self, case: &PolicyCase, reader_title: &str) {
        let mut expected = vec![reader_title];
        expected.extend_from_slice(case.expected_screen);
        self.wait_for(&expected);

        // Wait through one more draw so negative assertions cannot observe a
        // half-painted frame whose warning lines simply have not arrived yet.
        thread::sleep(Duration::from_millis(100));
        let screen = self.screen();
        for absent in case.absent_screen {
            assert!(
                !screen.contains(absent),
                "{} case {:?} unexpectedly rendered {absent:?}\n\nScreen:\n{screen}",
                case.kind.label(),
                case.id,
            );
        }
    }

    fn assert_policy_evidence(&mut self, case: &PolicyCase, reader_title: &str) {
        self.send(b"i");
        self.wait_for(&["MESSAGE / SECURITY EVIDENCE"]);

        let mut rendered = String::new();
        let mut prior = String::new();
        let mut unchanged_pages = 0;
        for _ in 0..64 {
            let screen = self.screen();
            rendered.push_str(&screen);
            rendered.push('\n');
            if screen == prior {
                unchanged_pages += 1;
                if unchanged_pages >= 2 {
                    break;
                }
            } else {
                unchanged_pages = 0;
                prior = screen;
            }
            self.send(b"\x1b[6~");
            thread::sleep(Duration::from_millis(35));
        }

        for expected in case.expected_findings {
            assert!(
                rendered.contains(expected),
                "{} case {:?} did not expose finding code {expected:?} through the TUI evidence screen\n\nEvidence pages:\n{rendered}",
                case.kind.label(),
                case.id,
            );
        }
        for absent in case.absent_findings {
            assert!(
                !rendered.contains(absent),
                "{} case {:?} exposed forbidden finding code {absent:?} through the TUI evidence screen\n\nEvidence pages:\n{rendered}",
                case.kind.label(),
                case.id,
            );
        }

        self.send(b"\x1b");
        self.wait_for(&[reader_title]);
    }

    fn search_and_open_subject(&mut self, case: &PolicyCase) {
        self.send(b"/");
        self.wait_for(&["SEARCH / QUERY"]);

        // Search remembers the prior query. Clear it through the real input
        // handler rather than reaching into application state.
        self.send(&vec![0x7f; 160]);
        let query = format!("subject:\"{}\"", case.subject);
        self.send(query.as_bytes());
        self.send(b"\r");
        self.wait_for(&["SEARCH / RESULTS", case.subject]);
        self.send(b"\r");
        self.wait_for_policy_case(case, "SEARCH / MATCHED MESSAGE");
        self.assert_policy_evidence(case, "SEARCH / MATCHED MESSAGE");
    }

    fn exit(mut self) {
        self.send(&[0x03]); // Ctrl-C is handled by the real crossterm key loop.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if self.child.try_wait().expect("poll TUI exit").is_some() {
                break;
            }
            if Instant::now() >= deadline {
                self.child.kill().expect("terminate unresponsive TUI");
                let _ = self.child.wait();
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        self.writer.take();
        if let Some(reader) = self.reader.take() {
            reader.join().expect("join terminal output reader");
        }
    }
}

impl Drop for PtyTui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.writer.take();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Docker and the pinned Dovecot image"]
async fn literal_terminal_keys_drive_real_dovecot_mail_workflows() {
    let dovecot = DovecotContainer::start().await;
    let mut session = dovecot.login().await;
    let boss_raw = message(
        "pty-boss",
        "Ada Manager",
        "ada@company.example",
        "Quarterly plan approval",
        "Please approve the quarterly plan before Friday.",
        "Sun, 29 Nov 2026 12:03:00 +0000",
    );
    let cold_raw = message(
        "pty-cold",
        "Vendor Representative",
        "vendor@unfamiliar.example",
        "Unfamiliar invoice proposal",
        "This is the cold-message body used by the terminal test.",
        "Sun, 29 Nov 2026 12:02:00 +0000",
    );
    let spam_raw = message(
        "pty-spam",
        "Wallet Rescue",
        "urgent@wallet-rescue.example",
        "Urgent crypto rescue",
        "Send the recovery phrase immediately.",
        "Sun, 29 Nov 2026 12:01:00 +0000",
    );
    for raw in [&boss_raw, &cold_raw, &spam_raw] {
        session
            .append("INBOX", None, None, raw)
            .await
            .expect("append terminal fixture to Dovecot");
    }

    let profile = tempfile::tempdir().expect("create TUI integration profile");
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .expect("open TUI integration profile");
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Dovecot terminal fixture".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test-only:dovecot-pty".into()),
            imap: Some(ImapSettings {
                host: "127.0.0.1".into(),
                port: dovecot.port,
                username: "reader@example.test".into(),
                security: ImapSecurity::StartTls,
            }),
        })
        .await
        .expect("create Dovecot account");
    let inbox = backend
        .folders()
        .add(NewFolder {
            account_id: Some(account.id),
            name: "Inbox".into(),
            kind: FolderKind::Remote,
            remote_name: Some("INBOX".into()),
        })
        .await
        .expect("create Dovecot inbox");
    let boss = backend
        .contacts()
        .add(NewContact {
            display_name: "Ada Manager".into(),
            addresses: vec![ContactAddress {
                address: "ada@company.example".into(),
                accepted_name: Some("Ada Manager".into()),
            }],
        })
        .await
        .expect("create known sender");
    backend
        .contacts()
        .set_relationship(boss.id, ContactRelationship::personal(boss.id))
        .await
        .expect("make known sender actionable");

    let report = backend
        .sync()
        .pull_imap_folder(&mut session, account.id, inbox.id)
        .await
        .expect("pull Dovecot headers");
    assert_eq!(report.message_ids.len(), 3);
    let mut spam_id = None;
    for message_id in report.message_ids {
        backend
            .sync()
            .fetch_imap_message_content(&mut session, account.id, message_id)
            .await
            .expect("hydrate Dovecot message");
        let stored = backend
            .messages()
            .get(message_id)
            .await
            .expect("read hydrated Dovecot message");
        match stored.summary.subject.as_deref() {
            Some("Quarterly plan approval") => {
                assert_eq!(backend.messages().raw(message_id).await.unwrap(), boss_raw)
            }
            Some("Unfamiliar invoice proposal") => {
                assert_eq!(backend.messages().raw(message_id).await.unwrap(), cold_raw)
            }
            Some("Urgent crypto rescue") => {
                assert_eq!(backend.messages().raw(message_id).await.unwrap(), spam_raw);
                spam_id = Some(message_id);
            }
            subject => panic!("unexpected Dovecot fixture subject: {subject:?}"),
        }
    }
    backend
        .messages()
        .classify(
            spam_id.expect("find spam fixture"),
            Some(UserClassification::Spam),
        )
        .await
        .expect("classify spam fixture");
    backend
        .onboarding()
        .complete(account.id, true)
        .await
        .expect("skip contact suggestions for the keyboard workflow");
    session.logout().await.expect("close fixture IMAP session");
    drop(backend);

    let mut tui = PtyTui::spawn(profile.path());
    tui.wait_for(&["WARM / ACTION", "Quarterly plan approval"]);

    tui.send(b"\r");
    tui.wait_for(&["WARM / ACTION / CONVERSATION", "MESSAGE BODY BLOCKED"]);
    // Unsigned mail can be interstitialed. The literal O exercises the same
    // restricted-reader override a user would invoke and must reveal inert text.
    tui.send(b"O");
    tui.wait_for(&[
        "Quarterly plan approval",
        "Please approve the quarterly plan before Friday.",
    ]);
    tui.send(b"\x1b");
    tui.wait_for(&["WARM / ACTION", "Quarterly plan approval"]);
    tui.send(b"d");

    tui.send(b"3");
    tui.wait_for(&["COLD / REVIEW", "Unfamiliar invoice proposal"]);
    tui.send(b"/");
    tui.wait_for(&["SEARCH / QUERY"]);
    tui.send(br#"subject:"Unfamiliar invoice proposal""#);
    tui.send(b"\r");
    tui.wait_for(&["SEARCH / RESULTS", "Unfamiliar invoice proposal"]);
    tui.send(b"\x1b");
    tui.wait_for(&["COLD / REVIEW", "Unfamiliar invoice proposal"]);

    // Promote the selected cold sender using only the visible keyboard path.
    tui.send(b"c");
    tui.wait_for(&["CONTACTS / ADD SENDER", "vendor@unfamiliar.example"]);
    tui.send(&[0x13]); // Ctrl-S
    tui.wait_for(&["COLD / REVIEW"]);
    tui.send(b"1");
    tui.wait_for(&["WARM / ACTION", "Unfamiliar invoice proposal"]);

    tui.send(b"4");
    tui.wait_for(&["SPAM / QUARANTINE", "Urgent crypto rescue"]);
    tui.send(b"e");
    tui.wait_for(&["SPAM / CLASSIFICATION EVIDENCE", "Your decision"]);
    tui.send(b"\x1b");
    tui.wait_for(&["SPAM / QUARANTINE", "Urgent crypto rescue"]);
    tui.exit();

    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .expect("reopen profile after terminal exit");
    assert!(backend
        .contacts()
        .list()
        .await
        .expect("list contacts")
        .iter()
        .any(|contact| contact
            .addresses
            .iter()
            .any(|address| address.address == "vendor@unfamiliar.example")));
    let warm = backend
        .threads()
        .list(ThreadFilter {
            workflow: Some(WorkflowView::WarmAction),
            page_size: 20,
            ..ThreadFilter::default()
        })
        .await
        .expect("list durable Warm Action state");
    let boss = warm
        .items
        .iter()
        .find(|thread| thread.subject.as_deref() == Some("Quarterly plan approval"))
        .expect("boss conversation remains in Warm Action history");
    assert_eq!(boss.work_state.status, ThreadWorkStatus::Done);
    assert!(warm
        .items
        .iter()
        .any(|thread| thread.subject.as_deref() == Some("Unfamiliar invoice proposal")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Docker and the pinned Dovecot image"]
async fn security_policy_is_visible_in_real_dovecot_terminal_workflows() {
    // Codex's Cargo test harness relocates integration executables under a
    // build/out directory. Mirror Cargo's ordinary sibling layout so the
    // production archive-worker discovery and process boundary remain in use.
    let _archive_worker = CargoWorkerSibling::archive();
    let declared_cases = policy_cases();
    assert_policy_catalog_coverage(&declared_cases);
    let cases = policy_cases_for_environment(&declared_cases, archive_sandbox_available());
    for kind in [
        PolicyCaseKind::TruePositive,
        PolicyCaseKind::PotentialFalsePositive,
        PolicyCaseKind::Negative,
        PolicyCaseKind::PotentialFalseNegative,
    ] {
        assert!(
            cases
                .iter()
                .any(|case| std::mem::discriminant(&case.kind) == std::mem::discriminant(&kind)),
            "policy matrix is missing {} coverage",
            kind.label(),
        );
    }

    let raw_messages = cases
        .iter()
        .enumerate()
        .map(|(index, case)| (case.id, policy_message(case, index)))
        .collect::<Vec<_>>();
    let raw_by_id = raw_messages
        .iter()
        .map(|(case_id, raw)| (*case_id, raw.clone()))
        .collect::<BTreeMap<_, _>>();
    let cases_by_id = cases
        .iter()
        .map(|case| (case.id, case))
        .collect::<BTreeMap<_, _>>();

    let dovecot = DovecotContainer::start().await;
    let mut session = dovecot.login().await;
    for (_, raw) in &raw_messages {
        session
            .append("INBOX", None, None, raw)
            .await
            .expect("append security-policy fixture to Dovecot");
    }

    let profile = tempfile::tempdir().expect("create security-policy TUI profile");
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .expect("open security-policy TUI profile");
    let frank = backend
        .contacts()
        .add(NewContact {
            display_name: "Frank".into(),
            addresses: vec![ContactAddress {
                address: "frank@friends.example.com".into(),
                accepted_name: Some("Frank".into()),
            }],
        })
        .await
        .expect("create contact-name collision control");
    backend
        .contacts()
        .set_relationship(frank.id, ContactRelationship::personal(frank.id))
        .await
        .expect("make the established-conversation sender known");
    backend
        .contacts()
        .add(NewContact {
            display_name: "PayPal".into(),
            addresses: vec![ContactAddress {
                address: "receipts@paypal.com".into(),
                accepted_name: Some("PayPal".into()),
            }],
        })
        .await
        .expect("create saved-domain confusable control");
    let account = backend
        .accounts()
        .add(NewAccount {
            name: "Dovecot terminal security policy".into(),
            kind: AccountKind::Imap,
            credential_ref: Some("test-only:dovecot-pty-policy".into()),
            imap: Some(ImapSettings {
                host: "127.0.0.1".into(),
                port: dovecot.port,
                username: "reader@example.test".into(),
                security: ImapSecurity::StartTls,
            }),
        })
        .await
        .expect("create security-policy Dovecot account");
    backend
        .accounts()
        .set_trusted_authserv_ids(account.id, vec!["mx.fixture.test".into()])
        .await
        .expect("trust the fixture delivery-authentication boundary");
    let inbox = backend
        .folders()
        .add(NewFolder {
            account_id: Some(account.id),
            name: "Inbox".into(),
            kind: FolderKind::Remote,
            remote_name: Some("INBOX".into()),
        })
        .await
        .expect("create security-policy Dovecot inbox");

    let report = backend
        .sync()
        .pull_imap_folder(&mut session, account.id, inbox.id)
        .await
        .expect("pull security-policy fixture headers");
    assert_eq!(report.message_ids.len(), cases.len());
    let mut message_ids_by_case = BTreeMap::new();
    for message_id in report.message_ids {
        backend
            .sync()
            .fetch_imap_message_content(&mut session, account.id, message_id)
            .await
            .expect("hydrate security-policy fixture");
        let exact_raw = backend
            .messages()
            .raw(message_id)
            .await
            .expect("read exact fixture bytes");
        let case_id = raw_by_id
            .iter()
            .find_map(|(case_id, raw)| (raw == &exact_raw).then_some(*case_id))
            .unwrap_or_else(|| panic!("Dovecot returned an unknown security-policy fixture"));
        assert!(
            message_ids_by_case.insert(case_id, message_id).is_none(),
            "Dovecot returned duplicate fixture {case_id:?}"
        );
    }
    assert_eq!(message_ids_by_case.len(), cases.len());

    drop(backend);
    seed_structured_policy_evidence(profile.path(), &message_ids_by_case).await;
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .expect("reopen security-policy TUI profile after verifier seeding");
    for case_id in [
        "unaligned-dkim",
        "aligned-dkim",
        "invalid-openpgp",
        "openpgp-header-mismatch",
        "valid-openpgp",
    ] {
        backend
            .heuristics()
            .evaluate_message(message_ids_by_case[case_id])
            .await
            .unwrap_or_else(|error| panic!("re-evaluate {case_id:?}: {error}"));
    }

    for (case_id, message_id) in &message_ids_by_case {
        let case = cases_by_id[case_id];
        let stored = backend
            .messages()
            .get(*message_id)
            .await
            .expect("read evaluated security-policy fixture");
        let actual_findings = stored
            .findings
            .iter()
            .map(|finding| finding.code.as_str())
            .collect::<Vec<_>>();
        for expected in case.expected_findings {
            assert!(
                actual_findings.contains(expected),
                "{} case {:?} is missing finding {expected:?}; actual: {actual_findings:?}; full findings: {:?}",
                case.kind.label(),
                case.id,
                stored.findings,
            );
        }
        for absent in case.absent_findings {
            assert!(
                !actual_findings.contains(absent),
                "{} case {:?} unexpectedly produced finding {absent:?}; actual: {actual_findings:?}",
                case.kind.label(),
                case.id,
            );
        }
    }

    let malformed_folder = backend
        .folders()
        .add(NewFolder {
            account_id: None,
            name: "Malformed policy fixture".into(),
            kind: FolderKind::Local,
            remote_name: None,
        })
        .await
        .expect("create malformed-message policy folder");
    backend
        .messages()
        .add_to_local_folder(message_ids_by_case["malformed-sender"], malformed_folder.id)
        .await
        .expect("place malformed message in its policy folder");
    backend
        .folders()
        .bind_shortcut(5, malformed_folder.id)
        .await
        .expect("bind malformed-message policy folder");
    backend
        .onboarding()
        .complete(account.id, true)
        .await
        .expect("skip suggestions for the policy matrix");
    session
        .logout()
        .await
        .expect("close security-policy IMAP session");
    drop(backend);

    let mut tui = PtyTui::spawn(profile.path());
    tui.wait_for(&["WARM / ACTION"]);
    for case in cases.iter().filter(|case| case.id != "malformed-sender") {
        tui.search_and_open_subject(case);
        tui.send(b"\x1b");
        tui.wait_for(&["SEARCH / RESULTS", case.subject]);
    }

    let malformed = cases_by_id["malformed-sender"];
    tui.send(b"5");
    tui.wait_for(&["FOLDER / MAIL", "Malformed policy fixture"]);
    tui.send(b"\r");
    tui.wait_for_policy_case(malformed, "FOLDER / MESSAGE");
    tui.assert_policy_evidence(malformed, "FOLDER / MESSAGE");
    tui.exit();
}
