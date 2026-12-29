//! Shared presentation of security evidence. These functions describe stored
//! observations and do not make authentication or link-opening decisions.

use crate::{
    DkimAuthenticationStatus, DkimSignatureEvidence, DkimSignatureStatus, HeuristicFinding, Message,
};
use url::Url;

pub const OPENPGP_KEY_GENERATION_HINT: &str = "Key generation relies on randomness collected by your system during use. While you wait, you can move the mouse or type randomly in the box below.";
pub const OPENPGP_KEY_GENERATION_INPUT_LIMIT: usize = 1024;

pub fn dkim_summary(message: &Message) -> String {
    if let Some(report) = message.provider_dkim_pass() {
        return format!(
            "{} reports a DKIM pass for {} at delivery. Parr Mail could not verify the signature locally. {} Links are copy-only.",
            report.authserv_id,
            report.signing_domain,
            report.gap.description()
        );
    }
    if !message.dkim.signatures.is_empty() {
        let aligned = message
            .dkim
            .signatures
            .iter()
            .enumerate()
            .find(|(_, signature)| {
                signature.status == DkimSignatureStatus::Pass
                    && signature.from_domain_aligned == Some(true)
                    && signature.signing_domain.is_some()
            });
        if let Some((aligned_index, signature)) = aligned {
            let domain = signature
                .signing_domain
                .as_deref()
                .unwrap_or("unknown domain");
            let other = message
                .dkim
                .signatures
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != aligned_index)
                .map(|(_, signature)| dkim_signature_description(signature))
                .collect::<Vec<_>>();
            if other.is_empty() {
                return format!("This message was signed by {domain}");
            }
            return format!(
                "This message was signed by {domain}. Other signature evidence: {}",
                other.join("; ")
            );
        }
        return format!(
            "DKIM signature evidence: {}",
            message
                .dkim
                .signatures
                .iter()
                .map(dkim_signature_description)
                .collect::<Vec<_>>()
                .join("; ")
        );
    }
    let claimed = message
        .summary
        .from_address
        .as_deref()
        .and_then(address_domain);
    match message.dkim.status {
        DkimAuthenticationStatus::Pass => claimed.map_or_else(
            || "A signature passed, but it does not establish the visible From domain".into(),
            |domain| format!("No valid aligned signature from {domain}"),
        ),
        DkimAuthenticationStatus::Unsigned => claimed.map_or_else(
            || "Unsigned — no DKIM signature".into(),
            |domain| format!("Unsigned — {domain} did not attach a DKIM signature"),
        ),
        DkimAuthenticationStatus::Failed => "DKIM verification failed".into(),
        DkimAuthenticationStatus::TemporaryFailure => {
            "DKIM verification is temporarily unavailable".into()
        }
        DkimAuthenticationStatus::NotEvaluated => "DKIM has not been evaluated".into(),
    }
}

pub fn dkim_signature_description(signature: &DkimSignatureEvidence) -> String {
    let domain = signature
        .signing_domain
        .as_deref()
        .filter(|domain| !domain.is_empty());
    match signature.status {
        DkimSignatureStatus::Pass => match (domain, signature.from_domain_aligned) {
            (Some(domain), Some(true)) => {
                format!("{domain} signed this message and matches the visible From domain")
            }
            (Some(domain), Some(false)) => {
                format!("{domain} signed this message, but does not match the visible From domain")
            }
            (Some(domain), None) => format!(
                "{domain} signed this message; alignment with the visible From domain is unknown"
            ),
            (None, _) => "A signature passed, but its signing domain was unavailable".into(),
        },
        DkimSignatureStatus::Fail => dkim_nonpassing_description(
            &format!(
                "A signature claiming {} failed verification",
                domain.unwrap_or("an unknown domain")
            ),
            signature,
        ),
        DkimSignatureStatus::Neutral => dkim_nonpassing_description(
            &format!(
                "A signature claiming {} did not verify",
                domain.unwrap_or("an unknown domain")
            ),
            signature,
        ),
        DkimSignatureStatus::PermanentError => dkim_nonpassing_description(
            &format!(
                "A signature claiming {} could not be verified",
                domain.unwrap_or("an unknown domain")
            ),
            signature,
        ),
        DkimSignatureStatus::TemporaryError => dkim_nonpassing_description(
            &format!(
                "Verification for a signature claiming {} is temporarily unavailable",
                domain.unwrap_or("an unknown domain")
            ),
            signature,
        ),
    }
}

fn dkim_nonpassing_description(prefix: &str, signature: &DkimSignatureEvidence) -> String {
    if let Some(reason) = dkim_signature_reason(signature) {
        format!("{prefix}: {reason}")
    } else {
        format!("{prefix}, but the verifier gave no specific reason")
    }
}

fn dkim_signature_reason(signature: &DkimSignatureEvidence) -> Option<String> {
    let reason = signature
        .reason
        .as_deref()
        .filter(|reason| !reason.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| {
            signature
                .reason_code
                .as_deref()
                .filter(|reason| !reason.is_empty())
                .map(|reason| reason.replace('_', " "))
        })?;
    let safe = safe_single_line_text(reason.trim());
    let mut bounded = safe.chars().take(240).collect::<String>();
    if safe.chars().count() > 240 {
        bounded.push('…');
    }
    Some(bounded)
}

pub fn finding_summary(finding: &HeuristicFinding) -> String {
    let string = |key: &str| {
        finding
            .evidence
            .get(key)
            .and_then(|value| value.as_str())
            .map(safe_single_line_text)
    };
    let strings = |key: &str| {
        finding
            .evidence
            .get(key)
            .and_then(|value| value.as_array())
            .map(|values| {
                values
                    .iter()
                    .filter_map(|value| value.as_str())
                    .map(safe_single_line_text)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|value| !value.is_empty())
    };
    let number = |key: &str| finding.evidence.get(key).and_then(|value| value.as_u64());
    let destination_host = || {
        string("destination_host").or_else(|| {
            string("destination").and_then(|destination| {
                Url::parse(&destination)
                    .ok()
                    .and_then(|url| url.host_str().map(safe_single_line_text))
            })
        })
    };
    match finding.code.as_str() {
        "ambiguous_sender_header" =>
            "The message does not contain exactly one unambiguous From mailbox; no sender identity was accepted".into(),
        "malformed_sender_header" =>
            "The sender headers are malformed; no sender identity was accepted".into(),
        "oversized_header_block" => format!(
            "The message header exceeds Parr Mail's {}-byte safety limit; sender, content, and authentication fields were not processed",
            number("limit_bytes").unwrap_or(512 * 1024),
        ),
        "embedded_popular_sender_domain" => format!(
            "This address is controlled by {}, not {}; it places the popular domain before its real domain",
            string("actual_registrable_domain").unwrap_or_else(|| "another domain".into()),
            string("embedded_popular_domain").unwrap_or_else(|| "the domain it resembles".into()),
        ),
        "embedded_popular_reply_domain" => format!(
            "A reply would go to {}, not {}; its address places the popular domain before its real domain",
            string("actual_registrable_domain").unwrap_or_else(|| "another domain".into()),
            string("embedded_popular_domain").unwrap_or_else(|| "the domain it resembles".into()),
        ),
        "embedded_popular_link_domain" => format!(
            "A link opens {}, not {}; its hostname places the popular domain before its real domain",
            string("actual_registrable_domain").unwrap_or_else(|| "another domain".into()),
            string("embedded_popular_domain").unwrap_or_else(|| "the domain it resembles".into()),
        ),
        "near_contact_address" => {
            let addresses = finding.evidence.get("similar_addresses")
                .and_then(serde_json::Value::as_array)
                .map(|values| values.iter().filter_map(|v| {
                    let address = v.get("address")?.as_str()?;
                    let edits = v.get("edits")?.as_u64()?;
                    Some(format!("{address} ({edits} character edit{})", if edits == 1 { "" } else { "s" }))
                }).collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            format!("This unfamiliar sender's address closely resembles these saved addresses — {addresses}. Compare the exact addresses before trusting it. Similar spelling does not establish identity.")
        },
        "confusable_sender_domain" => format!(
            "The sender domain resembles the saved domain {} but is not the same domain",
            string("confusable_with").unwrap_or_else(|| "of a contact".into()),
        ),
        "confusable_popular_sender_domain" => format!(
            "The sender domain resembles the popular domain {} but is not the same domain",
            string("confusable_with").unwrap_or_else(|| "it appears to name".into()),
        ),
        "confusable_popular_reply_domain" => format!(
            "The reply domain resembles the popular domain {} but is not the same domain",
            string("confusable_with").unwrap_or_else(|| "it appears to name".into()),
        ),
        "confusable_popular_link_domain" => format!(
            "A link domain resembles the popular domain {} but is not the same domain",
            string("confusable_with").unwrap_or_else(|| "it appears to name".into()),
        ),
        "misleading_link_text" => format!(
            "The link text says {}, but the link actually opens {}",
            string("displayed_host").unwrap_or_else(|| "one site".into()),
            destination_host().unwrap_or_else(|| "another site".into()),
        ),
        "misleading_userinfo" => format!(
            "The address puts {} before an @ sign, but the link actually opens {}",
            string("username").unwrap_or_else(|| "a site name".into()),
            destination_host().unwrap_or_else(|| "another site".into()),
        ),
        "raw_ip_destination" => format!(
            "This link opens the numeric network address {} instead of a named site",
            string("host").unwrap_or_else(|| "shown below".into()),
        ),
        "unusual_port" => format!(
            "This link connects to {} on unusual network port {}",
            destination_host().unwrap_or_else(|| "the site below".into()),
            number("port").map_or_else(|| "unknown".into(), |port| port.to_string()),
        ),
        "dangerous_scheme" => format!(
            "This is not a normal web link: it uses the blocked {} link type",
            string("scheme").unwrap_or_else(|| "unknown".into()),
        ),
        "nested_redirect" => format!(
            "This link first opens {}, then contains a redirect toward {}",
            destination_host().unwrap_or_else(|| "the site below".into()),
            string("nested_destination")
                .and_then(|destination| Url::parse(&destination).ok().and_then(|url| url.host_str().map(safe_single_line_text)))
                .unwrap_or_else(|| "another site".into()),
        ),
        "ascii_confusable_domain" | "unicode_confusable_domain" => format!(
            "The link opens {}, whose spelling resembles {} but is a different domain",
            string("raw_host").or_else(destination_host).unwrap_or_else(|| "the domain below".into()),
            string("confusable_with").unwrap_or_else(|| "a familiar domain".into()),
        ),
        "invisible_or_bidi_domain" => format!(
            "The link address contains invisible or direction-changing characters; its parsed host is {}",
            string("raw_host").or_else(destination_host).unwrap_or_else(|| "shown below".into()),
        ),
        "invisible_or_bidi_sender_identity" =>
            "The sender identity contains invisible or bidirectional characters".into(),
        "bidi_filename" => format!(
            "The attachment name {} contains invisible or direction-changing characters and may not display in its true order",
            string("filename").unwrap_or_else(|| "shown below".into()),
        ),
        "platform_deceptive_filename" => format!(
            "The attachment name {} changes meaning on another supported operating system. Trailing dots or spaces, NTFS stream syntax and reserved device names can materialize as a different file than the one shown",
            string("filename").unwrap_or_else(|| "shown below".into()),
        ),
        "double_extension" => format!(
            "The attachment name {} disguises an executable extension behind another extension",
            string("filename").unwrap_or_else(|| "shown below".into()),
        ),
        "executable_attachment" => format!(
            "The attachment {} is executable content",
            string("filename").unwrap_or_else(|| "shown below".into()),
        ),
        "attachment_type_mismatch" =>
            "The attachment's declared type does not match the type detected from its bytes".into(),
        "executable_in_archive" => format!(
            "The archive contains executable content: {}",
            strings("entries").unwrap_or_else(|| "one or more hidden entries".into()),
        ),
        "uninspectable_archive" => format!(
            "Parr Mail could not completely inspect this archive: {}",
            string("reason").unwrap_or_else(|| "its contents could not be verified".into()),
        ),
        "warm_sender_name_mismatch" => {
            let claimed = string("claimed_name").unwrap_or_else(|| "an unfamiliar name".into());
            let previous = || string("previous_name").unwrap_or_else(|| "a different name".into());
            let history = match string("comparison").as_deref() {
                Some("previous_30_days") => format!(
                    "Earlier mail with this From address claimed {} in the 30 days before this message",
                    previous()
                ),
                Some("last_ten_messages") => format!(
                    "Mail with this From address also claimed {} within the last 10 messages at the time",
                    previous()
                ),
                Some("accepted_names") => format!(
                    "The accepted sender name for this address is {}",
                    strings("accepted_names").unwrap_or_else(|| "a different name".into())
                ),
                _ => "This address has a different recorded sender name".into(),
            };
            format!("This message claims the name {claimed}. {history}")
        }
        "cold_contact_name_collision" => format!(
            "This unknown address claims the name of one of your contacts: {}",
            string("claimed_name").unwrap_or_else(|| "contact name".into()),
        ),
        "sender_from_mismatch" =>
            "The RFC Sender field disagrees with the visible From address".into(),
        "reply_to_mismatch" => format!(
            "Visible From: {} · Replies go to: {}",
            string("from").unwrap_or_else(|| "unknown address".into()),
            strings("reply_to").unwrap_or_else(|| "unknown address".into()),
        ),
        "conversation_injection" =>
            "An unknown sender claims to belong to an established conversation".into(),
        "unaligned_dkim" => format!(
            "Expected a signature from {}, but the valid signature came from {}",
            string("from_domain").unwrap_or_else(|| "the visible From domain".into()),
            strings("signing_domains").unwrap_or_else(|| "an unrelated domain".into()),
        ),
        "missing_aligned_dkim" => match string("status").as_deref() {
            Some("unsigned") => format!(
                "{} did not attach a DKIM signature",
                string("from_domain").unwrap_or_else(|| "The visible From domain".into()),
            ),
            Some("failed") => format!(
                "A signature claiming {} failed verification; a valid signature from {} was expected",
                strings("claimed_signing_domains")
                    .unwrap_or_else(|| "an unknown signing domain".into()),
                string("from_domain").unwrap_or_else(|| "the visible From domain".into()),
            ),
            Some("temporary_failure") => format!(
                "Verification is temporarily unavailable for a signature claiming {}",
                strings("claimed_signing_domains")
                    .unwrap_or_else(|| "an unknown signing domain".into()),
            ),
            _ => format!(
                "There is no valid signature from {}",
                string("from_domain").unwrap_or_else(|| "the visible From domain".into()),
            ),
        },
        "unsigned_dkim_provider_verified" => format!(
            "Unsigned: your mail provider verified delivery through servers authorized by {}, but the domain did not sign this message",
            string("from_domain").unwrap_or_else(|| "the visible From domain".into()),
        ),
        "provider_dkim_pass" => format!(
            "{} reports a DKIM pass for {} at delivery. Parr Mail could not verify the signature locally. {}",
            string("authserv_id").unwrap_or_else(|| "The receiving provider".into()),
            string("signing_domain").unwrap_or_else(|| "the From domain".into()),
            string("detail").unwrap_or_default(),
        ),
        "cross_domain_account_action" => format!(
            "This account-action link is in mail from {}, but it opens {}. Do not use it; use a bookmark, the official app, or type an address you already know",
            string("from_domain").unwrap_or_else(|| "unknown".into()),
            string("destination_host")
                .or_else(|| string("destination_domain"))
                .unwrap_or_else(|| "another site".into()),
        ),
        "openpgp_protected_header_mismatch" =>
            "The outer headers disagree with the integrity-protected OpenPGP headers".into(),
        "invalid_openpgp_signature" => "The OpenPGP signature is invalid".into(),
        "revoked_openpgp_signing_key" =>
            "The OpenPGP signature is mathematically valid, but the signing key was revoked before this message was received. Treat the sender identity and message contents as unsafe".into(),
        "expired_openpgp_signing_key" =>
            "The OpenPGP signature is mathematically valid, but the signing key had expired before this message was received".into(),
        "expired_openpgp_signature" =>
            "The OpenPGP signature is mathematically valid, but its signer-declared lifetime had ended before this message was received".into(),
        "openpgp_wrong_key_usage" =>
            "The OpenPGP signature is mathematically valid, but the key's authenticated Key Flags do not permit it to sign message data".into(),
        "obsolete_openpgp_signature" =>
            "The OpenPGP signature is mathematically valid, but it uses an obsolete digest such as SHA-1 and is not accepted as authentication".into(),
        _ => finding
            .text
            .as_deref()
            .map(safe_single_line_text)
            .unwrap_or_else(|| finding.code.replace('_', " ")),
    }
}

fn address_domain(address: &str) -> Option<&str> {
    address.rsplit_once('@').map(|(_, domain)| domain)
}

fn safe_text(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if matches!(character, '\n' | '\t') {
                character
            } else if character.is_control()
                || matches!(
                    character,
                    '\u{061c}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{feff}'
                        | '\u{2800}'
                )
            {
                '�'
            } else {
                character
            }
        })
        .collect()
}

fn safe_single_line_text(value: &str) -> String {
    safe_text(value)
        .chars()
        .map(|character| {
            if matches!(character, '\n' | '\t') {
                ' '
            } else {
                character
            }
        })
        .collect()
}
