use base64::{engine::general_purpose::STANDARD, Engine};
use mail_auth::{dkim::Signature, AuthenticatedMessage, AuthenticationLimits};

use crate::{
    AuthenticationMethodEvidence, AuthenticationMethodKind, AuthenticationMethodResult,
    AuthenticationResultsTrust, Backend, DkimAuthentication, DkimAuthenticationStatus,
    DkimSignatureEvidence, DkimSignatureStatus, Message, MessageContentAvailability, Result,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderDkimGap {
    ExpiredSignature,
    MissingSelectorKey,
}

impl ProviderDkimGap {
    pub fn description(self) -> &'static str {
        match self {
            Self::ExpiredSignature => "The signature has since expired.",
            Self::MissingSelectorKey => "The signing key is no longer available in DNS.",
        }
    }
}

/// A configured receiving service's delivery-time report. The independent
/// verdict stays in `Message::dkim`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderDkimPass<'a> {
    pub authserv_id: &'a str,
    pub signing_domain: &'a str,
    pub selector: &'a str,
    pub gap: ProviderDkimGap,
}

impl Message {
    pub fn has_locally_verified_aligned_dkim(&self) -> bool {
        self.dkim.signatures.iter().any(|signature| {
            signature.status == DkimSignatureStatus::Pass
                && signature.from_domain_aligned == Some(true)
        })
    }

    pub fn provider_dkim_pass(&self) -> Option<ProviderDkimPass<'_>> {
        report_for(self, &self.dkim)
    }

    pub fn dkim_blocks_opening(&self) -> bool {
        if self.has_locally_verified_aligned_dkim() {
            return false;
        }
        if self.provider_dkim_pass().is_some()
            || (self.dkim.status == DkimAuthenticationStatus::Unsigned
                && crate::security::trusted_aligned_spf_delivery(self))
        {
            return false;
        }
        self.summary.content_availability == MessageContentAvailability::Complete
            && self.dkim.status != DkimAuthenticationStatus::NotEvaluated
    }
}

pub(crate) fn report_for<'a>(
    message: &'a Message,
    dkim: &'a DkimAuthentication,
) -> Option<ProviderDkimPass<'a>> {
    if dkim.signatures.iter().any(|signature| {
        signature.status != DkimSignatureStatus::Pass && signature.body_hash_matches != Some(true)
    }) {
        return None;
    }
    matching_report(message, dkim)
}

fn local_gap(signature: &DkimSignatureEvidence) -> Option<ProviderDkimGap> {
    match (signature.status, signature.reason_code.as_deref()) {
        (DkimSignatureStatus::Neutral, Some("signature_expired")) => {
            Some(ProviderDkimGap::ExpiredSignature)
        }
        (DkimSignatureStatus::PermanentError, Some("selector_key_not_found")) => {
            Some(ProviderDkimGap::MissingSelectorKey)
        }
        // Older verifiers persisted this DNS result with a broader reason code.
        (DkimSignatureStatus::PermanentError, Some("dns"))
            if signature
                .reason
                .as_deref()
                .is_some_and(|reason| reason.starts_with("DNS record not found: ")) =>
        {
            Some(ProviderDkimGap::MissingSelectorKey)
        }
        _ => None,
    }
}

fn matching_report<'a>(
    message: &'a Message,
    dkim: &'a DkimAuthentication,
) -> Option<ProviderDkimPass<'a>> {
    if message.summary.content_availability != MessageContentAvailability::Complete
        || message.summary.from_address.is_none()
        || !matches!(
            dkim.status,
            DkimAuthenticationStatus::Failed | DkimAuthenticationStatus::Pass
        )
        || dkim.signatures.iter().any(|sig| {
            if sig.status == DkimSignatureStatus::Pass {
                sig.from_domain_aligned == Some(true)
            } else {
                local_gap(sig).is_none() || sig.body_hash_matches == Some(false)
            }
        })
    {
        return None;
    }

    for observation in &message.delivery_authentication.observations {
        if observation.account_id.is_none() {
            continue;
        }
        for header in &observation.headers {
            let Some(authserv_id) = header
                .authserv_id
                .as_deref()
                .filter(|_| header.trust == AuthenticationResultsTrust::Trusted)
            else {
                continue;
            };
            for method in header.methods.iter().filter(|method| {
                method.kind == AuthenticationMethodKind::Dkim
                    && method.result == AuthenticationMethodResult::Pass
            }) {
                let mut matching = dkim.signatures.iter().filter_map(|sig| {
                    let gap = local_gap(sig)?;
                    let domain = sig.signing_domain.as_deref()?;
                    let selector = sig.selector.as_deref()?;
                    if sig.from_domain_aligned != Some(true)
                        || !matches_signature(method, sig, domain, selector)
                    {
                        return None;
                    }
                    Some(ProviderDkimPass {
                        authserv_id,
                        signing_domain: domain,
                        selector,
                        gap,
                    })
                });
                if let Some(report) = matching.next() {
                    if matching.next().is_none() {
                        return Some(report);
                    }
                }
            }
        }
    }
    None
}

fn matches_signature(
    method: &AuthenticationMethodEvidence,
    evidence: &DkimSignatureEvidence,
    domain: &str,
    selector: &str,
) -> bool {
    let mut reported_domain = None;
    let mut reported_identity = None;
    let mut reported_selector = None;
    let mut reported_signature = None;
    for property in method
        .properties
        .iter()
        .filter(|property| property.namespace.as_deref() == Some("header"))
    {
        let slot = match property.name.as_str() {
            "d" => &mut reported_domain,
            "i" => &mut reported_identity,
            "s" => &mut reported_selector,
            "b" => &mut reported_signature,
            _ => continue,
        };
        if slot.replace(property.value.as_str()).is_some() {
            return false;
        }
    }
    if (reported_domain.is_none() && reported_identity.is_none())
        || (reported_selector.is_none() && reported_signature.is_none())
        || reported_domain.is_some_and(|reported| {
            !reported
                .trim_end_matches('.')
                .eq_ignore_ascii_case(domain.trim_end_matches('.'))
        })
        || reported_identity.is_some_and(|reported| {
            let reported = reported.trim_end_matches('.');
            match evidence.identity.as_deref() {
                Some(identity) => !dkim_identities_match(reported, identity.trim_end_matches('.')),
                None => !reported
                    .strip_prefix('@')
                    .is_some_and(|value| value.eq_ignore_ascii_case(domain.trim_end_matches('.'))),
            }
        })
        || reported_selector.is_some_and(|reported| !reported.eq_ignore_ascii_case(selector))
    {
        return false;
    }
    let Some(signature) = evidence
        .raw_header_value
        .as_deref()
        .and_then(|value| Signature::parse(value.as_bytes()).ok())
    else {
        return false;
    };
    // Invalid signing/expiry order is a contradiction, not ordinary aging.
    if signature.x != 0 && signature.x <= signature.t {
        return false;
    }
    reported_signature
        .is_none_or(|prefix| prefix.len() >= 8 && STANDARD.encode(&signature.b).starts_with(prefix))
}

fn dkim_identities_match(left: &str, right: &str) -> bool {
    match (left.strip_prefix('@'), right.strip_prefix('@')) {
        (Some(left), Some(right)) => left.eq_ignore_ascii_case(right),
        (None, None) => crate::mailbox_identity(left) == crate::mailbox_identity(right),
        _ => false,
    }
}

/// Fill the local body digest evidence missing from old imports, only for
/// messages with a matching trusted delivery-time pass. No DNS is needed.
pub(crate) async fn refresh_legacy_body_hash(
    backend: &Backend,
    message: &Message,
) -> Result<Option<DkimAuthentication>> {
    if !message
        .dkim
        .signatures
        .iter()
        .any(|signature| signature.body_hash_matches.is_none() && local_gap(signature).is_some())
        || matching_report(message, &message.dkim).is_none()
    {
        return Ok(None);
    }
    let id = message.summary.id.to_string();
    let (hash, original) = {
        let connection = backend.inner.connection.lock().await;
        let mut rows = connection.query(
            "SELECT blob_hash, dkim_json FROM messages WHERE id = ?1 AND content_availability = 'complete'",
            (id.clone(),),
        ).await?;
        let Some(row) = rows.next().await? else {
            return Ok(None);
        };
        (row.get::<String>(0)?, row.get::<String>(1)?)
    };
    let mut dkim = serde_json::from_str::<DkimAuthentication>(&original)?;
    if dkim != message.dkim {
        return Ok(None);
    }
    let Ok(raw) = backend.inner.blobs.get(&hash).await else {
        return Ok(None);
    };
    let checked = tokio::task::spawn_blocking(move || {
        let parsed =
            AuthenticatedMessage::parse_with_limits(&raw, AuthenticationLimits::default()).ok()?;
        for evidence in dkim
            .signatures
            .iter_mut()
            .filter(|sig| sig.body_hash_matches.is_none() && local_gap(sig).is_some())
        {
            let signature = parsed.dkim_signatures().iter().find(|sig| {
                evidence
                    .raw_header_value
                    .as_deref()
                    .is_some_and(|value| value.as_bytes() == sig.value)
            });
            evidence.body_hash_matches =
                Some(signature.is_some_and(|sig| parsed.dkim_body_hash_matches(&sig.header)));
        }
        Some(dkim)
    })
    .await
    .ok()
    .flatten();
    let Some(checked) = checked else {
        return Ok(None);
    };
    let connection = backend.inner.connection.lock().await;
    let updated = connection.execute(
        "UPDATE messages SET dkim_json = ?1 WHERE id = ?2 AND blob_hash = ?3 AND dkim_json = ?4",
        (serde_json::to_string(&checked)?, id, hash, original),
    ).await?;
    Ok((updated != 0).then_some(checked))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AccountKind, BackendConfig, FindingPresentation, FolderKind, ImapSecurity, ImapSettings,
        IngestMessage, NewAccount, NewFolder, RemoteMessageIdentity,
    };
    use sha2::{Digest, Sha256};

    const BODY: &str = "See https://example.com/help\r\n";

    fn expired_message(uid: u32, report: &str, body: &str) -> Vec<u8> {
        format!(
            "From: notices@example.com\r\nSubject: Old mail {uid}\r\nMessage-ID: <old-{uid}@example.com>\r\n{report}\r\nDKIM-Signature: v=1; a=ed25519-sha256; d=example.com; s=mail; t=100; x=200; h=from:subject; bh={}; b={}\r\n\r\n{body}",
            STANDARD.encode(Sha256::digest(BODY)),
            STANDARD.encode([0u8; 64]),
        ).into_bytes()
    }

    #[tokio::test]
    async fn provider_dkim_pass_requires_matching_trusted_delivery_and_intact_body() {
        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let account = backend
            .accounts()
            .add(NewAccount {
                name: "Delivery fixture".into(),
                kind: AccountKind::Imap,
                credential_ref: Some("test-only:provider-dkim".into()),
                imap: Some(ImapSettings {
                    host: "mail.example.test".into(),
                    port: 993,
                    username: "reader@example.test".into(),
                    security: ImapSecurity::ImplicitTls,
                }),
            })
            .await
            .unwrap();
        backend
            .accounts()
            .set_trusted_authserv_ids(account.id, vec!["mx.example.test".into()])
            .await
            .unwrap();
        let folder = backend
            .folders()
            .add(NewFolder {
                account_id: Some(account.id),
                name: "Inbox".into(),
                kind: FolderKind::Remote,
                remote_name: Some("INBOX".into()),
            })
            .await
            .unwrap();

        let good = "Authentication-Results: mx.example.test; dkim=pass header.i=@example.com header.s=mail header.b=AAAAAAAA";
        let cases = [
            (good, BODY, true, true),
            (good, "Updated body.\r\n", true, false),
            (good, BODY, false, false),
            ("Authentication-Results: another.example.test; dkim=pass header.d=example.com header.s=mail", BODY, true, false),
            ("Authentication-Results: mx.example.test; dkim=pass header.d=example.com header.s=other", BODY, true, false),
            ("Authentication-Results: mx.example.test; dkim=pass header.d=example.com header.s=mail header.b=BBBBBBBB", BODY, true, false),
            ("Authentication-Results: mx.example.test; dkim=pass header.d=other.example.com header.s=mail", BODY, true, false),
            ("ARC-Authentication-Results: i=1; mx.example.test; dkim=pass header.d=example.com header.s=mail", BODY, true, false),
        ];
        let mut first = None;
        for (index, (report, body, remote, eligible)) in cases.into_iter().enumerate() {
            let uid = index as u32 + 1;
            let id = backend
                .messages()
                .ingest(IngestMessage {
                    raw: expired_message(uid, report, body),
                    remote: remote.then_some(RemoteMessageIdentity {
                        account_id: account.id,
                        folder_id: folder.id,
                        uid_validity: 1,
                        uid,
                        mod_sequence: None,
                        flags: vec![],
                    }),
                    received_at: Some(1_700_000_000),
                    user_classification: None,
                })
                .await
                .unwrap();
            let message = backend.messages().get(id).await.unwrap();
            assert_eq!(message.dkim.status, DkimAuthenticationStatus::Failed);
            assert_eq!(
                message.provider_dkim_pass().is_some(),
                eligible,
                "fixture {uid}"
            );
            assert_eq!(message.dkim_blocks_opening(), !eligible);
            assert_eq!(
                message.findings.iter().any(|finding| finding.presentation
                    == FindingPresentation::OpenInterstitial
                    && finding.code == "missing_aligned_dkim"),
                !eligible
            );
            if eligible {
                let report = message.provider_dkim_pass().unwrap();
                assert_eq!(report.gap, ProviderDkimGap::ExpiredSignature);
                assert_eq!(report.authserv_id, "mx.example.test");
                first = Some(id);
            }
        }

        let id = first.unwrap();
        {
            let connection = backend.inner.connection.lock().await;
            connection.execute(
                "UPDATE messages SET dkim_json = json_remove(dkim_json, '$.signatures[0].body_hash_matches') WHERE id = ?1",
                (id.to_string(),),
            ).await.unwrap();
        }
        assert!(backend
            .messages()
            .get(id)
            .await
            .unwrap()
            .dkim_blocks_opening());
        backend
            .heuristics()
            .evaluate_builtin_message(id)
            .await
            .unwrap();
        let mut message = backend.messages().get(id).await.unwrap();
        assert!(
            message.provider_dkim_pass().is_some(),
            "old imports gain the local body check"
        );

        let signature = &mut message.dkim.signatures[0];
        signature.status = DkimSignatureStatus::PermanentError;
        signature.reason_code = Some("selector_key_not_found".into());
        assert_eq!(
            message.provider_dkim_pass().map(|pass| pass.gap),
            Some(ProviderDkimGap::MissingSelectorKey)
        );

        let signature = &mut message.dkim.signatures[0];
        signature.status = DkimSignatureStatus::Fail;
        signature.reason_code = Some("cryptographic_verification".into());
        assert!(message.provider_dkim_pass().is_none());
        assert!(message.dkim_blocks_opening());

        backend
            .accounts()
            .set_trusted_authserv_ids(account.id, Vec::new())
            .await
            .unwrap();
        let message = backend.messages().get(id).await.unwrap();
        assert!(message.provider_dkim_pass().is_none());
        assert!(message.dkim_blocks_opening());
    }

    #[tokio::test]
    async fn unaligned_global_pass_is_blocked_even_without_a_persisted_finding() {
        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        let id = backend
            .messages()
            .ingest(IngestMessage::local(
                b"From: sender@example.test\r\nSubject: relay signed\r\n\r\nbody\r\n".to_vec(),
            ))
            .await
            .unwrap();
        {
            let connection = backend.inner.connection.lock().await;
            let evidence = serde_json::json!({
                "status": "pass",
                "signatures": [{
                    "header_index": 0,
                    "status": "pass",
                    "reason_code": null,
                    "reason": null,
                    "signing_domain": "relay.example",
                    "selector": "mail",
                    "identity": null,
                    "algorithm": "ed25519-sha256",
                    "signed_headers": ["from"],
                    "from_domain_aligned": false,
                    "key_bits": null,
                    "key_testing": false,
                    "raw_header_value": null
                }],
                "evaluated_at": 1,
                "detail": null
            });
            connection
                .execute(
                    "UPDATE messages SET dkim_json = ?1 WHERE id = ?2",
                    (evidence.to_string(), id.to_string()),
                )
                .await
                .unwrap();
            connection
                .execute(
                    "DELETE FROM heuristic_findings WHERE message_id = ?1",
                    (id.to_string(),),
                )
                .await
                .unwrap();
        }
        let message = backend.messages().get(id).await.unwrap();
        assert_eq!(message.dkim.status, DkimAuthenticationStatus::Pass);
        assert!(message.findings.is_empty());
        assert!(message.dkim_blocks_opening());
    }
}
