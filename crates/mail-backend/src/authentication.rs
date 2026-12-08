use crate::{
    DkimAuthentication, DkimAuthenticationStatus, DkimDnsResolver, DkimSignatureEvidence,
    DkimSignatureStatus,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use mail_auth::{
    crypto::Algorithm,
    dkim::{DkimError, DkimVerificationOptions},
    AuthenticatedMessage, AuthenticationLimits, DkimResult, DnsCache, Error, MessageAuthenticator,
    NoCache, Parameters, ResolverCache, TxtRecord,
};
use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::hash::Hasher;
use std::sync::Mutex;
use std::time::{Duration, Instant};

// A DNS resolver outage used to consume Hickory's default 5 seconds twice,
// serially, for every message hydrated from IMAP.  A selector lookup should
// normally finish in milliseconds; two seconds leaves ample room for a fresh
// encrypted connection while keeping background ingestion moving.  The outer
// deadline remains independent defense in depth around parsing, DNS and
// cryptographic verification together.
const DKIM_DNS_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
const DKIM_TIMEOUT: Duration = Duration::from_secs(3);
const DKIM_DNS_FAILURE_BACKOFF: Duration = Duration::from_secs(30);
const MAX_KEY_CACHE_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_KEY_CACHE_ENTRIES: usize = 1024;
const MAX_ARCHIVED_KEY_BYTES: usize = 8192;

pub(crate) struct DkimVerifier {
    authenticator: MessageAuthenticator,
    keys: DkimKeyCache,
    dns_retry_at: Mutex<Option<Instant>>,
}

impl DkimVerifier {
    pub(crate) fn new(resolver: DkimDnsResolver) -> Result<Self, String> {
        let authenticator = match resolver {
            DkimDnsResolver::Quad9Tls => {
                MessageAuthenticator::new_quad9_tls_bounded(DKIM_DNS_ATTEMPT_TIMEOUT, 1)
            }
            DkimDnsResolver::System => MessageAuthenticator::new_system_conf(),
        }
        .map_err(|error| error.to_string())?;
        Ok(Self {
            authenticator,
            keys: DkimKeyCache::default(),
            dns_retry_at: Mutex::new(None),
        })
    }

    #[cfg(windows)]
    pub(crate) fn with_broker(broker: crate::imap_worker::windows::ConnectionBroker) -> Result<Self, String> {
        let authenticator = MessageAuthenticator::new_quad9_tls_with_txt_runtime(
            broker,
            DKIM_DNS_ATTEMPT_TIMEOUT,
            1,
        )
        .map_err(|error| error.to_string())?;
        Ok(Self {
            authenticator,
            keys: DkimKeyCache::default(),
            dns_retry_at: Mutex::new(None),
        })
    }

    pub(crate) async fn verify(&self, raw: &[u8], evaluated_at: i64) -> DkimAuthentication {
        let message =
            match AuthenticatedMessage::parse_with_limits(raw, AuthenticationLimits::default()) {
                Ok(message) => message,
                Err(error) => {
                    return DkimAuthentication {
                        status: DkimAuthenticationStatus::NotEvaluated,
                        signatures: Vec::new(),
                        evaluated_at,
                        detail: Some(error.to_string()),
                    };
                }
            };
        let from_domain = (message.from_addresses().len() == 1)
            .then(|| address_domain(&message.from_addresses()[0]))
            .flatten();
        if !message.dkim_signatures().is_empty() && self.dns_backoff_active() {
            return DkimAuthentication {
                status: DkimAuthenticationStatus::TemporaryFailure,
                signatures: message
                    .dkim_signatures()
                    .iter()
                    .take(16)
                    .map(|header| temporary_signature_evidence(header, from_domain.as_deref()))
                    .collect(),
                evaluated_at,
                detail: Some(
                    "DKIM DNS verification deferred after a recent resolver failure".into(),
                ),
            };
        }
        let verification = self.authenticator.verify_dkim_with_options(
            Parameters::new(&message).with_cache(&self.keys),
            DkimVerificationOptions {
                max_signatures: 16,
                max_dns_lookups: 16,
                check_atps: false,
                discover_failure_reports: false,
            },
        );
        let outputs = match tokio::time::timeout(DKIM_TIMEOUT, verification).await {
            Ok(outputs) => outputs,
            Err(_) => {
                self.note_dns_failure();
                return DkimAuthentication {
                    status: DkimAuthenticationStatus::TemporaryFailure,
                    signatures: Vec::new(),
                    evaluated_at,
                    detail: Some("DKIM verification timed out".into()),
                };
            }
        };
        if outputs.is_empty() {
            return DkimAuthentication {
                status: DkimAuthenticationStatus::Unsigned,
                signatures: Vec::new(),
                evaluated_at,
                detail: None,
            };
        }

        let signatures = outputs
            .iter()
            .map(|output| {
                let signature = output.signature();
                let (status, error) = match output.result() {
                    DkimResult::Pass => (DkimSignatureStatus::Pass, None),
                    DkimResult::Fail(error) => (DkimSignatureStatus::Fail, Some(error)),
                    DkimResult::Neutral(error) => (DkimSignatureStatus::Neutral, Some(error)),
                    DkimResult::PermError(error) => {
                        (DkimSignatureStatus::PermanentError, Some(error))
                    }
                    DkimResult::TempError(error) => {
                        (DkimSignatureStatus::TemporaryError, Some(error))
                    }
                    DkimResult::None => (DkimSignatureStatus::Neutral, None),
                };
                DkimSignatureEvidence {
                    header_index: output
                        .header_index()
                        .and_then(|index| u32::try_from(index).ok()),
                    status,
                    reason_code: error.map(error_code).map(str::to_owned),
                    reason: error.map(ToString::to_string),
                    signing_domain: signature.map(|signature| signature.d.clone()),
                    selector: signature.map(|signature| signature.s.clone()),
                    identity: signature.and_then(|signature| {
                        (!signature.i.is_empty()).then(|| signature.i.clone())
                    }),
                    algorithm: signature.map(|signature| algorithm_name(signature.a).to_owned()),
                    signed_headers: signature
                        .map(|signature| signature.h.clone())
                        .unwrap_or_default(),
                    from_domain_aligned: signature.and_then(|signature| {
                        from_domain
                            .as_deref()
                            .map(|from| domains_align(from, &signature.d))
                    }),
                    key_bits: output.key_bits().and_then(|bits| u32::try_from(bits).ok()),
                    key_testing: output.key_is_testing(),
                    body_hash_matches: signature
                        .map(|signature| message.dkim_body_hash_matches(signature)),
                    dns_key_record: output
                        .key_record()
                        .filter(|record| record.len() <= MAX_ARCHIVED_KEY_BYTES)
                        .map(|record| STANDARD.encode(record)),
                    raw_header_value: output
                        .raw_header()
                        .map(|(_, value)| String::from_utf8_lossy(value).into_owned()),
                }
            })
            .collect::<Vec<_>>();
        let status = if signatures
            .iter()
            .any(|signature| signature.status == DkimSignatureStatus::Pass)
        {
            DkimAuthenticationStatus::Pass
        } else if signatures
            .iter()
            .any(|signature| signature.status == DkimSignatureStatus::TemporaryError)
        {
            DkimAuthenticationStatus::TemporaryFailure
        } else {
            DkimAuthenticationStatus::Failed
        };
        if status == DkimAuthenticationStatus::TemporaryFailure {
            self.note_dns_failure();
        } else {
            self.clear_dns_failure();
        }
        DkimAuthentication {
            status,
            signatures,
            evaluated_at,
            detail: None,
        }
    }

    fn dns_backoff_active(&self) -> bool {
        self.dns_retry_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some_and(|retry_at| retry_at > Instant::now())
    }

    fn note_dns_failure(&self) {
        *self
            .dns_retry_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(Instant::now() + DKIM_DNS_FAILURE_BACKOFF);
    }

    fn clear_dns_failure(&self) {
        *self
            .dns_retry_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

#[derive(Default)]
struct DkimKeyCache {
    records: Mutex<HashMap<Box<str>, (TxtRecord, Instant)>>,
    misses: [tokio::sync::Mutex<()>; 32],
}

impl ResolverCache<Box<str>, TxtRecord> for DkimKeyCache {
    fn lock_txt_miss(&self, name: &str) -> Option<mail_auth::TxtLookupLock<'_>> {
        let mut hasher = std::hash::DefaultHasher::new();
        name.hash(&mut hasher);
        let lock = &self.misses[hasher.finish() as usize % self.misses.len()];
        Some(Box::pin(async move {
            Box::new(lock.lock().await) as Box<dyn Send + '_>
        }))
    }

    fn get<Q>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let map = self
            .records
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let (record, expires) = map.get(name)?;
        (*expires > Instant::now()).then(|| record.clone())
    }

    fn remove<Q>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.records
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(name)
            .map(|(record, _)| record)
    }

    fn insert(&self, key: Box<str>, record: TxtRecord, valid_until: Instant) {
        let now = Instant::now();
        if valid_until <= now {
            return;
        }
        let mut map = self
            .records
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if map.len() >= MAX_KEY_CACHE_ENTRIES {
            map.retain(|_, (_, expires)| *expires > now);
            if map.len() >= MAX_KEY_CACHE_ENTRIES && !map.contains_key(key.as_ref()) {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, (_, expires))| *expires)
                    .map(|(name, _)| name.clone())
                {
                    map.remove(oldest.as_ref());
                }
            }
        }
        // Do not extend the TTL advertised by DNS, especially across key rotations.
        map.insert(key, (record, valid_until.min(now + MAX_KEY_CACHE_AGE)));
    }
}

impl DnsCache for DkimKeyCache {
    type Txt = Self;
    type Mx = NoCache;
    type Ipv4 = NoCache;
    type Ipv6 = NoCache;
    type Ptr = NoCache;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(self)
    }
    fn mx(&self) -> Option<&Self::Mx> {
        None
    }
    fn ipv4(&self) -> Option<&Self::Ipv4> {
        None
    }
    fn ipv6(&self) -> Option<&Self::Ipv6> {
        None
    }
    fn ptr(&self) -> Option<&Self::Ptr> {
        None
    }
}

fn temporary_signature_evidence(
    header: &mail_auth::headers::Header<'_, mail_auth::dkim::Signature>,
    from_domain: Option<&str>,
) -> DkimSignatureEvidence {
    let signature = &header.header;
    DkimSignatureEvidence {
        header_index: None,
        status: DkimSignatureStatus::TemporaryError,
        reason_code: Some("dns_backoff".into()),
        reason: Some("DKIM DNS lookup deferred after a recent resolver failure".into()),
        signing_domain: Some(signature.d.clone()),
        selector: Some(signature.s.clone()),
        identity: (!signature.i.is_empty()).then(|| signature.i.clone()),
        algorithm: Some(algorithm_name(signature.a).into()),
        signed_headers: signature.h.clone(),
        from_domain_aligned: from_domain.map(|from| domains_align(from, &signature.d)),
        key_bits: None,
        key_testing: false,
        body_hash_matches: None,
        dns_key_record: None,
        raw_header_value: Some(String::from_utf8_lossy(header.value).into_owned()),
    }
}

fn address_domain(address: &str) -> Option<String> {
    address
        .rsplit_once('@')
        .map(|(_, domain)| domain.trim_end_matches('.').to_ascii_lowercase())
        .filter(|domain| !domain.is_empty())
}

fn domains_align(from: &str, signing: &str) -> bool {
    let from = from.trim_end_matches('.').to_ascii_lowercase();
    let signing = signing.trim_end_matches('.').to_ascii_lowercase();
    from == signing
        || matches!(
            (psl::domain_str(&from), psl::domain_str(&signing)),
            (Some(from), Some(signing)) if from.eq_ignore_ascii_case(signing)
        )
}

fn algorithm_name(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::RsaSha1 => "rsa-sha1",
        Algorithm::RsaSha256 => "rsa-sha256",
        Algorithm::Ed25519Sha256 => "ed25519-sha256",
        Algorithm::MlDsa44 => "mldsa44",
    }
}

fn error_code(error: &Error) -> &'static str {
    match error {
        Error::Parse => "parse",
        Error::MissingParameters => "missing_parameters",
        Error::ResourceLimit(_) => "resource_limit",
        Error::NoHeadersFound => "no_headers_found",
        Error::Base64 => "invalid_base64",
        Error::NotAligned => "not_aligned",
        Error::Io(_) => "io",
        Error::Crypto(_) => "cryptographic_verification",
        Error::Dns(mail_auth::DnsError::RecordNotFound(_)) => "selector_key_not_found",
        Error::Dns(_) => "dns",
        Error::Dkim(error) => match error {
            DkimError::DuplicateTag => "duplicate_tag",
            DkimError::MissingVersion => "missing_version",
            DkimError::MissingAlgorithm => "missing_algorithm",
            DkimError::VersionNotFirst => "version_not_first",
            DkimError::InvalidTagValue => "invalid_tag_value",
            DkimError::UnsupportedQueryMethod => "unsupported_query_method",
            DkimError::FromNotSigned => "from_not_signed",
            DkimError::UnsupportedVersion => "unsupported_version",
            DkimError::UnsupportedAlgorithm => "unsupported_algorithm",
            DkimError::UnsupportedCanonicalization => "unsupported_canonicalization",
            DkimError::UnsupportedKeyType => "unsupported_key_type",
            DkimError::BodyHashMismatch => "body_hash_mismatch",
            DkimError::AuidMismatch => "identity_domain_mismatch",
            DkimError::PublicKeyRevoked => "public_key_revoked",
            DkimError::SignatureExpired => "signature_expired",
            DkimError::BodyLengthTag => "body_length_tag",
            DkimError::MultipleKeyRecords => "multiple_key_records",
            DkimError::HashNotAllowed => "hash_not_allowed",
            DkimError::ServiceNotAllowed => "service_not_allowed",
            DkimError::WeakRsaKey => "weak_rsa_key",
            DkimError::TooManySignatures => "too_many_signatures",
            DkimError::DnsLookupBudget => "dns_lookup_budget",
        },
        Error::Dkim2(_) => "dkim2",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_cache_respects_dns_ttl_and_caps_long_entries() {
        let cache = DkimKeyCache::default();
        let now = Instant::now();
        cache.insert("expired._domainkey.example.test.".into(), TxtRecord::Error(Error::Parse), now);
        assert!(cache.get("expired._domainkey.example.test.").is_none());
        let name = "mail._domainkey.example.test.";
        let ttl = now + Duration::from_secs(60);
        cache.insert(name.into(), TxtRecord::Error(Error::Parse), ttl);
        assert_eq!(cache.records.lock().unwrap()[name].1, ttl);
        cache.insert(name.into(), TxtRecord::Error(Error::Parse), now + MAX_KEY_CACHE_AGE * 2);
        assert!(cache.records.lock().unwrap()[name].1 <= Instant::now() + MAX_KEY_CACHE_AGE);
    }

    #[test]
    fn relaxed_alignment_uses_registrable_domains() {
        assert!(domains_align("mail.example.com", "example.com"));
        assert!(!domains_align("example.com", "example.net"));
        assert!(!domains_align("example.co.uk", "attacker.co.uk"));
    }

    #[tokio::test]
    async fn resolver_backoff_is_immediate_and_preserves_signature_identity() {
        let verifier = DkimVerifier::new(DkimDnsResolver::System).unwrap();
        verifier.note_dns_failure();
        let raw = concat!(
            "DKIM-Signature: v=1; a=rsa-sha256; d=example.test; s=mail;\r\n",
            " h=from:subject; bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=AA==\r\n",
            "From: sender@example.test\r\n",
            "Subject: bounded retry\r\n",
            "\r\n",
            "body\r\n",
        );
        let started = Instant::now();
        let result = verifier.verify(raw.as_bytes(), 1).await;

        assert!(started.elapsed() < Duration::from_millis(100));
        assert_eq!(result.status, DkimAuthenticationStatus::TemporaryFailure);
        assert_eq!(result.signatures.len(), 1);
        assert_eq!(
            result.signatures[0].signing_domain.as_deref(),
            Some("example.test")
        );
        assert_eq!(
            result.signatures[0].reason_code.as_deref(),
            Some("dns_backoff")
        );
    }

    #[tokio::test]
    async fn resolver_backoff_does_not_misclassify_unsigned_mail() {
        let verifier = DkimVerifier::new(DkimDnsResolver::System).unwrap();
        verifier.note_dns_failure();
        let result = verifier
            .verify(b"From: sender@example.test\r\n\r\nbody\r\n", 1)
            .await;

        assert_eq!(result.status, DkimAuthenticationStatus::Unsigned);
        assert!(result.signatures.is_empty());
    }
}
