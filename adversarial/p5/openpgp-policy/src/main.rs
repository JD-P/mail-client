use base64::{engine::general_purpose::STANDARD, Engine};
use lizard_mail_backend::{
    Backend, BackendConfig, IngestMessage, OpenPgpBindingState, OpenPgpCertificateSource,
};
use pgp::{
    composed::{
        DetachedSignature, KeyType, SecretKeyParamsBuilder, SignedPublicKey, SubkeyParamsBuilder,
        SubpacketConfig,
    },
    crypto::hash::HashAlgorithm,
    packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData},
    ser::Serialize,
    types::{KeyDetails, KeyVersion, Password, Timestamp},
};
use rand::thread_rng;
use std::time::{Duration as PgpDuration, SystemTime, UNIX_EPOCH};

const REVOKED_CERTIFICATE: &str = "mDMEaxp9RxYJKwYBBAHaRw8BAQdA9omoN8YAbuk4n7H/iKNL4XqNyIdbsWD67QekJKxziNOIhgQgFgoALhYhBCxz5Dk5yOaSe3TlHh5OniIcuepzBQJrGn18EB0CcmV2aWV3IGZpeHR1cmUACgkQHk6eIhy56nO8SgEAv9JQtrydjrQkU58gt3E+9ufqKRFqabqdVuvhxOQP79UBAL0mYO3lXdRAawuFEajRRlWgyhb/mLpZvoC9UWn6sIALtCNSZXZva2VkIFRlc3QgPHJldm9rZWRAZXhhbXBsZS50ZXN0PoiQBBMWCgA4FiEELHPkOTnI5pJ7dOUeHk6eIhy56nMFAmsafUcCGwMFCwkIBwIGFQoJCAsCBBYCAwECHgECF4AACgkQHk6eIhy56nMzIQD/RarE+TL3hkbTZ7IAsvSvBfA0pkwZDyq5M3DTaasoZgwA/0VZyAX9aZRbYYMemOm47LYmwwLGkBQYjJZNHqqRQr0C";
const UNREVOKED_CERTIFICATE: &str = "mDMEaxp9RxYJKwYBBAHaRw8BAQdA9omoN8YAbuk4n7H/iKNL4XqNyIdbsWD67QekJKxziNO0I1Jldm9rZWQgVGVzdCA8cmV2b2tlZEBleGFtcGxlLnRlc3Q+iJAEExYKADgWIQQsc+Q5Ocjmknt05R4eTp4iHLnqcwUCaxp9RwIbAwULCQgHAgYVCgkICwIEFgIDAQIeAQIXgAAKCRAeTp4iHLnqczMhAP9FqsT5MveGRtNnsgCy9K8F8DSmTBkPKrkzcNNpqyhmDAD/RVnIBf1plFthgx6Y6bjstibDAsaQFBiMlk0eqpFCvQI=";
const REVOKED_SIGNATURE: &str = "iHUEABYIAB0WIQQsc+Q5Ocjmknt05R4eTp4iHLnqcwUCaxp9RwAKCRAeTp4iHLnqc6kCAQC+LjZqAZZVmIeISEFBWObN7IxXG8S4OpFWzowtV5am2wD+MHx+Yv/nhgwHMJxciU9ByBzW3sTX3eCvEsn33gzUYQk=";
const REVOKED_ENTITY: &[u8] = b"Content-Type: text/plain\r\n\r\nrevoked test\r\n";

fn base64_lines(bytes: &[u8]) -> String {
    let encoded = STANDARD.encode(bytes);
    let mut output = String::new();
    for chunk in encoded.as_bytes().chunks(76) {
        output.push_str(std::str::from_utf8(chunk).unwrap());
        output.push_str("\r\n");
    }
    output
}

fn signed_message(address: &str, entity: &[u8], signature: &[u8]) -> Vec<u8> {
    let boundary = "lizard-adversarial-p5";
    let mut output = format!(
        "From: Policy Probe <{address}>\r\nTo: reader@example.test\r\nSubject: OpenPGP operational policy probe\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n"
    )
    .into_bytes();
    output.extend_from_slice(entity);
    if !output.ends_with(b"\r\n") {
        output.extend_from_slice(b"\r\n");
    }
    output.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Type: application/pgp-signature\r\nContent-Transfer-Encoding: base64\r\n\r\n{}--{boundary}--\r\n",
            base64_lines(signature)
        )
        .as_bytes(),
    );
    output
}

async fn evaluate(label: &str, address: &str, certificate: &[u8], entity: &[u8], signature: &[u8]) {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let imported = backend
        .openpgp()
        .import_public_certificate(certificate, OpenPgpCertificateSource::Manual)
        .await
        .unwrap();
    backend
        .openpgp()
        .set_binding(
            address,
            &imported.fingerprint,
            OpenPgpBindingState::Accepted,
            OpenPgpCertificateSource::Manual,
        )
        .await
        .unwrap();
    let id = backend
        .messages()
        .ingest(IngestMessage::local(signed_message(
            address, entity, signature,
        )))
        .await
        .unwrap();
    let message = backend.messages().get(id).await.unwrap();
    let evidence = message.openpgp.signatures.first().unwrap();
    let findings = message
        .findings
        .iter()
        .map(|finding| finding.code.as_str())
        .collect::<Vec<_>>();
    println!(
        "case={label} status={:?} binding={:?} certificate_revoked={} certificate_expired={} created_at={:?} findings={findings:?}",
        evidence.status,
        evidence.binding_state,
        evidence.certificate_revoked,
        evidence.certificate_expired,
        evidence.created_at,
    );
}

async fn evaluate_certificate_update(
    label: &str,
    address: &str,
    original_certificate: &[u8],
    updated_certificate: &[u8],
    entity: &[u8],
    signature: &[u8],
) {
    let profile = tempfile::tempdir().unwrap();
    let backend = Backend::open(BackendConfig::new(profile.path()))
        .await
        .unwrap();
    let imported = backend
        .openpgp()
        .import_public_certificate(original_certificate, OpenPgpCertificateSource::Manual)
        .await
        .unwrap();
    backend
        .openpgp()
        .set_binding(
            address,
            &imported.fingerprint,
            OpenPgpBindingState::Accepted,
            OpenPgpCertificateSource::Manual,
        )
        .await
        .unwrap();
    let before_update = backend
        .messages()
        .ingest(IngestMessage::local(signed_message(
            address, entity, signature,
        )))
        .await
        .unwrap();
    backend
        .openpgp()
        .import_public_certificate(updated_certificate, OpenPgpCertificateSource::Manual)
        .await
        .unwrap();
    let stale = backend.messages().get(before_update).await.unwrap();
    let stale_evidence = stale.openpgp.signatures.first().unwrap();
    println!(
        "case=existing-evidence-after-revocation status={:?} binding={:?} certificate_revoked={} certificate_expired={} created_at={:?} findings={:?}",
        stale_evidence.status,
        stale_evidence.binding_state,
        stale_evidence.certificate_revoked,
        stale_evidence.certificate_expired,
        stale_evidence.created_at,
        stale
            .findings
            .iter()
            .map(|finding| finding.code.as_str())
            .collect::<Vec<_>>(),
    );
    let id = backend
        .messages()
        .ingest(IngestMessage::local(signed_message(
            address, entity, signature,
        )))
        .await
        .unwrap();
    let message = backend.messages().get(id).await.unwrap();
    let evidence = message.openpgp.signatures.first().unwrap();
    let findings = message
        .findings
        .iter()
        .map(|finding| finding.code.as_str())
        .collect::<Vec<_>>();
    println!(
        "case={label} status={:?} binding={:?} certificate_revoked={} certificate_expired={} created_at={:?} findings={findings:?}",
        evidence.status,
        evidence.binding_state,
        evidence.certificate_revoked,
        evidence.certificate_expired,
        evidence.created_at,
    );
    backend
        .openpgp()
        .import_public_certificate(original_certificate, OpenPgpCertificateSource::Manual)
        .await
        .unwrap();
    let rolled_back = backend
        .messages()
        .ingest(IngestMessage::local(signed_message(
            address, entity, signature,
        )))
        .await
        .unwrap();
    let rolled_back = backend.messages().get(rolled_back).await.unwrap();
    let rolled_back_evidence = rolled_back.openpgp.signatures.first().unwrap();
    println!(
        "case=revocation-rollback-by-stale-import status={:?} binding={:?} certificate_revoked={} certificate_expired={} created_at={:?} findings={:?}",
        rolled_back_evidence.status,
        rolled_back_evidence.binding_state,
        rolled_back_evidence.certificate_revoked,
        rolled_back_evidence.certificate_expired,
        rolled_back_evidence.created_at,
        rolled_back
            .findings
            .iter()
            .map(|finding| finding.code.as_str())
            .collect::<Vec<_>>(),
    );
}

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("import") {
        let path = std::env::args()
            .nth(2)
            .expect("import requires a certificate path");
        let profile = tempfile::tempdir().unwrap();
        let backend = Backend::open(BackendConfig::new(profile.path()))
            .await
            .unwrap();
        match backend
            .openpgp()
            .import_public_certificate(
                &std::fs::read(path).unwrap(),
                OpenPgpCertificateSource::Manual,
            )
            .await
        {
            Ok(certificate) => println!(
                "import=accepted fingerprint={} user_ids={:?}",
                certificate.fingerprint, certificate.user_ids
            ),
            Err(error) => println!("import=rejected error={error}"),
        }
        return;
    }

    let unrevoked_certificate = STANDARD.decode(UNREVOKED_CERTIFICATE).unwrap();
    let revoked_certificate = STANDARD.decode(REVOKED_CERTIFICATE).unwrap();
    let revoked_signature = STANDARD.decode(REVOKED_SIGNATURE).unwrap();
    evaluate_certificate_update(
        "revoked-accepted-key",
        "revoked@example.test",
        &unrevoked_certificate,
        &revoked_certificate,
        REVOKED_ENTITY,
        &revoked_signature,
    )
    .await;

    let secret = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(KeyType::Rsa(2_048))
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Policy Probe <policy@example.test>".into())
        .build()
        .unwrap()
        .generate(thread_rng())
        .unwrap();
    let public = SignedPublicKey::from(secret.clone()).to_bytes().unwrap();
    let entity = b"Content-Type: text/plain\r\n\r\npolicy test\r\n";

    let sha1 = DetachedSignature::sign_binary_data(
        thread_rng(),
        &secret.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha1,
        entity.as_slice(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    evaluate(
        "sha1-classical-signature",
        "policy@example.test",
        &public,
        entity,
        &sha1,
    )
    .await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let hashed = vec![
        Subpacket::regular(SubpacketData::IssuerFingerprint(secret.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            now - 3_600,
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::SignatureExpirationTime(
            PgpDuration::from_secs(1).try_into().unwrap(),
        ))
        .unwrap(),
    ];
    let expired = DetachedSignature::sign_binary_data_with_subpackets(
        thread_rng(),
        &secret.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        entity.as_slice(),
        SubpacketConfig::UserDefined {
            hashed,
            unhashed: vec![],
        },
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    evaluate(
        "expired-signature",
        "policy@example.test",
        &public,
        entity,
        &expired,
    )
    .await;

    let certify_only = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(KeyType::Rsa(2_048))
        .can_certify(true)
        .can_sign(false)
        .primary_user_id("Certification Only <certify-only@example.test>".into())
        .build()
        .unwrap()
        .generate(thread_rng())
        .unwrap();
    let certify_only_signature = DetachedSignature::sign_binary_data(
        thread_rng(),
        &certify_only.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        entity.as_slice(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    evaluate(
        "certification-only-primary",
        "certify-only@example.test",
        &SignedPublicKey::from(certify_only.clone())
            .to_bytes()
            .unwrap(),
        entity,
        &certify_only_signature,
    )
    .await;

    let subkey_secret = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(KeyType::Rsa(2_048))
        .can_certify(true)
        .can_sign(false)
        .primary_user_id("Revoked Subkey <revoked-subkey@example.test>".into())
        .subkey(
            SubkeyParamsBuilder::default()
                .version(KeyVersion::V4)
                .key_type(KeyType::Rsa(2_048))
                .can_sign(true)
                .build()
                .unwrap(),
        )
        .build()
        .unwrap()
        .generate(thread_rng())
        .unwrap();
    let revoked_subkey_signature = DetachedSignature::sign_binary_data(
        thread_rng(),
        &subkey_secret.secret_subkeys[0].key,
        &Password::empty(),
        HashAlgorithm::Sha256,
        entity.as_slice(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    let mut revoked_subkey_public = SignedPublicKey::from(subkey_secret.clone());
    let mut revocation = SignatureConfig::v4(
        SignatureType::SubkeyRevocation,
        subkey_secret.primary_key.algorithm(),
        HashAlgorithm::Sha256,
    );
    revocation.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            now - 3_600,
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            subkey_secret.fingerprint(),
        ))
        .unwrap(),
    ];
    revocation.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
        subkey_secret.primary_key.legacy_key_id(),
    ))
    .unwrap()];
    let revocation = revocation
        .sign_subkey_binding(
            &subkey_secret.primary_key,
            subkey_secret.primary_key.public_key(),
            &Password::empty(),
            &revoked_subkey_public.public_subkeys[0].key,
        )
        .unwrap();
    revoked_subkey_public.public_subkeys[0]
        .signatures
        .push(revocation);
    evaluate(
        "revoked-signing-subkey",
        "revoked-subkey@example.test",
        &revoked_subkey_public.to_bytes().unwrap(),
        entity,
        &revoked_subkey_signature,
    )
    .await;
}
