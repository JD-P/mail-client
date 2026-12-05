use std::{
    env, fs,
    io::{Seek, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{bail, ensure, Context, Result};
use pgp::{
    composed::{
        Deserializable, DetachedSignature, Edata, EncryptionCaps, Esk, KeyType, Message,
        MessageBuilder, SecretKeyParamsBuilder, SignedPublicKey, SubkeyParamsBuilder,
    },
    crypto::{
        aead::{AeadAlgorithm, ChunkSize},
        hash::HashAlgorithm,
        sym::SymmetricKeyAlgorithm,
    },
    packet::{ProtectedDataConfig, SymEncryptedProtectedDataConfig},
    ser::Serialize,
    types::{KeyDetails, KeyVersion, Password},
};
use rand::thread_rng;
use tempfile::{tempdir, tempfile};

#[test]
#[ignore = "requires gosop with RFC 9580 and RFC 9980 profiles"]
fn gopenpgp_rpgp_interoperability() -> Result<()> {
    compare("gosop", "OPENPGP_CONFORMANCE_GOSOP", &["GopenPGP"])
}

#[test]
#[ignore = "requires OpenSSL-backed sqop with RFC 9580 and RFC 9980 profiles"]
fn sequoia_openssl_rpgp_interoperability() -> Result<()> {
    compare("sqop", "OPENPGP_CONFORMANCE_SQOP", &["Sequoia", "OpenSSL"])
}

struct Profile {
    name: &'static str,
    signing_key: KeyType,
    encryption_key: KeyType,
    signature_hash: HashAlgorithm,
}

fn compare(executable: &str, override_var: &str, backend_names: &[&str]) -> Result<()> {
    let mut executable = env::var_os(override_var)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(executable));
    if executable.is_relative() && executable.components().count() > 1 {
        executable = env::current_dir()?.join(executable);
    }
    let work = tempdir().context("create SOP fixture directory")?;
    let version = String::from_utf8(run(
        &executable,
        work.path(),
        &["version", "--extended"],
        b"",
    )?)?;
    for name in backend_names {
        ensure!(
            version.contains(name),
            "expected {name} in {} backend version, got {version:?}",
            executable.display()
        );
    }
    eprintln!("{} backend: {}", executable.display(), version.trim());

    for profile in [
        Profile {
            name: "rfc9580",
            signing_key: KeyType::Ed25519,
            encryption_key: KeyType::X25519,
            signature_hash: HashAlgorithm::Sha256,
        },
        Profile {
            name: "rfc9980",
            signing_key: KeyType::MlDsa65Ed25519,
            encryption_key: KeyType::MlKem768X25519,
            signature_hash: HashAlgorithm::Sha3_256,
        },
    ] {
        compare_profile(&executable, &profile)
            .with_context(|| format!("{} {}", executable.display(), profile.name))?;
    }
    Ok(())
}

fn compare_profile(executable: &Path, profile: &Profile) -> Result<()> {
    let work = tempdir().context("create profile working directory")?;
    let run = |args: &[&str], data: &[u8]| run(executable, work.path(), args, data);
    let mut rng = thread_rng();
    let rpgp_secret = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(profile.signing_key.clone())
        .can_certify(true)
        .can_sign(true)
        .feature_seipd_v2(true)
        .preferred_aead_algorithms(
            [(SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb)]
                .into_iter()
                .collect(),
        )
        .primary_user_id("rPGP conformance <rpgp@example.test>".into())
        .subkey(
            SubkeyParamsBuilder::default()
                .version(KeyVersion::V6)
                .key_type(profile.encryption_key.clone())
                .can_encrypt(EncryptionCaps::All)
                .build()?,
        )
        .build()?
        .generate(&mut rng)?;
    let rpgp_cert = rpgp_secret.to_public_key();
    fs::write(work.path().join("rpgp.cert"), rpgp_cert.to_bytes()?)?;

    let sop_secret = run(
        &[
            "generate-key",
            "--no-armor",
            "--profile",
            profile.name,
            "SOP conformance <sop@example.test>",
        ],
        b"",
    )?;
    fs::write(work.path().join("sop.key"), &sop_secret)?;
    let sop_cert = run(&["extract-cert", "--no-armor"], &sop_secret)?;
    let sop_cert = SignedPublicKey::from_bytes(sop_cert.as_slice())?;
    sop_cert
        .verify_bindings()
        .context("validate SOP certificate")?;
    ensure!(
        sop_cert.primary_key.version() == KeyVersion::V6,
        "SOP emitted a non-v6 certificate"
    );
    let sop_recipient = sop_cert
        .public_subkeys
        .iter()
        .find(|key| key.algorithm() == profile.encryption_key.to_alg())
        .context("SOP certificate lacks the profile's encryption subkey")?;

    for payload in [
        b"".as_slice(),
        b"OpenPGP conformance\r\n\0\x80\xff",
        &[0xa5; 8193],
    ] {
        let rpgp_signature = DetachedSignature::sign_binary_data(
            &mut rng,
            &rpgp_secret.primary_key,
            &Password::empty(),
            profile.signature_hash,
            payload,
        )?;
        fs::write(work.path().join("rpgp.sig"), rpgp_signature.to_bytes()?)?;
        let verified = run(&["verify", "rpgp.sig", "rpgp.cert"], payload)?;
        let certificate_fingerprint = rpgp_cert.fingerprint().to_string();
        ensure!(
            String::from_utf8(verified)?.lines().any(|line| line
                .split_whitespace()
                .nth(2)
                .is_some_and(
                    |fingerprint| fingerprint.eq_ignore_ascii_case(&certificate_fingerprint)
                )),
            "SOP did not report verification by the rPGP certificate"
        );

        let sop_signature = run(&["sign", "--no-armor", "sop.key"], payload)?;
        let sop_signature = DetachedSignature::from_bytes(sop_signature.as_slice())?;
        ensure!(
            sop_signature
                .signature
                .config()
                .map(|config| config.pub_alg)
                == Some(profile.signing_key.to_alg()),
            "SOP used a different signature algorithm from the requested profile"
        );
        ensure!(
            sop_signature.verify(&sop_cert.primary_key, payload).is_ok()
                || sop_cert
                    .public_subkeys
                    .iter()
                    .any(|key| sop_signature.verify(key, payload).is_ok()),
            "rPGP did not verify the SOP signature"
        );

        let mut encrypted = MessageBuilder::from_bytes("", payload.to_vec()).seipd_v2(
            &mut rng,
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            ChunkSize::default(),
        );
        encrypted.encrypt_to_key(&mut rng, sop_recipient)?;
        let ciphertext = encrypted.to_vec(&mut rng)?;
        ensure!(
            run(&["decrypt", "sop.key"], &ciphertext)? == payload,
            "SOP decrypted payload differs from the rPGP input"
        );

        let sop_ciphertext = run(
            &["encrypt", "--no-armor", "--profile", "rfc9580", "rpgp.cert"],
            payload,
        )?;
        let message = Message::from_bytes(sop_ciphertext.as_slice())?;
        let Message::Encrypted {
            esk,
            edata: Edata::SymEncryptedProtectedData { reader },
            ..
        } = &message
        else {
            bail!("SOP did not emit protected OpenPGP ciphertext");
        };
        ensure!(
            matches!(
                reader.config(),
                ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 { .. })
            ),
            "SOP did not use SEIPDv2"
        );
        ensure!(
            matches!(esk.as_slice(), [Esk::PublicKeyEncryptedSessionKey(key)] if key.algorithm().ok() == Some(profile.encryption_key.to_alg())),
            "SOP used a different encryption algorithm from the requested profile"
        );
        let mut plaintext = message.decrypt(&Password::empty(), &rpgp_secret)?;
        ensure!(
            plaintext.as_data_vec()? == payload,
            "rPGP decrypted payload differs from the SOP input"
        );
    }
    Ok(())
}

fn run(executable: &Path, directory: &Path, args: &[&str], data: &[u8]) -> Result<Vec<u8>> {
    let mut input = tempfile().context("create disposable SOP input file")?;
    input.write_all(data)?;
    input.rewind()?;
    let output = Command::new(executable)
        .current_dir(directory)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::from(input))
        .output()
        .with_context(|| format!("run {} {}", executable.display(), args.join(" ")))?;
    ensure!(
        output.status.success(),
        "{} {} failed ({}): {}",
        executable.display(),
        args.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}
