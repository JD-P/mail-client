use crate::{Attachment, FindingTargetKind, HeuristicFinding, InboxClass, Message};

/// Shared preference used by every first-party client. Executable attachment
/// export is deliberately opt-in and defaults to disabled when this key is
/// absent.
pub const ALLOW_EXECUTABLE_ATTACHMENTS_PREFERENCE: &str = "security.allow_executable_attachments";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachmentExportBlock {
    SpamNeedsRescue,
    SenderNeedsTrust,
    DeceptiveUnicodeFilename,
    DeceptivePlatformFilename,
    DeceptiveDoubleExtension,
    ExecutableArchive,
    Executable,
}

impl AttachmentExportBlock {
    pub const fn message(self) -> &'static str {
        match self {
            Self::SpamNeedsRescue => {
                "Rescue this message before exporting attachments. After rescue, trust the conversation once or add the sender to Contacts."
            }
            Self::SenderNeedsTrust => {
                "Use Trust Once or add this sender to Contacts to export attachments."
            }
            Self::DeceptiveUnicodeFilename => {
                "This attachment's filename contains invisible or direction-changing characters and is blocked from export."
            }
            Self::DeceptivePlatformFilename => {
                "This attachment's filename changes meaning on another operating system and is blocked from export."
            }
            Self::DeceptiveDoubleExtension => {
                "This attachment uses a deceptive double extension and is blocked from export."
            }
            Self::ExecutableArchive => {
                "This archive contains an executable file and is blocked from export."
            }
            Self::Executable => "This executable attachment is blocked from export.",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UninspectableArchiveWarning {
    pub encrypted: bool,
    pub reason: Option<String>,
}

impl UninspectableArchiveWarning {
    pub const fn headline(&self) -> &'static str {
        if self.encrypted {
            "This encrypted archive could not be inspected"
        } else {
            "This archive could not be completely inspected"
        }
    }

    pub const fn explanation(&self) -> &'static str {
        if self.encrypted {
            "Encrypted ZIP files are a common way to get malicious programs past mail filters. Parr Mail cannot tell what this archive contains. Export it only if you expected it and trust the sender."
        } else {
            "Parr Mail could not establish that this archive is free of executable content. Export it only if you expected it and trust the sender."
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AttachmentExportDecision {
    Allow,
    Confirm(UninspectableArchiveWarning),
    Block(AttachmentExportBlock),
}

/// Returns the first-party export decision for an attachment. Declared
/// MIME is never allowed to weaken filename, magic, or archive evidence.
pub fn attachment_export_decision(
    message: &Message,
    attachment: &Attachment,
    actionable_once: bool,
    allow_executable_attachments: bool,
) -> AttachmentExportDecision {
    attachment_export_decision_for(
        message.summary.inbox_class,
        &message.findings,
        attachment,
        actionable_once,
        allow_executable_attachments,
    )
}

pub fn attachment_export_decision_for(
    inbox_class: InboxClass,
    findings: &[HeuristicFinding],
    attachment: &Attachment,
    actionable_once: bool,
    allow_executable_attachments: bool,
) -> AttachmentExportDecision {
    match inbox_class {
        InboxClass::Spam => {
            return AttachmentExportDecision::Block(AttachmentExportBlock::SpamNeedsRescue);
        }
        InboxClass::Cold if !actionable_once => {
            return AttachmentExportDecision::Block(AttachmentExportBlock::SenderNeedsTrust);
        }
        _ => {}
    }

    let name = attachment.name.as_deref().unwrap_or_default();
    if has_finding(findings, attachment, "bidi_filename") || has_invisible_or_bidi(name) {
        return AttachmentExportDecision::Block(AttachmentExportBlock::DeceptiveUnicodeFilename);
    }
    if has_finding(findings, attachment, "platform_deceptive_filename")
        || platform_deceptive_name(name)
    {
        return AttachmentExportDecision::Block(AttachmentExportBlock::DeceptivePlatformFilename);
    }
    if has_finding(findings, attachment, "double_extension") || double_extension(name) {
        return AttachmentExportDecision::Block(AttachmentExportBlock::DeceptiveDoubleExtension);
    }
    if has_finding(findings, attachment, "executable_in_archive") {
        return AttachmentExportDecision::Block(AttachmentExportBlock::ExecutableArchive);
    }
    if !allow_executable_attachments
        && (has_finding(findings, attachment, "executable_attachment")
            || attachment_is_executable(attachment))
    {
        return AttachmentExportDecision::Block(AttachmentExportBlock::Executable);
    }
    if let Some(finding) = finding(findings, attachment, "uninspectable_archive") {
        let reason = finding
            .evidence
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let encrypted = finding
            .evidence
            .get("state")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|state| state.eq_ignore_ascii_case("encrypted"))
            || reason
                .as_deref()
                .is_some_and(|reason| reason.to_ascii_lowercase().contains("encrypted"));
        return AttachmentExportDecision::Confirm(UninspectableArchiveWarning {
            encrypted,
            reason,
        });
    }
    AttachmentExportDecision::Allow
}

fn finding<'a>(
    findings: &'a [HeuristicFinding],
    attachment: &Attachment,
    code: &str,
) -> Option<&'a HeuristicFinding> {
    findings.iter().find(|finding| {
        finding.target_kind == FindingTargetKind::Attachment
            && finding.target_id.as_deref() == Some(attachment.id.as_str())
            && finding.code == code
    })
}

fn has_finding(findings: &[HeuristicFinding], attachment: &Attachment, code: &str) -> bool {
    finding(findings, attachment, code).is_some()
}

pub(crate) fn attachment_is_executable(attachment: &Attachment) -> bool {
    attachment
        .detected_media_type
        .iter()
        .chain(attachment.declared_media_type.iter())
        .any(|media_type| executable_media_type(media_type))
        || executable_name(attachment.name.as_deref().unwrap_or_default())
}

pub(crate) fn executable_media_type(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "application/x-dosexec"
            | "application/x-executable"
            | "application/vnd.microsoft.portable-executable"
            | "application/x-msdownload"
            | "application/x-mach-binary"
            | "application/x-msdos-program"
            | "application/x-ms-shortcut"
            | "application/x-msi"
            | "application/x-bat"
            | "application/x-sh"
            | "application/x-shellscript"
            | "text/x-shellscript"
            | "application/java-archive"
            | "application/x-java-archive"
            | "application/x-apple-diskimage"
            | "application/vnd.apple.installer+xml"
            | "application/x-desktop"
    )
}

pub(crate) fn executable_name(value: &str) -> bool {
    let extension = value
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase());
    extension.as_deref().is_some_and(|extension| {
        matches!(
            extension,
            "exe"
                | "com"
                | "scr"
                | "msi"
                | "msp"
                | "bat"
                | "cmd"
                | "ps1"
                | "vbs"
                | "vbe"
                | "js"
                | "jse"
                | "wsf"
                | "wsh"
                | "lnk"
                | "url"
                | "hta"
                | "chm"
                | "cpl"
                | "msc"
                | "reg"
                | "inf"
                | "pif"
                | "scf"
                | "sct"
                | "application"
                | "appref-ms"
                | "xbap"
                | "settingscontent-ms"
                | "gadget"
                | "jnlp"
                | "ws"
                | "wsc"
                | "shb"
                | "shs"
                | "job"
                | "mst"
                | "xnk"
                | "jar"
                | "apk"
                | "app"
                | "dmg"
                | "pkg"
                | "deb"
                | "rpm"
                | "desktop"
                | "sh"
                | "bash"
                | "zsh"
                | "fish"
                | "ksh"
                | "csh"
                | "command"
                | "tool"
                | "terminal"
                | "workflow"
                | "action"
                | "webloc"
                | "inetloc"
                | "fileloc"
                | "mpkg"
                | "scpt"
                | "scptd"
                | "applescript"
                | "prefpane"
                | "saver"
                | "plugin"
                | "appimage"
                | "run"
        )
    })
}

/// Names whose apparent suffix or path semantics change when materialized by
/// Win32/NTFS. These are blocked on every host: a message may be synced or an
/// export directory may be shared across operating systems later.
pub(crate) fn platform_deceptive_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .split(['/', '\\'])
            .any(platform_deceptive_component)
}

fn platform_deceptive_component(component: &str) -> bool {
    if component.is_empty() || component.contains(':') || component.ends_with(['.', ' ']) {
        return true;
    }
    let stem = component
        .split_once('.')
        .map_or(component, |(stem, _)| stem)
        .trim_end_matches(['.', ' '])
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|number| matches!(number, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"))
}

/// An archive member is active if the member itself is active, if a path
/// component creates a platform application bundle, or if its stored Unix
/// mode requests execution. Links are treated as active filesystem objects:
/// their eventual target is not established by ZIP directory metadata.
pub(crate) fn active_archive_entry(path: &str, executable_mode: bool, link: bool) -> bool {
    executable_mode
        || link
        || platform_deceptive_name(path)
        || path.split(['/', '\\']).any(executable_name)
}

pub(crate) fn double_extension(value: &str) -> bool {
    let name = value.rsplit(['/', '\\']).next().unwrap_or(value);
    if !executable_name(name) {
        return false;
    }
    let mut pieces = name.rsplitn(3, '.');
    let _last = pieces.next();
    let Some(previous) = pieces.next() else {
        return false;
    };
    let Some(_) = pieces.next() else {
        return false;
    };
    !previous.is_empty()
}

pub(crate) fn has_invisible_or_bidi(value: &str) -> bool {
    value.chars().any(|character| {
        matches!(
            character,
            '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FindingId, FindingPresentation, FindingSeverity, HeuristicId, HeuristicSourceKind,
        MessageId, MimeDecodeState,
    };

    fn attachment(name: &str, detected: Option<&str>) -> Attachment {
        Attachment {
            id: "attachment:0".into(),
            ordinal: 0,
            mime_part_id: 1,
            name: Some(name.into()),
            declared_media_type: Some("application/octet-stream".into()),
            detected_media_type: detected.map(str::to_owned),
            decoded_size: 32,
            inline: false,
            content_id: None,
            decode_state: MimeDecodeState::Complete,
        }
    }

    fn finding(code: &str, evidence: serde_json::Value) -> HeuristicFinding {
        HeuristicFinding {
            id: FindingId::new(),
            message_id: MessageId::new(),
            heuristic_id: HeuristicId::new(),
            heuristic_version: 1,
            code: code.into(),
            presentation: FindingPresentation::AttachmentInterstitial,
            severity: FindingSeverity::Danger,
            target_kind: FindingTargetKind::Attachment,
            target_id: Some("attachment:0".into()),
            text: None,
            evidence,
            source_kind: HeuristicSourceKind::BuiltIn,
            created_at: 0,
            dismissed_at: None,
        }
    }

    #[test]
    fn executable_types_and_names_share_one_boundary() {
        assert!(executable_media_type("application/x-mach-binary"));
        assert!(executable_name("invoice.pdf.desktop"));
        assert!(executable_name("shortcut.lnk"));
        assert!(double_extension("invoice.pdf.desktop"));
        assert!(!double_extension("installer.pkg"));
        assert!(executable_name("launch.hta"));
        assert!(executable_name("control.settingscontent-ms"));
        assert!(executable_name("open.command"));
        assert!(executable_name("shortcut.fileloc"));
        assert!(executable_media_type("application/x-apple-diskimage"));
        assert!(active_archive_entry(
            "Example.app/Contents/Resources/readme.txt",
            false,
            false
        ));
        assert!(active_archive_entry("bin/tool", true, false));
        assert!(active_archive_entry("doc/link", false, true));
    }

    #[test]
    fn windows_canonicalization_and_device_names_are_always_deceptive() {
        for name in [
            "program.exe.",
            "program.exe ",
            "program.exe::$DATA",
            "document.txt:payload.exe",
            "CON.txt",
            "nul.pdf",
            "LPT1.report",
            "folder/COM9.txt",
        ] {
            assert!(platform_deceptive_name(name), "{name}");
            let item = attachment(name, None);
            assert_eq!(
                attachment_export_decision_for(InboxClass::Warm, &[], &item, false, true),
                AttachmentExportDecision::Block(AttachmentExportBlock::DeceptivePlatformFilename),
                "{name}",
            );
        }
        for name in ["report.pdf", "com10.txt", "company.txt", "café.txt"] {
            assert!(!platform_deceptive_name(name), "{name}");
        }
        assert!(!platform_deceptive_name(""));
    }

    #[test]
    fn executable_setting_never_overrides_deception_or_executable_archives() {
        let direct = attachment("installer.pkg", None);
        assert_eq!(
            attachment_export_decision_for(InboxClass::Warm, &[], &direct, false, false),
            AttachmentExportDecision::Block(AttachmentExportBlock::Executable)
        );
        assert_eq!(
            attachment_export_decision_for(InboxClass::Warm, &[], &direct, false, true),
            AttachmentExportDecision::Allow
        );

        let mach_o = attachment("document.pdf", Some("application/x-mach-binary"));
        assert_eq!(
            attachment_export_decision_for(InboxClass::Warm, &[], &mach_o, false, false),
            AttachmentExportDecision::Block(AttachmentExportBlock::Executable)
        );

        let disguised = attachment("invoice.pdf.desktop", None);
        assert_eq!(
            attachment_export_decision_for(InboxClass::Warm, &[], &disguised, false, true),
            AttachmentExportDecision::Block(AttachmentExportBlock::DeceptiveDoubleExtension)
        );

        let archive = attachment("files.zip", Some("application/zip"));
        let mut executable_archive = finding("executable_in_archive", serde_json::json!({}));
        executable_archive.dismissed_at = Some(1);
        assert_eq!(
            attachment_export_decision_for(
                InboxClass::Warm,
                &[executable_archive],
                &archive,
                false,
                true,
            ),
            AttachmentExportDecision::Block(AttachmentExportBlock::ExecutableArchive)
        );
    }

    #[test]
    fn executable_setting_never_overrides_invisible_or_bidi_filenames() {
        let bidi = attachment("photo\u{202e}gpj.exe", None);
        assert_eq!(
            attachment_export_decision_for(InboxClass::Warm, &[], &bidi, false, true),
            AttachmentExportDecision::Block(AttachmentExportBlock::DeceptiveUnicodeFilename)
        );

        let invisible = attachment("quarterly\u{200b}-report.pdf", Some("application/pdf"));
        assert_eq!(
            attachment_export_decision_for(InboxClass::Warm, &[], &invisible, false, true),
            AttachmentExportDecision::Block(AttachmentExportBlock::DeceptiveUnicodeFilename)
        );
    }

    #[test]
    fn uninspectable_archives_require_confirmation_but_are_not_blocked() {
        let archive = attachment("encrypted.zip", Some("application/zip"));
        let mut warning = finding(
            "uninspectable_archive",
            serde_json::json!({
                "state": "encrypted",
                "reason": "encrypted archive entries cannot be inspected",
            }),
        );
        warning.dismissed_at = Some(1);
        let decision =
            attachment_export_decision_for(InboxClass::Warm, &[warning], &archive, false, false);
        assert!(matches!(
            decision,
            AttachmentExportDecision::Confirm(UninspectableArchiveWarning {
                encrypted: true,
                ..
            })
        ));
    }

    #[test]
    fn spam_requires_rescue_and_cold_requires_conversation_trust() {
        let document = attachment("report.pdf", Some("application/pdf"));
        assert_eq!(
            attachment_export_decision_for(InboxClass::Spam, &[], &document, false, false),
            AttachmentExportDecision::Block(AttachmentExportBlock::SpamNeedsRescue)
        );
        assert_eq!(
            attachment_export_decision_for(InboxClass::Cold, &[], &document, false, false),
            AttachmentExportDecision::Block(AttachmentExportBlock::SenderNeedsTrust)
        );
        assert_eq!(
            attachment_export_decision_for(InboxClass::Cold, &[], &document, true, false),
            AttachmentExportDecision::Allow
        );
    }
}
