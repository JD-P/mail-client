use super::{small_button, App, OpenPgpEditorMode, Screen, StorageTransferKind, UiMessage, COLD};
use iced::{Element, Task};
use lizard_mail_backend::{AccountId, ContactId, MailExportFormat};
use rfd::AsyncFileDialog;
use std::path::PathBuf;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Target {
    ContactKey(ContactId),
    OwnKey(Option<AccountId>),
    GnuPgHome(OpenPgpEditorMode, Option<AccountId>),
    Contacts { exporting: bool },
    StorageSource(StorageTransferKind, MailExportFormat),
    StorageDestination(StorageTransferKind, MailExportFormat),
}

impl Target {
    fn is_current(&self, app: &App) -> bool {
        match self {
            Self::ContactKey(id) => {
                app.screen == Screen::ContactKeys
                    && app
                        .contact_keys
                        .as_ref()
                        .is_some_and(|keys| keys.contact_id == *id)
            }
            Self::OwnKey(account) => {
                app.screen == Screen::OpenPgpSettings
                    && app.key_export.is_none()
                    && app.openpgp_editor.mode == OpenPgpEditorMode::ImportSoftware
                    && app.openpgp_editor.account_id == *account
            }
            Self::GnuPgHome(mode, account) => {
                app.screen == Screen::OpenPgpSettings
                    && app.key_export.is_none()
                    && app.openpgp_editor.mode == *mode
                    && app.openpgp_editor.account_id == *account
            }
            Self::Contacts { exporting } => {
                app.screen == Screen::ContactTransfer
                    && app
                        .contact_transfer
                        .as_ref()
                        .is_some_and(|editor| editor.exporting == *exporting)
            }
            Self::StorageSource(kind, format) | Self::StorageDestination(kind, format) => {
                app.screen == Screen::Storage
                    && app.storage_transfer.kind == *kind
                    && app.storage_transfer.format == *format
            }
        }
    }
}

pub(super) fn browse(app: &App, target: Target) -> Element<'static, UiMessage> {
    small_button("Browse…", COLD, app.action(UiMessage::PickFile(target)))
}

pub(super) fn open(app: &App, target: Target) -> Task<UiMessage> {
    if !target.is_current(app) {
        return Task::none();
    }
    let selection = target.clone();
    Task::perform(
        async move {
            let dialog = AsyncFileDialog::new();
            let chosen = match selection {
                Target::ContactKey(_) => {
                    dialog
                        .set_title("Choose a public OpenPGP certificate")
                        .add_filter("OpenPGP", &["asc", "pgp", "gpg"])
                        .pick_file()
                        .await
                }
                Target::OwnKey(_) => {
                    dialog
                        .set_title("Choose an OpenPGP secret key")
                        .add_filter("OpenPGP", &["asc", "pgp", "gpg"])
                        .pick_file()
                        .await
                }
                Target::Contacts { exporting: true } => {
                    dialog
                        .set_title("Save contacts")
                        .set_file_name("lizard-contacts.vcf")
                        .save_file()
                        .await
                }
                Target::Contacts { exporting: false } => {
                    dialog
                        .set_title("Choose a vCard file")
                        .add_filter("vCard", &["vcf", "vcard"])
                        .pick_file()
                        .await
                }
                Target::GnuPgHome(..) => {
                    dialog.set_title("Choose a GnuPG home").pick_folder().await
                }
                Target::StorageSource(StorageTransferKind::ImportMail, MailExportFormat::Mbox) => {
                    dialog.set_title("Choose an Mbox file").pick_file().await
                }
                Target::StorageSource(..) => {
                    dialog
                        .set_title("Choose a source folder")
                        .pick_folder()
                        .await
                }
                Target::StorageDestination(kind, format) => {
                    let name = match (kind, format) {
                        (StorageTransferKind::ExportMail, MailExportFormat::Mbox) => {
                            "lizard-mail.mbox"
                        }
                        (StorageTransferKind::ExportMail, _) => "lizard-mail-export",
                        (StorageTransferKind::BackupProfile, _) => "lizard-mail-backup",
                        _ => "lizard-mail-restored",
                    };
                    dialog
                        .set_title("Choose a new destination")
                        .set_file_name(name)
                        .save_file()
                        .await
                }
            };
            chosen.map(|handle| handle.path().to_path_buf())
        },
        move |path| UiMessage::FilePicked(target.clone(), path),
    )
}

pub(super) fn apply(app: &mut App, target: Target, chosen: Option<PathBuf>) -> Task<UiMessage> {
    let Some(path) = chosen.filter(|_| target.is_current(app)) else {
        return Task::none();
    };
    let Ok(path) = path.into_os_string().into_string() else {
        app.status = "This path contains characters that cannot be displayed here".into();
        return Task::none();
    };
    match target {
        Target::ContactKey(_) => {
            if let Some(editor) = app.contact_keys.as_mut() {
                editor.import_path = path;
            }
        }
        Target::OwnKey(_) => app.openpgp_editor.key_path = path,
        Target::GnuPgHome(..) => app.openpgp_editor.gnu_pg_home = path,
        Target::Contacts { .. } => {
            if let Some(editor) = app.contact_transfer.as_mut() {
                editor.path = path;
            }
        }
        Target::StorageSource(..) => app.storage_transfer.source = path,
        Target::StorageDestination(..) => app.storage_transfer.destination = path,
    }
    Task::none()
}
