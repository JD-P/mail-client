use super::{
    file_picker::Target, identities, initial_setup, message_move, waiting, App,
    StorageTransferKind, UiMessage,
};
use lizard_mail_backend::http_api::Access;

#[derive(Clone, Copy)]
enum Requires {
    Write,
    Admin,
    Host,
}

impl Requires {
    fn denial(self, access: Access, remote: bool) -> Option<&'static str> {
        match self {
            Self::Host if remote => Some("Use Parr Mail on the backend host for this action"),
            Self::Admin if access != Access::Admin => {
                Some("This action requires a backend admin device")
            }
            Self::Write if access == Access::ReadOnly => {
                Some("This device has read-only backend access")
            }
            _ => None,
        }
    }
}

impl App {
    pub(super) fn can_write(&self) -> bool {
        self.backend
            .as_ref()
            .is_some_and(|backend| !backend.is_read_only())
    }

    pub(super) fn action(&self, message: UiMessage) -> Option<UiMessage> {
        self.permission_denial(&message)
            .is_none()
            .then_some(message)
    }

    pub(super) fn permission_denial(&self, message: &UiMessage) -> Option<&'static str> {
        use UiMessage::*;
        let requires = match message {
            AccountNew
            | AccountToggleTransport
            | AccountEdit(_)
            | AccountSelectOAuth(_)
            | AccountSave
            | AccountDelete(_)
            | AccountConfirmDelete
            | AccountForceDelete
            | CalendarAccountNew
            | CalendarAccountEdit(_)
            | CalendarAccountSave
            | CalendarAccountDelete(_)
            | CalendarAccountDeleteConfirm => Requires::Admin,

            PickFile(Target::OwnKey(_) | Target::GnuPgHome(..))
            | FolderBindShortcut(..)
            | OpenPgpToggleSearch
            | OpenPgpRegister
            | OpenPgpSetDefault(..)
            | OpenPgpRemoveProvider(..)
            | OpenSecretKeyExport(..)
            | ConfirmSecretKeyExport
            | StorageQuotaChanged(..)
            | StorageRunRetention(_)
            | StorageAudit(_) => Requires::Host,
            StorageTransferRun
                if self.storage_transfer.kind != StorageTransferKind::RestoreProfile =>
            {
                Requires::Host
            }
            PickFile(Target::StorageSource(kind, _) | Target::StorageDestination(kind, _))
                if *kind != StorageTransferKind::RestoreProfile =>
            {
                Requires::Host
            }

            AccountSync(_)
            | SyncAllAccounts
            | InitialContacts(
                initial_setup::Message::Open
                | initial_setup::Message::Decide(..)
                | initial_setup::Message::Finish(_),
            )
            | TrashConfirm
            | BulkApply(_)
            | BulkRescue
            | ReviewBlueMessage(..)
            | LoadRemoteImages(_)
            | AnswerRemoteImagePrompt(_, Some(_))
            | Move(
                message_move::Event::Open(_)
                | message_move::Event::OpenBulk
                | message_move::Event::Confirm(_),
            )
            | TrashMessage(_)
            | ReportSpam(_)
            | RescueSpam(_)
            | ApplySpamRescue(_)
            | ToggleMessageTag(_)
            | CreateMessageTag
            | Waiting(waiting::Event::Open(_) | waiting::Event::Save | waiting::Event::ReturnNow)
            | UnpinThread(_)
            | DoneFromTab(_)
            | SetWork(..)
            | RouteThread(..)
            | StartCompose
            | ChooseComposeAccount(_)
            | Reply(..)
            | Forward(_)
            | ComposeIdentityChanged(_)
            | Identities(
                identities::Event::Add
                | identities::Event::Edit(_)
                | identities::Event::Save
                | identities::Event::Remove(_)
                | identities::Event::ConfirmRemove,
            )
            | ComposeAddAttachment
            | ComposeAttachmentPicked(..)
            | ComposeRemoveAttachment(_)
            | ComposeSave(_)
            | ComposeBack
            | ComposeSend
            | SetDraftSecurity(_)
            | ResumeDraft(_)
            | DeleteDraft(..)
            | RetrySubmission(_)
            | CancelSubmission(_)
            | FolderNewLocal
            | FolderNewRemote(_)
            | FolderEdit(_)
            | FolderSave
            | FolderDelete(_)
            | FolderDeleteConfirm
            | FolderToggleSubscription(_)
            | ContactNew
            | AddSenderContact(_)
            | EditReaderContact(_)
            | ContactEdit(_)
            | ContactSave
            | ContactDelete(_)
            | ContactDeleteConfirm
            | ContactKeyImport
            | PickFile(Target::ContactKey(_) | Target::Contacts { exporting: false })
            | ContactKeySetState(..)
            | ContactMerge(_)
            | ContactMergeInto(_)
            | ContactGroupToggle(_)
            | MetaContactNew(_)
            | MetaContactEdit(_)
            | MetaContactSave
            | MetaContactDelete(_)
            | MetaContactToggleMember(_)
            | AcceptMailingListSuggestion(_)
            | DismissMailingListSuggestion(_)
            | OpenReaderTask(_)
            | SaveTask(_)
            | CompleteTask(_)
            | EditTask(_)
            | TaskEditSave
            | DeleteTask(_)
            | SavedSearchNew
            | SavedSearchEdit(_)
            | SavedSearchSave
            | SavedSearchDelete(_)
            | TagNew(_)
            | TagEdit(_)
            | TagEditorSave
            | TagDelete(_)
            | FilterNew
            | FilterFromSearch
            | FilterSave
            | FilterReplay(_)
            | FilterUndo(..)
            | FilterDelete(_)
            | HeuristicNew
            | HeuristicSave
            | HeuristicReevaluate
            | HeuristicDelete(_)
            | CalendarDiscover(_)
            | CalendarSync(_)
            | CalendarEventNew(_)
            | CalendarEventFromMessage(_)
            | CalendarEventEdit(_)
            | CalendarEventSave
            | CalendarEventDelete(_)
            | CalendarEventDeleteConfirm
            | StorageCycleOffline(_)
            | StorageCycleRetention(_)
            | StorageToggleRetainStarred(_)
            | StorageSaveAccount(_) => Requires::Write,
            ContactTransferConfirm
                if self
                    .contact_transfer
                    .as_ref()
                    .is_some_and(|editor| !editor.exporting) =>
            {
                Requires::Write
            }

            _ => return None,
        };
        let Some(backend) = self.backend.as_ref() else {
            return Some("Open a profile before using this action");
        };
        requires.denial(backend.access(), backend.is_remote())
    }
}

#[cfg(test)]
mod tests {
    use super::{Access, App, Requires, UiMessage};
    use lizard_mail_backend::http_api::{HttpClient, MailClient, Token};

    #[test]
    fn remote_permissions_keep_host_actions_private() {
        for access in [Access::Admin, Access::ReadWrite, Access::ReadOnly] {
            assert!(Requires::Host.denial(access, true).is_some());
        }
        assert!(Requires::Host.denial(Access::Admin, false).is_none());
        assert!(Requires::Admin.denial(Access::Admin, true).is_none());
        assert!(Requires::Admin.denial(Access::ReadWrite, true).is_some());
        assert!(Requires::Write.denial(Access::ReadWrite, true).is_none());
        assert!(Requires::Write.denial(Access::ReadOnly, true).is_some());
    }

    #[tokio::test]
    async fn read_only_connection_can_browse_and_blocks_mutation_commands() {
        let profile = tempfile::tempdir().unwrap();
        let (mut app, _) = App::new(profile.path().to_owned());
        app.backend = Some(MailClient::Http(
            HttpClient::remote("https://backend.example.test/", Token::generate().unwrap())
                .unwrap(),
        ));
        assert!(app.action(UiMessage::OpenSent).is_some());
        assert!(app.action(UiMessage::OpenContacts).is_some());
        assert!(app.action(UiMessage::StartCompose).is_none());
        assert!(app.action(UiMessage::AccountNew).is_none());
        assert!(app.action(UiMessage::StorageAudit(false)).is_none());
        drop(crate::update(&mut app, UiMessage::StartCompose));
        assert_eq!(app.status, "This device has read-only backend access");
    }
}
