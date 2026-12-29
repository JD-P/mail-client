// Shared operation signatures, transport permissions, and dispatch for both clients.
mail_operations! {
    accounts Accounts {
        Admin add(account: NewAccount) -> Account;
        Read list() -> Vec<Account>;
        Read get(id: AccountId) -> Account;
        Read removal_impact(id: AccountId) -> AccountRemovalImpact;
        Admin update(id: AccountId, account: NewAccount) -> Account;
        Admin remove(id: AccountId) -> ();
        Admin remove_with_unsent(id: AccountId) -> ();
        Admin set_trusted_authserv_ids(id: AccountId, values: Vec<String>) -> Account;
        Local finish_oauth_mail(attempt: uuid::Uuid, setup: OAuthAccountSetup) -> OAuthConnectedAccount;
    }
    credentials CredentialClient {
        Local begin_oauth_mail(config: OAuthMailConfig, previous_reference: Option<String>) -> OAuthAuthorization;
        Local cancel_oauth_mail(attempt: uuid::Uuid) -> ();
        Local oauth_mail_status(reference: &str => String) -> Option<OAuthAccountStatus>;
    }
    jmap JmapClient {
        Read can_submit(id: AccountId) -> bool;
        Read owns_message(id: MessageId) -> bool;
        Read mailbox_states(id: AccountId) -> Vec<ImapMailboxSyncState>;
        Read state(id: AccountId) -> ImapAccountSyncState;
        Write sync_once(id: AccountId) -> JmapSyncReport;
        Write fetch_message_content(message_id: MessageId) -> MessageContentStatus;
        Write create_mailbox(id: AccountId, name: String) -> Folder;
        Write rename_mailbox(id: AccountId, folder: FolderId, name: String) -> Folder;
        Write set_mailbox_subscription(id: AccountId, folder: FolderId, subscribed: bool) -> ();
        Write delete_mailbox(id: AccountId, folder: FolderId) -> ();
    }
    folders Folders {
        Write add(folder: NewFolder) -> Folder;
        Read list(account_id: Option<AccountId>) -> Vec<Folder>;
        Read get(id: FolderId) -> Folder;
        Read deletion_impact(id: FolderId) -> FolderDeletionImpact;
        Write update(id: FolderId, folder: NewFolder) -> Folder;
        Write remove(id: FolderId) -> ();
        Write remove_with_disposition(id: FolderId, disposition: FolderDeleteDisposition) -> ();
        Read shortcuts() -> Vec<FolderShortcut>;
        Local bind_shortcut(digit: u8, folder_id: FolderId) -> FolderShortcut;
    }
    carddav CardDavClient {
        Read directory() -> CardDavDirectory;
        Admin remove_account(id: CardDavId) -> ();
        Admin set_mode(book: CardDavId, mode: CardDavMode) -> ();
        Write review(card: CardDavId, address: String, approve: bool) -> ();
        Write sync(id: CardDavId) -> ();
        Write change(id: CardDavId, change: CardDavChange) -> ();
    }
    contacts Contacts {
        Read similar_addresses(address: String) -> SimilarAddresses;
        Write add(contact: NewContact) -> Contact;
        Write add_with_relationship(contact: NewContact, relationship: crate::NewContactRelationship) -> Contact;
        Read list() -> Vec<Contact>;
        Read get(id: ContactId) -> Contact;
        Read relationship(id: ContactId) -> crate::ContactRelationship;
        Read relationships() -> Vec<crate::ContactRelationship>;
        Write set_relationship(id: ContactId, relationship: crate::ContactRelationship) -> crate::ContactRelationship;
        Write update(id: ContactId, contact: NewContact) -> Contact;
        Read address_history(id: ContactId) -> Vec<crate::ContactAddressHistoryEntry>;
        Write merge(target_id: ContactId, source_id: ContactId) -> Contact;
        Write import_vcards(bytes: &[u8] => Vec<u8>, source_label: Option<String>) -> crate::ContactImportResult;
        Read export_vcards() -> Vec<u8>;
        Write remove(id: ContactId) -> ();
    }
    meta_contacts MetaContacts {
        Write add(value: NewMetaContact) -> MetaContact;
        Write update(id: MetaContactId, value: NewMetaContact) -> MetaContact;
        Read get(id: MetaContactId) -> MetaContact;
        Read list() -> Vec<MetaContact>;
        Write remove(id: MetaContactId) -> ();
        Read mailing_list_suggestions(minimum_known_senders: usize, limit: usize) -> Vec<MailingListSuggestion>;
        Write dismiss_mailing_list_suggestion(list_id: &str => String) -> ();
    }
    messages Messages {
        Local ingest(request: IngestMessage) -> MessageId;
        Local ingest_batch(requests: Vec<IngestMessage>) -> Vec<MessageId>;
        Read get(id: MessageId) -> Message;
        Read raw(id: MessageId) -> Vec<u8>;
        Read list(filter: MessageFilter) -> Page<MessageSummary>;
        Read list_sent(page_size: usize, cursor: Option<String>) -> Page<MessageSummary>;
        Read eligible_desktop_notifications(messages: Vec<MessageId>, since: i64) -> Vec<MessageId>;
        Read spam_retention_candidates(cutoff: i64) -> Vec<MessageId>;
        Read workflow_for_message(id: MessageId) -> Option<WorkflowView>;
        Read workflow_page_filtered(workflow: WorkflowView, page_size: usize, exclude_done: bool) -> (Page<MessageSummary>, u64);
        Read contact_message_groups(filter: ContactMessageGroupFilter) -> Vec<ContactMessageGroup>;
        Read address_message_groups(workflow: crate::WorkflowView) -> Vec<AddressMessageGroup>;
        Read meta_contact_message_groups(filter: MetaContactMessageGroupFilter) -> Vec<MetaContactMessageGroup>;
        Write classify(id: MessageId, classification: Option<UserClassification>) -> ();
        Write rescue_spam(ids: &[MessageId] => Vec<MessageId>) -> Vec<MessageId>;
        Write rescue_spam_from_domain(domain: &str => String) -> Vec<MessageId>;
        Write add_to_local_folder(id: MessageId, folder_id: FolderId) -> ();
        Write move_to_local_folder(id: MessageId, folder_id: FolderId) -> ();
        Write delete_local_only(id: MessageId) -> ();
    }
    threads Threads {
        Read get(id: ThreadId) -> Thread;
        Read get_latest(id: ThreadId) -> Thread;
        Read list(filter: ThreadFilter) -> Page<ThreadSummary>;
        Read work_state(id: ThreadId) -> ThreadWorkState;
        Write set_work_state(id: ThreadId, status: ThreadWorkStatus, snoozed_until: Option<i64>) -> ThreadWorkState;
        Write set_actionable_once(id: ThreadId, actionable: bool) -> ThreadWorkState;
        Write set_route_override(id: ThreadId, route: Option<WarmRoute>) -> ThreadWorkState;
        Read waiting_rule(id: ThreadId) -> Option<ThreadWaitRule>;
        Write set_waiting_rule(message: MessageId, rule: ThreadWaitRule) -> ();
        Write unpin(thread: ThreadId) -> ();
        Local finish_due_waits() -> usize;
    }
    mail_tasks MailTasks {
        Write upsert(task: NewMailTask) -> MailTask;
        Write set_status(id: MailTaskId, status: MailTaskStatus) -> MailTask;
        Read get(id: MailTaskId) -> MailTask;
        Read for_message(message_id: crate::MessageId) -> Option<MailTask>;
        Read list(status: Option<MailTaskStatus>, limit: usize) -> Vec<MailTask>;
        Write remove(id: MailTaskId) -> ();
    }
    search Search {
        Read search(request: SearchRequest) -> SearchPage;
        Read search_inbox(request: SearchRequest) -> SearchPage;
        Read search_spam(request: SearchRequest) -> SearchPage;
    }
    drafts Drafts {
        Write create(content: DraftContent) -> Draft;
        Write create_reply(account_id: AccountId, message_id: MessageId, audience: ReplyAudience) -> Draft;
        Write create_forward(account_id: AccountId, message_id: MessageId, limits: SendingLimits) -> Draft;
        Read get(id: DraftId) -> Draft;
        Read editing_reply(account_id: AccountId, parent_message_id: MessageId) -> Option<Draft>;
        Read list() -> Vec<Draft>;
        Write save(id: DraftId, expected_revision: u32, content: DraftContent) -> Draft;
        Write remove_attachment(id: DraftId, expected_revision: u32, attachment_id: DraftAttachmentId) -> Draft;
        Write delete(id: DraftId, expected_revision: u32) -> ();
    }
    outbox Outbox {
        Write enqueue(draft_id: DraftId, expected_revision: u32, limits: SendingLimits) -> Submission;
        Write enqueue_reviewed(draft_id: DraftId, expected_revision: u32, limits: SendingLimits, review: DraftSendReview) -> Submission;
        Write enqueue_with_openpgp_override(draft_id: DraftId, expected_revision: u32, limits: SendingLimits, allow_ineligible_signing_key: bool) -> Submission;
        Read get(id: SubmissionId) -> Submission;
        Read list() -> Vec<Submission>;
        Write cancel(id: SubmissionId) -> Submission;
        Write retry(id: SubmissionId) -> Submission;
    }
    sending Sending {
        Admin configure_smtp(account_id: AccountId, settings: SmtpSettings, credential_ref: String) -> SmtpAccount;
        Read smtp_account(account_id: AccountId) -> SmtpAccount;
        Admin remove_smtp(account_id: AccountId) -> ();
    }
    account_identities AccountIdentities {
        Write add(value: NewAccountIdentity) -> AccountIdentity;
        Read get(id: AccountIdentityId) -> AccountIdentity;
        Read list(account_id: AccountId) -> Vec<AccountIdentity>;
        Write update(id: AccountIdentityId, expected_revision: u32, value: NewAccountIdentity) -> AccountIdentity;
        Write remove(id: AccountIdentityId) -> ();
    }
    onboarding Onboarding {
        Read contact_suggestions(account_id: AccountId, since: i64, limit: usize) -> Vec<ContactSuggestion>;
        Write accept_contact(account_id: AccountId, suggested_address: &str => String, contact: NewContact, relationship: NewContactRelationship) -> Contact;
        Write dismiss_contact(account_id: AccountId, suggested_address: &str => String) -> ();
        Read state(account_id: AccountId) -> crate::OnboardingAccountState;
        Write complete(account_id: AccountId, skipped: bool) -> crate::OnboardingAccountState;
        Write reset(account_id: AccountId) -> ();
        Read review(account_id: AccountId) -> crate::OnboardingReview;
    }
    tags Tags {
        Write add(tag: NewUserTag) -> UserTag;
        Read get(id: TagId) -> UserTag;
        Read list(account_id: Option<AccountId>) -> Vec<UserTag>;
        Read for_message(message_id: MessageId) -> Vec<UserTag>;
        Write rename(id: TagId, name: String) -> UserTag;
        Write remove(id: TagId) -> ();
        Write set_for_message(message_id: MessageId, tag_id: TagId, present: bool) -> ();
    }
    similarity_rules SimilarityRules {
        Read preview(seed_message_id: MessageId, route: WarmRoute, cutoff_millis: u16, sample_limit: usize) -> SimilarityPreview;
        Write create_from_preview(preview: &SimilarityPreview => SimilarityPreview) -> SimilarityRuleApplication;
        Read list() -> Vec<SimilarityRule>;
        Write remove(id: SimilarityRuleId) -> ();
    }
    saved_searches SavedSearches {
        Write add(search: NewSavedSearch) -> SavedSearch;
        Write update(id: SavedSearchId, search: NewSavedSearch) -> SavedSearch;
        Read get(id: SavedSearchId) -> SavedSearch;
        Read list() -> Vec<SavedSearch>;
        Write remove(id: SavedSearchId) -> ();
        Read run(id: SavedSearchId, page_size: usize, cursor: Option<String>) -> SearchPage;
    }
    filter_rules FilterRules {
        Write add(rule: NewFilterRule) -> FilterRule;
        Write update(id: FilterRuleId, rule: NewFilterRule) -> FilterRule;
        Read get(id: FilterRuleId) -> FilterRule;
        Read list() -> Vec<FilterRule>;
        Write remove(id: FilterRuleId) -> ();
        Read preview(rule: &NewFilterRule => NewFilterRule) -> FilterRulePreview;
        Write replay(id: FilterRuleId) -> FilterRuleReplay;
        Write undo(rule_id: FilterRuleId, rule_revision: u32, message_id: MessageId) -> FilterRuleUndo;
        Read evaluations(message_id: MessageId) -> Vec<FilterRuleEvaluation>;
        Write reevaluate_stale(limit: usize) -> AutomationReevaluation;
        Read latest_active_application(rule_id: FilterRuleId) -> Option<FilterRuleApplication>;
    }
    heuristics Heuristics {
        Write add(heuristic: NewHeuristic) -> Heuristic;
        Write update(id: HeuristicId, heuristic: NewHeuristic) -> Heuristic;
        Read get(id: HeuristicId) -> Heuristic;
        Read list() -> Vec<Heuristic>;
        Write remove(id: HeuristicId) -> ();
        Read preview(heuristic: &NewHeuristic => NewHeuristic, sample_message_ids: &[MessageId] => Vec<MessageId>) -> HeuristicPreview;
        Write reevaluate_stale(limit: usize) -> AutomationReevaluation;
        Read evaluations(message_id: MessageId) -> Vec<HeuristicEvaluation>;
    }
    calendar_accounts CalendarAccounts {
        Admin add(account: NewCalendarAccount) -> CalendarAccount;
        Read list() -> Vec<CalendarAccount>;
        Read get(id: CalendarAccountId) -> CalendarAccount;
        Admin update(id: CalendarAccountId, account: NewCalendarAccount) -> CalendarAccount;
        Admin remove(id: CalendarAccountId) -> ();
    }
    calendars Calendars {
        Read list(account_id: Option<CalendarAccountId>) -> Vec<CalendarCollection>;
        Read get(id: CalendarId) -> CalendarCollection;
        Read list_events(filter: CalendarEventFilter) -> Page<CalendarEvent>;
        Read draft_from_message(message_id: MessageId) -> CalendarEventDraft;
    }
    openpgp OpenPgp {
        Read search_status() -> OpenPgpSearchStatus;
        Local set_encrypted_search(enabled: bool) -> OpenPgpSearchStatus;
        Write import_public_certificate(bytes: &[u8] => Vec<u8>, source: OpenPgpCertificateSource) -> OpenPgpCertificate;
        Read export_public_certificate(fingerprint: &str => String) -> Vec<u8>;
        Read certificates_for_address(address: &str => String) -> Vec<OpenPgpCertificate>;
        Write set_binding(address: &str => String, fingerprint: &str => String, state: OpenPgpBindingState, source: OpenPgpCertificateSource) -> OpenPgpCertificateBinding;
        Local generate_software_key_with_profile(account_id: AccountId, user_id: &str => String, profile: OpenPgpSigningProfile) -> OpenPgpSecretKeyProvider;
        Local register_gnupg_key(account_id: AccountId, fingerprint: &str => String, gnu_pg_home: Option<PathBuf>) -> OpenPgpSecretKeyProvider;
        Local register_yubikey(account_id: AccountId, fingerprint: &str => String, card_serial: &str => String, gnu_pg_home: Option<PathBuf>) -> OpenPgpSecretKeyProvider;
        Read providers(account_id: AccountId) -> Vec<OpenPgpSecretKeyProvider>;
        Local set_default_provider(account_id: AccountId, fingerprint: &str => String) -> OpenPgpSecretKeyProvider;
        Local remove_provider(account_id: AccountId, fingerprint: &str => String) -> ();
        Write set_draft_mode(draft_id: DraftId, mode: OpenPgpDraftMode) -> OpenPgpDraftSecurity;
        Read draft_security(draft_id: DraftId) -> OpenPgpDraftSecurity;
    }
    storage Storage {
        Read usage() -> StorageUsage;
        Read account_quota(account_id: AccountId) -> AccountStorageQuota;
        Local set_account_quota(account_id: AccountId, max_bytes: Option<u64>) -> AccountStorageQuota;
        Local audit(options: IntegrityAuditOptions) -> IntegrityAuditReport;
    }
    data_lifecycle DataLifecycle {
        Read body_policy(account_id: AccountId) -> AccountBodyPolicy;
        Write set_body_policy(policy: AccountBodyPolicy) -> AccountBodyPolicy;
        Local apply_retention(account_id: AccountId, limit: usize) -> BodyRetentionReport;
    }
    spam_classifier SpamClassifier {
        Read status() -> SpamClassifierStatus;
    }
    imap_mutations ImapMutations {
        Write set_read(message_id: MessageId, source_folder_id: FolderId, read: bool) -> ImapMutation;
        Write move_to(message_id: MessageId, source_folder_id: FolderId, destination_folder_id: FolderId) -> ImapMutation;
        Write trash(message_id: MessageId, source_folder_id: FolderId) -> ImapMutation;
        Write delete(message_id: MessageId, source_folder_id: FolderId) -> ImapMutation;
        Read get(id: ImapMutationId) -> ImapMutation;
        Read list(account_id: Option<AccountId>) -> Vec<ImapMutation>;
        Write cancel(id: ImapMutationId) -> ImapMutation;
    }
    mime Mime {
        Read structure(message_id: MessageId) -> MimeStructure;
        Local export_attachment(message_id: MessageId, attachment_id: &str => String, destination: &Path => PathBuf, maximum_bytes: u64) -> u64;
        Local inspect_archive(message_id: MessageId, attachment_id: &str => String, limits: ArchiveLimits) -> ArchiveInspection;
    }
}
