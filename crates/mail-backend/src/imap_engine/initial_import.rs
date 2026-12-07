use super::{capability_names, ImapAccountEngine, ImapAccountSyncStatus};
use crate::{AccountId, BackendError, Result};
use chrono::{Months, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

const HISTORY_WINDOWS_PER_PUBLICATION: usize = 6;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum InitialImportStep {
    RecentHeaders { since: NaiveDate },
    RecentBodies,
    History { before: NaiveDate },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InitialImportProgress {
    pub step: Option<InitialImportStep>,
    pub history_before: Option<NaiveDate>,
    pub offer_contacts: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct InitialImportReport {
    pub headers: usize,
    pub bodies: usize,
    pub body_failures: usize,
    pub history_before: Option<NaiveDate>,
}

#[derive(Serialize, Deserialize)]
struct HistoryCheckpoint {
    start: NaiveDate,
    windows: usize,
    report: InitialImportReport,
}

impl ImapAccountEngine {
    pub(crate) async fn initial_import(
        &self,
        account_id: AccountId,
        step: InitialImportStep,
    ) -> Result<InitialImportReport> {
        self.store_account_state(
            account_id,
            ImapAccountSyncStatus::Connecting,
            None,
            None,
            Some(Utc::now().timestamp()),
            false,
        )
        .await?;
        let result = self.initial_import_inner(account_id, step).await;
        match &result {
            Ok(_) => {
                self.store_account_state(
                    account_id,
                    ImapAccountSyncStatus::Idle,
                    None,
                    None,
                    None,
                    !matches!(step, InitialImportStep::RecentHeaders { .. }),
                )
                .await?
            }
            Err(error) => {
                self.store_account_state(
                    account_id,
                    ImapAccountSyncStatus::Error,
                    None,
                    Some(&error.to_string()),
                    None,
                    false,
                )
                .await?
            }
        }
        result
    }

    async fn initial_import_inner(
        &self,
        account_id: AccountId,
        step: InitialImportStep,
    ) -> Result<InitialImportReport> {
        let key = format!("imap.import.history.{account_id}");
        let preferences = self.backend.preferences();
        let mut checkpoint = match step {
            InitialImportStep::History { before } => Some(
                preferences
                    .get::<HistoryCheckpoint>(&key)
                    .await?
                    .filter(|checkpoint| checkpoint.start == before)
                    .unwrap_or(HistoryCheckpoint {
                        start: before,
                        windows: 0,
                        report: InitialImportReport::default(),
                    }),
            ),
            _ => None,
        };
        if let Some(checkpoint) = &checkpoint {
            if checkpoint.windows >= HISTORY_WINDOWS_PER_PUBLICATION
                || (checkpoint.windows > 0 && checkpoint.report.history_before.is_none())
            {
                return Ok(checkpoint.report.clone());
            }
        }
        let account = self.load_imap_account(account_id).await?;
        self.store_account_state(
            account_id,
            ImapAccountSyncStatus::Authenticating,
            None,
            None,
            None,
            false,
        )
        .await?;
        let (mut session, capabilities) = self.connect_and_authenticate(&account).await?;
        let object_id_kind = crate::imap::ImapObjectIdKind::from_capabilities(&capabilities);
        let names = capability_names(&capabilities);
        self.store_account_state(
            account_id,
            ImapAccountSyncStatus::Discovering,
            Some(&names),
            None,
            None,
            false,
        )
        .await?;
        let mailboxes = self.discover_mailboxes(&mut session, account_id).await?;
        if !matches!(step, InitialImportStep::RecentHeaders { .. }) {
            crate::portable_state::materialize_projections(
                &self.backend,
                account_id,
                self.config.mutation_batch_size,
            )
            .await?;
            self.process_mutations(&mut session, account_id, &capabilities)
                .await?;
        }
        let mut report = checkpoint
            .as_ref()
            .map(|checkpoint| checkpoint.report.clone())
            .unwrap_or_default();
        let window_count = checkpoint.as_ref().map_or(1, |checkpoint| {
            HISTORY_WINDOWS_PER_PUBLICATION - checkpoint.windows
        });
        let mut before = checkpoint
            .as_ref()
            .map(|checkpoint| report.history_before.unwrap_or(checkpoint.start));
        for _ in 0..window_count {
            let since = match step {
                InitialImportStep::RecentHeaders { since } => Some(since),
                InitialImportStep::RecentBodies => None,
                InitialImportStep::History { .. } => Some(
                    before
                        .and_then(|date| date.checked_sub_months(Months::new(1)))
                        .ok_or_else(|| {
                            BackendError::InvalidInput("invalid IMAP history window".into())
                        })?,
                ),
            };
            let mut more = false;
            if let Some(since) = since {
                self.store_account_state(
                    account_id,
                    ImapAccountSyncStatus::Synchronizing,
                    None,
                    None,
                    None,
                    false,
                )
                .await?;
                for mailbox in mailboxes.iter().filter(|mailbox| mailbox.selectable) {
                    let (pulled, older) = timeout(
                        self.config.folder_sync_timeout,
                        self.backend.sync().pull_imap_folder_range(
                            &mut session,
                            account_id,
                            mailbox.folder_id,
                            Some((since, before)),
                            object_id_kind,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        BackendError::Imap("initial header download timed out".into())
                    })??;
                    report.headers += pulled.message_ids.len();
                    more |= older;
                }
                // The GUI reads this checkpoint directly from the profile and
                // can refresh suggestions before the group is published.
                self.backend
                    .preferences()
                    .set(&format!("imap.import.headers.{account_id}"), &since)
                    .await?;
                report.history_before = more.then_some(since);
                before = Some(since);
            }
            if !matches!(step, InitialImportStep::RecentHeaders { .. }) {
                let (bodies, failures) = self
                    .hydrate_offline_bodies(&mut session, account_id, true)
                    .await?;
                report.bodies += bodies;
                report.body_failures += failures;
            }
            if let Some(checkpoint) = &mut checkpoint {
                checkpoint.windows += 1;
                checkpoint.report = report.clone();
                preferences.set(&key, checkpoint).await?;
            }
            if !more {
                break;
            }
        }
        let _ = timeout(self.config.command_timeout, session.logout()).await;
        Ok(report)
    }
}
