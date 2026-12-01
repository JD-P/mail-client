use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};
use uuid::Uuid;

macro_rules! id_type {
    ($name:ident) => {
        #[derive(
            Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            pub fn as_uuid(self) -> Uuid {
                self.0
            }

            pub fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = uuid::Error;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Ok(Self(Uuid::parse_str(value)?))
            }
        }
    };
}

id_type!(AccountId);
id_type!(AccountIdentityId);
id_type!(ContactId);
id_type!(MetaContactId);
id_type!(FolderId);
id_type!(FilterRuleId);
id_type!(HeuristicId);
id_type!(FindingId);
id_type!(MessageId);
id_type!(ThreadId);
id_type!(DraftId);
id_type!(DraftAttachmentId);
id_type!(SubmissionId);
id_type!(ImapMutationId);
id_type!(ImapMutationConflictId);
id_type!(SavedSearchId);
id_type!(TagId);
id_type!(SimilarityRuleId);
id_type!(CalendarAccountId);
id_type!(CalendarId);
id_type!(CalendarEventId);
id_type!(MailTaskId);
