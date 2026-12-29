//! Character edit distance for identity review. No names, embeddings or
//! provider aliases participate in address matching.
use crate::{backend::Contacts, BackendError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AddressComparison {
    pub address: String,
    pub edits: usize,
    pub alignment: Vec<AddressComparisonColumn>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AddressComparisonColumn {
    pub entered: Option<char>,
    pub existing: Option<char>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SimilarAddresses {
    pub entered: String,
    pub contacts: Vec<AddressComparison>,
    pub blue: Vec<AddressComparison>,
}

// Two rows and a narrow diagonal band bound work for the warning threshold.
// Characters, rather than UTF-8 bytes, are the edit units.
fn distance(a: &[char], b: &[char], limit: usize) -> Option<usize> {
    if a.len().abs_diff(b.len()) > limit {
        return None;
    }
    let prefix = a.iter().zip(b).take_while(|(a, b)| a == b).count();
    let (a, b) = (&a[prefix..], &b[prefix..]);
    let suffix = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let (a, b) = (&a[..a.len() - suffix], &b[..b.len() - suffix]);
    if a.is_empty() {
        return (b.len() <= limit).then_some(b.len());
    }
    if b.is_empty() {
        return (a.len() <= limit).then_some(a.len());
    }
    let infinity = limit + 1;
    let mut previous = (0..=b.len()).map(|i| i.min(infinity)).collect::<Vec<_>>();
    let mut current = vec![infinity; b.len() + 1];
    for i in 1..=a.len() {
        current.fill(infinity);
        current[0] = i.min(infinity);
        let start = i.saturating_sub(limit).max(1);
        let end = (i + limit).min(b.len());
        for j in start..=end {
            current[j] = (previous[j] + 1)
                .min(current[j - 1] + 1)
                .min(previous[j - 1] + usize::from(a[i - 1] != b[j - 1]));
        }
        if current.iter().copied().min().unwrap_or(infinity) > limit {
            return None;
        }
        std::mem::swap(&mut current, &mut previous);
    }
    (previous[b.len()] <= limit).then_some(previous[b.len()])
}

fn alignment(a: &str, b: &str) -> Vec<AddressComparisonColumn> {
    let a = a.chars().collect::<Vec<_>>();
    let b = b.chars().collect::<Vec<_>>();
    let width = b.len() + 1;
    let mut cells = vec![0; (a.len() + 1) * width];
    for i in 0..=a.len() {
        cells[i * width] = i;
    }
    for j in 0..=b.len() {
        cells[j] = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            cells[i * width + j] = (cells[(i - 1) * width + j] + 1)
                .min(cells[i * width + j - 1] + 1)
                .min(cells[(i - 1) * width + j - 1] + usize::from(a[i - 1] != b[j - 1]));
        }
    }
    let (mut i, mut j) = (a.len(), b.len());
    let mut out = Vec::new();
    while i > 0 || j > 0 {
        let value = cells[i * width + j];
        let (entered, existing) = if i > 0
            && j > 0
            && value == cells[(i - 1) * width + j - 1] + usize::from(a[i - 1] != b[j - 1])
        {
            i -= 1;
            j -= 1;
            (Some(a[i]), Some(b[j]))
        } else if i > 0 && value == cells[(i - 1) * width + j] + 1 {
            i -= 1;
            (Some(a[i]), None)
        } else {
            j -= 1;
            (None, Some(b[j]))
        };
        out.push(AddressComparisonColumn { entered, existing });
    }
    out.reverse();
    out
}

#[derive(Default)]
pub(crate) struct AddressIndex {
    by_length: BTreeMap<usize, Vec<(String, Vec<char>)>>,
}

impl AddressIndex {
    pub(crate) fn new(addresses: impl IntoIterator<Item = String>) -> Self {
        let mut index = Self::default();
        for address in addresses.into_iter().collect::<BTreeSet<_>>() {
            let chars = address.chars().collect::<Vec<_>>();
            index
                .by_length
                .entry(chars.len())
                .or_default()
                .push((address, chars));
        }
        index
    }

    pub(crate) fn nearest(&self, entered: &str, maximum: usize) -> Vec<(usize, String)> {
        let chars = entered.chars().collect::<Vec<_>>();
        let mut lengths = self.by_length.keys().copied().collect::<Vec<_>>();
        lengths.sort_by_key(|len| (len.abs_diff(chars.len()), *len));
        let mut best = Vec::<(usize, String)>::new();
        let mut threshold = maximum;
        for len in lengths {
            if len.abs_diff(chars.len()) > threshold {
                continue;
            }
            for (address, other) in &self.by_length[&len] {
                if address == entered {
                    continue;
                }
                if let Some(edits) = distance(&chars, other, threshold) {
                    best.push((edits, address.clone()));
                    best.sort();
                    best.truncate(5);
                    if best.len() == 5 {
                        threshold = threshold.min(best[4].0);
                    }
                }
            }
        }
        best
    }

    pub(crate) fn contains(&self, address: &str) -> bool {
        self.by_length
            .get(&address.chars().count())
            .is_some_and(|entries| {
                entries
                    .binary_search_by(|(value, _)| value.as_str().cmp(address))
                    .is_ok()
            })
    }

    fn comparisons(&self, entered: &str) -> Vec<AddressComparison> {
        self.nearest(entered, 320)
            .into_iter()
            .map(|(edits, address)| {
                let alignment = alignment(entered, &address);
                AddressComparison {
                    address,
                    edits,
                    alignment,
                }
            })
            .collect()
    }
}

impl Contacts {
    /// Review only published, active Blue inbox senders. Distinct identities
    /// are enumerated through the sender index and membership uses EXISTS,
    /// so repeated messages from a sender do not repeat edit-distance work.
    pub async fn similar_addresses(&self, address: String) -> Result<SimilarAddresses> {
        let entered = crate::identity::normalize_address(&address)?;
        let workflow = crate::thread::workflow_predicate(crate::WorkflowView::ColdReview);
        let published = crate::backend::PUBLISHED_MAIL_PREDICATE;
        let db = self.0.inner.connection.lock().await;
        let mut rows = db
            .query(
                "SELECT address FROM contact_addresses ORDER BY address COLLATE BINARY",
                (),
            )
            .await?;
        let mut contacts = Vec::new();
        while let Some(row) = rows.next().await? {
            contacts.push(row.get::<String>(0)?);
        }
        drop(rows);
        let mut rows = db.query(format!(
            "SELECT sender.from_identity FROM
             (SELECT DISTINCT from_identity FROM messages WHERE from_identity IS NOT NULL) sender
             WHERE NOT EXISTS (SELECT 1 FROM contact_addresses ca WHERE ca.address = sender.from_identity COLLATE BINARY)
             AND EXISTS (SELECT 1 FROM messages m WHERE m.from_identity = sender.from_identity COLLATE BINARY
                AND {workflow} AND {published})"), ()).await?;
        let mut blue = Vec::new();
        while let Some(row) = rows.next().await? {
            blue.push(row.get::<String>(0)?);
        }
        drop(rows);
        drop(db);
        tokio::task::spawn_blocking(move || SimilarAddresses {
            contacts: AddressIndex::new(contacts).comparisons(&entered),
            blue: AddressIndex::new(blue).comparisons(&entered),
            entered,
        })
        .await
        .map_err(|e| BackendError::InvalidInput(format!("Address comparison failed: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_distances_match_full_alignment_for_short_unicode_strings() {
        let mut state = 1u64;
        let mut next = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            state
        };
        for _ in 0..2000 {
            let a = (0..next() % 9)
                .map(|_| ['a', 'I', 'l', 'а'][(next() % 4) as usize])
                .collect::<String>();
            let b = (0..next() % 9)
                .map(|_| ['a', 'I', 'l', 'а'][(next() % 4) as usize])
                .collect::<String>();
            let exact = alignment(&a, &b)
                .iter()
                .filter(|c| c.entered != c.existing)
                .count();
            for maximum in 0..=3 {
                assert_eq!(
                    distance(
                        &a.chars().collect::<Vec<_>>(),
                        &b.chars().collect::<Vec<_>>(),
                        maximum
                    ),
                    (exact <= maximum).then_some(exact),
                    "{a:?} / {b:?}"
                );
            }
        }
    }

    #[test]
    #[ignore = "manual address-comparison throughput measurement"]
    fn compare_large_directory() {
        let index = AddressIndex::new((0..100_000).map(|n| format!("person{n:06}@example.test")));
        let start = std::time::Instant::now();
        let near = index.nearest("person000001@example.test", 2);
        let near_elapsed = start.elapsed();
        let start = std::time::Instant::now();
        let nearest = index.comparisons("person000001@example.test");
        println!(
            "100000 addresses, near {:?}, top five {:?}",
            near_elapsed,
            start.elapsed()
        );
        assert_eq!(near.len(), 5);
        assert_eq!(nearest.len(), 5);
    }
    #[test]
    fn edits_and_alignment_preserve_case_unicode_and_gaps() {
        for (a, b, expected) in [
            ("I", "l", 1),
            ("a", "а", 1),
            ("ab", "ba", 2),
            ("abc", "ac", 1),
            ("", "xy", 2),
        ] {
            let ac = a.chars().collect::<Vec<_>>();
            let bc = b.chars().collect::<Vec<_>>();
            assert_eq!(distance(&ac, &bc, expected), Some(expected));
            assert_eq!(distance(&ac, &bc, expected - 1), None);
            let columns = alignment(a, b);
            assert_eq!(
                columns.iter().filter_map(|c| c.entered).collect::<String>(),
                a
            );
            assert_eq!(
                columns
                    .iter()
                    .filter_map(|c| c.existing)
                    .collect::<String>(),
                b
            );
            assert_eq!(
                columns.iter().filter(|c| c.entered != c.existing).count(),
                expected
            );
        }
    }
    #[test]
    fn ranking_is_deterministic_and_returns_five_distinct_alternatives() {
        let values = [
            "me@abc.test",
            "me@abd.test",
            "me@ab.test",
            "me@abcd.test",
            "Me@abc.test",
            "other@abc.test",
            "me@abc.test",
        ];
        let index = AddressIndex::new(values.map(str::to_owned));
        let best = index.comparisons("me@abc.test");
        assert_eq!(best.len(), 5);
        assert!(best.iter().all(|c| c.address != "me@abc.test"));
        assert!(best
            .windows(2)
            .all(|pair| (pair[0].edits, &pair[0].address) <= (pair[1].edits, &pair[1].address)));
        assert_eq!(index.nearest("me@abc.test", 2).len(), 4);
    }
}
