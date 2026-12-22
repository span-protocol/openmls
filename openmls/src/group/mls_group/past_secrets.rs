use std::collections::VecDeque;

#[cfg(not(target_arch = "wasm32"))]
use std::time::SystemTime;
#[cfg(target_arch = "wasm32")]
use web_time::SystemTime;

use crate::{
    credentials::CredentialWithKey,
    schedule::message_secrets::{CompactMessageSecrets, MessageSecrets},
};

use super::*;

impl EpochTree {
    #[cfg(all(test, feature = "sqlite-provider", feature = "libcrux-provider"))]
    pub(crate) fn timestamp(&self) -> Option<SystemTime> {
        self.message_secrets.timestamp()
    }
}

// Internal helper struct
#[derive(Deserialize)]
#[cfg_attr(any(test, feature = "test-utils"), derive(Clone, PartialEq))]
#[cfg_attr(feature = "crypto-debug", derive(Debug))]
pub(crate) struct EpochTree {
    epoch: u64,
    message_secrets: MessageSecrets,
    // The full member list, which earlier versions stored for every epoch. It
    // is empty for epochs added since, which use `former_members`.
    leaves: Vec<Member>,
}

/// Who held a leaf until its credential or signature key changed.
/// `None` means that the leaf was blank.
#[derive(Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "test-utils"), derive(Clone, PartialEq))]
#[cfg_attr(feature = "crypto-debug", derive(Debug))]
struct FormerMember {
    index: LeafNodeIndex,
    last_epoch: u64,
    member: Option<(Credential, Vec<u8>)>,
}

/// Can store message secrets for up to `max_epochs`. The trees are added with [`self::add()`] and can be queried
/// with [`Self::get_epoch()`].
#[cfg_attr(any(test, feature = "test-utils"), derive(Clone, PartialEq))]
#[cfg_attr(feature = "crypto-debug", derive(Debug))]
pub(crate) struct MessageSecretsStore {
    // Maximum size of the `past_epoch_trees` list.
    pub(crate) max_epochs: usize,
    // Past message secrets.
    // NOTE: these are in order of addition (latest at end). Restored on
    // deserialization, since `resize` used to persist them rotated.
    past_epoch_trees: VecDeque<EpochTree>,
    // The message secrets of the current epoch.
    message_secrets: MessageSecrets,
    // Changes to the member list since the oldest retained epoch, oldest first.
    // A leaf with no entry is the same as in the current tree.
    former_members: Vec<FormerMember>,
}

#[cfg(not(feature = "crypto-debug"))]
impl core::fmt::Debug for MessageSecretsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageSecretsStore")
            .field("max_epochs", &"***")
            .field("past_epoch_trees", &"***")
            .field("message_secrets", &"***")
            .finish()
    }
}

/// Written in the place of `max_epochs` to mark the compact format. Earlier
/// versions never write it, since they cap `max_epochs` at `isize::MAX`.
///
/// The marker comes first, so that formats that don't describe themselves,
/// such as postcard and bincode, can also tell the two layouts apart.
const COMPACT_FORMAT: u64 = u64::MAX;

const STORE_FIELDS: &[&str] = &["max_epochs", "past_epoch_trees", "message_secrets"];

/// Stores an [`EpochTree`] without the empty positions of the secret tree.
#[derive(Serialize, Deserialize)]
#[serde(remote = "EpochTree")]
struct CompactEpochTree {
    epoch: u64,
    #[serde(with = "CompactMessageSecrets")]
    message_secrets: MessageSecrets,
    leaves: Vec<Member>,
}

#[derive(Serialize)]
struct CompactEpochTreeRef<'a>(
    #[serde(serialize_with = "CompactEpochTree::serialize")] &'a EpochTree,
);

#[derive(Deserialize)]
struct CompactEpochTreeOwned(#[serde(with = "CompactEpochTree")] EpochTree);

#[derive(Serialize)]
struct CompactMessageSecretsRef<'a>(
    #[serde(serialize_with = "CompactMessageSecrets::serialize")] &'a MessageSecrets,
);

#[derive(Deserialize)]
struct CompactMessageSecretsOwned(#[serde(with = "CompactMessageSecrets")] MessageSecrets);

/// What the compact format has in the place of `past_epoch_trees`.
#[derive(Serialize)]
struct CompactPastEpochsRef<'a> {
    max_epochs: u64,
    past_epoch_trees: Vec<CompactEpochTreeRef<'a>>,
    former_members: &'a [FormerMember],
}

#[derive(Deserialize)]
struct CompactPastEpochs {
    max_epochs: u64,
    past_epoch_trees: Vec<CompactEpochTreeOwned>,
    former_members: Vec<FormerMember>,
}

impl Serialize for MessageSecretsStore {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;

        let past = CompactPastEpochsRef {
            max_epochs: self.max_epochs as u64,
            past_epoch_trees: self
                .past_epoch_trees
                .iter()
                .map(CompactEpochTreeRef)
                .collect(),
            former_members: &self.former_members,
        };
        let mut store = serializer.serialize_struct("MessageSecretsStore", STORE_FIELDS.len())?;
        store.serialize_field(STORE_FIELDS[0], &COMPACT_FORMAT)?;
        store.serialize_field(STORE_FIELDS[1], &past)?;
        store.serialize_field(
            STORE_FIELDS[2],
            &CompactMessageSecretsRef(&self.message_secrets),
        )?;
        store.end()
    }
}

/// The past epochs of either format.
struct PastEpochs {
    max_epochs: u64,
    trees: Vec<EpochTree>,
    former_members: Vec<FormerMember>,
}

impl From<CompactPastEpochs> for PastEpochs {
    fn from(past: CompactPastEpochs) -> Self {
        Self {
            max_epochs: past.max_epochs,
            trees: past.past_epoch_trees.into_iter().map(|t| t.0).collect(),
            former_members: past.former_members,
        }
    }
}

impl MessageSecretsStore {
    fn from_stored(past: PastEpochs, message_secrets: MessageSecrets) -> Self {
        let mut trees = past.trees;
        // `resize` used to persist them rotated.
        trees.sort_by_key(|tree| tree.epoch);
        Self {
            max_epochs: usize::try_from(past.max_epochs)
                .unwrap_or(VECDEQUE_MAX_CAPACITY)
                .min(VECDEQUE_MAX_CAPACITY),
            past_epoch_trees: trees.into(),
            message_secrets,
            former_members: past.former_members,
        }
    }
}

impl<'de> Deserialize<'de> for MessageSecretsStore {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_struct("MessageSecretsStore", STORE_FIELDS, StoreVisitor)
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum StoreField {
    MaxEpochs,
    PastEpochTrees,
    MessageSecrets,
    #[serde(other)]
    Other,
}

struct StoreVisitor;

impl<'de> serde::de::Visitor<'de> for StoreVisitor {
    type Value = MessageSecretsStore;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("struct MessageSecretsStore")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        fn next<'de, A: serde::de::SeqAccess<'de>, T: Deserialize<'de>>(
            seq: &mut A,
            index: usize,
        ) -> Result<T, A::Error> {
            seq.next_element()?
                .ok_or_else(|| serde::de::Error::invalid_length(index, &StoreVisitor))
        }

        let max_epochs = next::<_, u64>(&mut seq, 0)?;
        let (past, message_secrets) = if max_epochs == COMPACT_FORMAT {
            let past = next::<_, CompactPastEpochs>(&mut seq, 1)?.into();
            (past, next::<_, CompactMessageSecretsOwned>(&mut seq, 2)?.0)
        } else {
            let past = PastEpochs {
                max_epochs,
                trees: next(&mut seq, 1)?,
                former_members: Vec::new(),
            };
            (past, next(&mut seq, 2)?)
        };
        Ok(MessageSecretsStore::from_stored(past, message_secrets))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        use serde::de::Error;

        let mut max_epochs = None;
        let mut past = None;
        let mut message_secrets = None;
        // `max_epochs` is written first and also sorts first.
        let compact = |max_epochs: Option<u64>| {
            max_epochs
                .map(|max_epochs| max_epochs == COMPACT_FORMAT)
                .ok_or_else(|| A::Error::custom("expected `max_epochs` first"))
        };
        while let Some(field) = map.next_key()? {
            match field {
                StoreField::MaxEpochs => max_epochs = Some(map.next_value::<u64>()?),
                StoreField::PastEpochTrees => {
                    past = Some(if compact(max_epochs)? {
                        map.next_value::<CompactPastEpochs>()?.into()
                    } else {
                        PastEpochs {
                            max_epochs: max_epochs.unwrap_or_default(),
                            trees: map.next_value()?,
                            former_members: Vec::new(),
                        }
                    });
                }
                StoreField::MessageSecrets => {
                    message_secrets = Some(if compact(max_epochs)? {
                        map.next_value::<CompactMessageSecretsOwned>()?.0
                    } else {
                        map.next_value()?
                    });
                }
                StoreField::Other => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        let past = past.ok_or_else(|| A::Error::missing_field(STORE_FIELDS[1]))?;
        let message_secrets =
            message_secrets.ok_or_else(|| A::Error::missing_field(STORE_FIELDS[2]))?;
        Ok(MessageSecretsStore::from_stored(past, message_secrets))
    }
}

const VECDEQUE_MAX_CAPACITY: usize = isize::MAX as usize;

// XXX: the VecDeque capacity is not checked elsewhere in this module.
/// Helper function to map a policy to a maximum number of past epochs
fn max_epochs(policy: &PastEpochDeletionPolicy) -> usize {
    // get the `max_epochs`, or the maximum capacity of a `VecDeque`
    let max_epochs = policy.max_epochs().unwrap_or(VECDEQUE_MAX_CAPACITY);

    // cap at max capacity
    max_epochs.min(VECDEQUE_MAX_CAPACITY)
}

impl MessageSecretsStore {
    /// Create a new store that can hold up to `max_past_epochs` message secrets.
    /// If `max_past_epochs` is 0, only the current epoch is being stored.
    pub(crate) fn new_with_secret(
        policy: &PastEpochDeletionPolicy,
        message_secrets: MessageSecrets,
    ) -> Self {
        // max or the limit of the storage size
        let max_epochs = max_epochs(policy);

        Self {
            max_epochs,
            past_epoch_trees: VecDeque::new(),
            message_secrets: message_secrets.with_timestamp(SystemTime::now()),
            former_members: Vec::new(),
        }
    }

    /// Resize the store.
    pub(crate) fn resize(&mut self, policy: &PastEpochDeletionPolicy) {
        // max or the limit of the storage size
        let max_past_epochs = max_epochs(policy);

        self.max_epochs = max_past_epochs;

        let excess = self.past_epoch_trees.len().saturating_sub(max_past_epochs);
        self.past_epoch_trees.drain(0..excess);
        self.forget_former_members();
    }

    /// Record how the member list changed at the end of `last_epoch`.
    pub(crate) fn record_changes(
        &mut self,
        last_epoch: impl Into<GroupEpoch>,
        old: Vec<Member>,
        new: impl Iterator<Item = Member>,
    ) {
        if self.max_epochs == 0 {
            return;
        }
        let last_epoch = last_epoch.into().as_u64();
        let mut old = old.into_iter().peekable();
        let mut new = new.peekable();
        // Both lists are ordered by leaf index.
        loop {
            let index = match (old.peek(), new.peek()) {
                (Some(a), Some(b)) => a.index.min(b.index),
                (Some(a), None) => a.index,
                (None, Some(b)) => b.index,
                (None, None) => break,
            };
            let before = old
                .next_if(|m| m.index == index)
                .map(|m| (m.credential, m.signature_key));
            let after = new
                .next_if(|m| m.index == index)
                .map(|m| (m.credential, m.signature_key));
            if before != after {
                self.former_members.push(FormerMember {
                    index,
                    last_epoch,
                    member: before,
                });
            }
        }
        self.forget_former_members();
    }

    /// Drop changes that no retained epoch needs.
    fn forget_former_members(&mut self) {
        let oldest = self.past_epoch_trees.front().map(|tree| tree.epoch);
        self.former_members
            .retain(|f| oldest.is_some_and(|oldest| f.last_epoch >= oldest));
    }

    /// The member at `index` in a retained past epoch. `current` is the member
    /// at that index in the current tree.
    pub(crate) fn past_member(
        &self,
        group_epoch: impl Into<GroupEpoch>,
        index: LeafNodeIndex,
        current: Option<CredentialWithKey>,
    ) -> Option<CredentialWithKey> {
        let epoch = group_epoch.into().as_u64();
        let tree = self.past_epoch_trees.iter().find(|t| t.epoch == epoch)?;
        if !tree.leaves.is_empty() {
            let member = tree.leaves.iter().find(|m| m.index == index);
            return member.map(CredentialWithKey::from);
        }
        match self
            .former_members
            .iter()
            .find(|f| f.index == index && f.last_epoch >= epoch)
        {
            Some(f) => f
                .member
                .as_ref()
                .map(|(credential, key)| CredentialWithKey {
                    credential: credential.clone(),
                    signature_key: key.clone().into(),
                }),
            None => current,
        }
    }

    /// Set the `message_secrets` to a provided `MessageSecrets`, and return
    /// the previous one.
    pub(crate) fn replace_current_message_secrets(
        &mut self,
        message_secrets: MessageSecrets,
    ) -> MessageSecrets {
        let mut message_secrets = message_secrets.with_timestamp(SystemTime::now());
        std::mem::swap(&mut self.message_secrets, &mut message_secrets);

        message_secrets
    }

    /// Add a secret tree for a given epoch `group_epoch`.
    /// Note that this does not take the epoch into account and pops out the
    /// oldest element.
    pub(crate) fn add_past_epoch_tree(
        &mut self,
        group_epoch: impl Into<GroupEpoch>,
        message_secrets: MessageSecrets,
        leaves: Vec<Member>,
    ) {
        // Don't store the tree if it's not intended
        if self.max_epochs == 0 {
            return;
        }
        if self.past_epoch_trees.len() >= self.max_epochs {
            self.past_epoch_trees.rotate_left(1);
            self.past_epoch_trees.truncate(self.max_epochs - 1);
        }

        self.past_epoch_trees.push_back(EpochTree {
            epoch: group_epoch.into().as_u64(),
            message_secrets,
            leaves,
        });
        debug_assert!(
            self.max_epochs >= self.past_epoch_trees.len(),
            "Only {} past secrets must be stored but we found {}",
            self.max_epochs,
            self.past_epoch_trees.len()
        );
    }

    /// Get a mutable reference to a secret tree for a given epoch `group_epoch`.
    /// If no message secrets are found for that epoch, `None` is returned.
    pub(crate) fn secrets_for_epoch_mut(
        &mut self,
        group_epoch: impl Into<GroupEpoch>,
    ) -> Option<&mut MessageSecrets> {
        let epoch = group_epoch.into().as_u64();
        for epoch_tree in self.past_epoch_trees.iter_mut() {
            if epoch_tree.epoch == epoch {
                return Some(&mut epoch_tree.message_secrets);
            }
        }
        None
    }

    /// Get a reference to a secret tree for a given epoch `group_epoch`.
    /// If no message secrets are found for that epoch, `None` is returned.
    pub(crate) fn secrets_for_epoch(
        &self,
        group_epoch: impl Into<GroupEpoch>,
    ) -> Option<&MessageSecrets> {
        let epoch = group_epoch.into().as_u64();
        for epoch_tree in self.past_epoch_trees.iter() {
            if epoch_tree.epoch == epoch {
                return Some(&epoch_tree.message_secrets);
            }
        }
        None
    }

    /// Get a mutable reference to a secret tree for a given epoch `group_epoch`.
    /// Return a mutable reference to the [`MessageSecrets`] and a slice to the
    /// [`Member`]s of the epoch.
    pub(crate) fn secrets_and_leaves_for_epoch(
        &self,
        group_epoch: impl Into<GroupEpoch>,
    ) -> Option<(&MessageSecrets, &[Member])> {
        let epoch = group_epoch.into().as_u64();
        for epoch_tree in self.past_epoch_trees.iter() {
            if epoch_tree.epoch == epoch {
                return Some((&epoch_tree.message_secrets, &epoch_tree.leaves));
            }
        }
        None
    }

    /// Check if the provided epoch contains a leaf index.
    pub(crate) fn epoch_has_leaf(
        &self,
        group_epoch: GroupEpoch,
        leaf_index: LeafNodeIndex,
    ) -> bool {
        // The caller has already looked in the current tree.
        self.past_member(group_epoch, leaf_index, None).is_some()
    }

    /// Get a mutable reference to the message secrets of the current epoch.
    pub(crate) fn message_secrets_mut(&mut self) -> &mut MessageSecrets {
        &mut self.message_secrets
    }

    /// Get a reference to the message secrets of the current epoch.
    pub(crate) fn message_secrets(&self) -> &MessageSecrets {
        &self.message_secrets
    }

    fn delete_past_epoch_secrets_older_than_duration(&mut self, duration: std::time::Duration) {
        // first, compare to the timestamp of the current message secrets
        if let Some(added_at) = self.message_secrets.timestamp() {
            if let Ok(elapsed) = SystemTime::now().duration_since(added_at) {
                if elapsed > duration {
                    // delete all
                    self.past_epoch_trees.clear();
                    return;
                }
            }
        }

        // find the first past epoch tree with a timestamp past the duration
        let found = self
            .past_epoch_trees
            .iter()
            .enumerate()
            .rev()
            .find(|(_idx, tree)| {
                let Some(added_at) = tree.message_secrets.timestamp() else {
                    return false;
                };

                let Ok(elapsed) = SystemTime::now().duration_since(added_at) else {
                    return false;
                };

                elapsed > duration
            })
            .map(|(idx, _tree)| idx);

        if let Some(found_idx) = found {
            // delete all before and including the index
            self.past_epoch_trees.drain(0..found_idx + 1);
        } else {

            // keep all
        }
    }

    fn delete_past_epoch_secrets_before_timestamp(&mut self, cutoff: SystemTime) {
        // first, compare to timestamp of the current message secrets
        if let Some(added_at) = self.message_secrets.timestamp() {
            if added_at < cutoff {
                // delete all
                self.past_epoch_trees.clear();
                return;
            }
        }

        // find the first past epoch tree with an earlier non-None timestamp
        let found = self
            .past_epoch_trees
            .iter()
            .enumerate()
            .rev()
            .find(|(_idx, tree)| {
                let Some(added_at) = tree.message_secrets.timestamp() else {
                    return false;
                };

                added_at < cutoff
            })
            .map(|(idx, _tree)| idx);

        if let Some(found_idx) = found {
            // delete all before and including the index
            self.past_epoch_trees.drain(0..found_idx + 1);
        } else {
            // keep all
        }
    }

    pub(crate) fn delete_past_epoch_secrets(&mut self, policy: PastEpochDeletion) {
        // handle different types of past epoch deletion
        if let Some(config) = policy.config {
            match config {
                PastEpochDeletionTimeConfig::DeleteAllWithoutTimestamp => {
                    self.past_epoch_trees
                        .retain(|tree| tree.message_secrets.timestamp().is_some());
                }
                PastEpochDeletionTimeConfig::BeforeTimestamp(timestamp) => {
                    self.delete_past_epoch_secrets_before_timestamp(timestamp)
                }
                PastEpochDeletionTimeConfig::OlderThanDuration(duration) => {
                    self.delete_past_epoch_secrets_older_than_duration(duration)
                }
            };
            // ensure at most `max_past_epochs` entries are included
            if let Some(max_past_epochs) = policy.max_past_epochs {
                if let Some(i) = self.past_epoch_trees.len().checked_sub(max_past_epochs) {
                    self.past_epoch_trees.drain(0..i);
                }
            }
        } else {
            // delete all
            self.past_epoch_trees.clear();
        }
        self.forget_former_members();
    }

    #[cfg(all(test, feature = "sqlite-provider", feature = "libcrux-provider"))]
    /// Helper function for testing, to iterate over all past epoch secrets
    pub(crate) fn iter_past_epoch_trees(&self) -> impl Iterator<Item = &EpochTree> {
        self.past_epoch_trees.iter()
    }

    #[cfg(test)]
    /// Helper function for testing, to get the number of past epoch trees
    pub(crate) fn num_past_epoch_trees(&self) -> usize {
        self.past_epoch_trees.len()
    }

    #[cfg(test)]
    /// Helper function for testing, to get the stored epochs in queue order
    pub(crate) fn past_epochs(&self) -> Vec<u64> {
        self.past_epoch_trees
            .iter()
            .map(|tree| tree.epoch)
            .collect()
    }

    #[cfg(test)]
    /// Helper function for testing, `resize` as it was before the fix
    pub(crate) fn resize_as_before_the_fix(&mut self, policy: &PastEpochDeletionPolicy) {
        let max_past_epochs = max_epochs(policy);

        let old_size = self.max_epochs;
        self.max_epochs = max_past_epochs;
        if old_size > max_past_epochs {
            let num_epochs_out = old_size - max_past_epochs;
            self.past_epoch_trees
                .rotate_left(num_epochs_out.min(self.past_epoch_trees.len()));
            self.past_epoch_trees.truncate(max_past_epochs);
        }
    }
}

/// The layout written by earlier versions, with every member in every epoch.
#[cfg(test)]
#[derive(Serialize)]
pub(crate) struct EarlierStore<'a> {
    max_epochs: usize,
    past_epoch_trees: Vec<EarlierEpochTree<'a>>,
    message_secrets: &'a MessageSecrets,
}

#[cfg(test)]
#[derive(Serialize)]
struct EarlierEpochTree<'a> {
    epoch: u64,
    message_secrets: &'a MessageSecrets,
    leaves: &'a [Member],
}

#[cfg(test)]
impl MessageSecretsStore {
    /// `leaves` has the members of each retained epoch, oldest first.
    pub(crate) fn as_earlier_version<'a>(&'a self, leaves: &'a [Vec<Member>]) -> EarlierStore<'a> {
        assert_eq!(leaves.len(), self.past_epoch_trees.len());
        EarlierStore {
            max_epochs: self.max_epochs,
            past_epoch_trees: self
                .past_epoch_trees
                .iter()
                .zip(leaves)
                .map(|(tree, leaves)| EarlierEpochTree {
                    epoch: tree.epoch,
                    message_secrets: &tree.message_secrets,
                    leaves,
                })
                .collect(),
            message_secrets: &self.message_secrets,
        }
    }

    pub(crate) fn num_former_members(&self) -> usize {
        self.former_members.len()
    }
}
