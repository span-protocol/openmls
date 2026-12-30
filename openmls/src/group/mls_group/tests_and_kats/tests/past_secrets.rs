//! This module contains tests regarding the use of [`MessageSecretsStore`]
//!
//! Tests for `MlsGroup::delete_past_epoch_secrets()`
//! - `max_epochs_policy_with_duration()`
//!     - test deletion using a duration, when the group keeps at most `n` past epoch secret
//!       entries by default
//! - `max_epochs_policy_with_timestamp()`
//!     - test deletion using a timestamp, when the group keeps at most `n` past epoch secret
//!       entries by default
//! - `keep_all_policy_with_duration()`
//!     - test deletion using a duration, when the group keeps all past epoch
//!       secrets by default
//! - `keep_all_policy_with_timestamp()`
//!     - test deletion using a timestamp, when the group keeps all past epoch
//!       secrets by default
//! - `delete_all()`:
//!     - test deletion of past epoch secrets using `PastEpochDeletion::delete_all()`
//!
//! Additional tests for the message secrets store:
//! - `test_secret_tree_store()`
//! - `test_empty_secret_tree_store()`
//!
//! Tests for the members of past epochs:
//! - `past_members_after_leaf_reuse()`
//!     - messages from a removed member are credited to them after their leaf is reused
//! - `refresh_stores_no_members()`
//! - `past_epoch_size_grows_with_tree_depth()`
//! - `earlier_storage_format_is_readable()`

use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer;

use crate::{
    binary_tree::LeafNodeIndex,
    group::past_secrets::MessageSecretsStore,
    prelude::{tests_and_kats::utils::generate_credential_with_key, *},
    schedule::message_secrets::MessageSecrets,
};
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use std::time::{Instant, SystemTime};
#[cfg(target_arch = "wasm32")]
use web_time::{Instant, SystemTime};

const INTERVAL: Duration = Duration::from_millis(100);

/// Helper function to set up an MlsGroup configured with the provided past epoch deletion policy
fn setup<Provider: OpenMlsProvider + Default>(
    ciphersuite: Ciphersuite,
    policy: PastEpochDeletionPolicy,
) -> (Provider, impl Signer, MlsGroup) {
    let alice_provider = Provider::default();
    let alice_credential_with_keys = generate_credential_with_key(
        b"Alice".to_vec(),
        ciphersuite.signature_algorithm(),
        &alice_provider,
    );
    let alice_signer = alice_credential_with_keys.signer;
    // Define the MlsGroup configuration
    let mls_group_create_config = MlsGroupCreateConfig::builder()
        .set_past_epoch_deletion_policy(policy)
        .ciphersuite(ciphersuite)
        .build();

    // === Alice creates a group ===
    let alice_group = MlsGroup::new(
        &alice_provider,
        &alice_signer,
        &mls_group_create_config,
        alice_credential_with_keys.credential_with_key.clone(),
    )
    .expect("An unexpected error occurred.");

    (alice_provider, alice_signer, alice_group)
}

/// Helper function for applying and merging commits, as part of testing past epoch deletion
/// This function also ensures that the number of past epoch trees available is what is expected
fn apply_and_merge_commits<Provider: OpenMlsProvider>(
    num_commits: usize,
    provider: &Provider,
    signer: &impl Signer,
    group: &mut MlsGroup,
    policy: PastEpochDeletionPolicy,
) {
    for _ in 0..num_commits {
        // create and stage sample commit
        // for simplicity, this is a commit that updates the GroupContextExtensions
        group
            .update_group_context_extensions(provider, Extensions::empty(), signer)
            .expect("error building commit");
        group
            .merge_pending_commit(provider)
            .expect("error merging commit");

        if let PastEpochDeletionPolicy::MaxEpochs(epochs) = policy {
            // assert nothing was deleted yet, and that the number of
            // past epoch secrets is the number of all past epoch secrets
            assert!(group.message_secrets_store().num_past_epoch_trees() <= epochs);
        } else {
            // assert nothing was deleted yet, and that the number of
            // past epoch secrets is the number of all past epoch secrets
            assert_eq!(
                group.message_secrets_store().num_past_epoch_trees(),
                group.epoch().as_u64() as usize
            );
        }
    }
}

/// This test checks the case where:
/// - max_past_epochs = 2, and time-based cleanup using a duration
#[openmls_test::openmls_test]
fn max_epochs_with_duration<Provider: crate::storage::OpenMlsProvider>(
    ciphersuite: Ciphersuite,
    provider: &Provider,
) {
    let policy = PastEpochDeletionPolicy::MaxEpochs(2);
    // set up a provider, signer and group
    let (alice_provider, alice_signer, mut alice_group) =
        setup::<Provider>(ciphersuite, policy.clone());

    let start = Instant::now();

    // apply and merge commits to advance the group epoch
    apply_and_merge_commits(4, &alice_provider, &alice_signer, &mut alice_group, policy);

    // sleep for INTERVAL + elapsed time, to ensure all secrets will be removed
    std::thread::sleep(INTERVAL + start.elapsed());
    // manually delete all before INTERVAL (early)
    alice_group
        .delete_past_epoch_secrets(
            &alice_provider,
            PastEpochDeletion::older_than_duration(INTERVAL),
        )
        .expect("error deleting past epoch secrets");

    // assert all past secrets deleted
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        0
    );

    // load from storage to check persistence
    let alice_group_stored = MlsGroup::load(alice_provider.storage(), alice_group.group_id())
        .expect("error loading group")
        .expect("no group for id");
    assert_eq!(
        alice_group_stored
            .message_secrets_store()
            .num_past_epoch_trees(),
        0
    );
}

/// This test checks the case where:
/// - max_past_epochs = 2, and time-based cleanup using a timestamp
#[openmls_test::openmls_test]
fn max_epochs_policy_with_timestamp<Provider: crate::storage::OpenMlsProvider>() {
    let policy = PastEpochDeletionPolicy::MaxEpochs(2);
    // set up a provider, signer and group
    let (alice_provider, alice_signer, mut alice_group) =
        setup::<Provider>(ciphersuite, policy.clone());

    // === Test the `delete_past_epoch_secrets()` API with a timestamp ===

    let start = SystemTime::now();

    // apply and merge commits to advance the group epoch
    apply_and_merge_commits(4, &alice_provider, &alice_signer, &mut alice_group, policy);

    // manually delete all before start, leaving at most 3 entries
    // NOTE: all entries were inserted after `start`
    alice_group
        .delete_past_epoch_secrets(
            &alice_provider,
            PastEpochDeletion::before_timestamp(start).max_past_epochs(3),
        )
        .expect("error deleting past epoch secrets");
    // assert no past secrets deleted
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        2
    );

    // manually delete all before start, leaving at most 1 entry
    // NOTE: all entries were inserted after `start`
    alice_group
        .delete_past_epoch_secrets(
            &alice_provider,
            PastEpochDeletion::before_timestamp(start).max_past_epochs(1),
        )
        .expect("error deleting past epoch secrets");
    // assert one past secret was kept
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        1
    );

    // manually delete all before SystemTime::now()
    alice_group
        .delete_past_epoch_secrets(
            &alice_provider,
            PastEpochDeletion::before_timestamp(SystemTime::now()),
        )
        .expect("error deleting past epoch secrets");
    // assert all past secrets deleted
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        0
    );

    // load from storage to check persistence
    let alice_group_stored = MlsGroup::load(alice_provider.storage(), alice_group.group_id())
        .expect("error loading group")
        .expect("no group for id");
    assert_eq!(
        alice_group_stored
            .message_secrets_store()
            .num_past_epoch_trees(),
        0
    );
}

/// This test checks the case where:
/// - epoch deletion policy: KeepAll, and time-based cleanup with duration
#[openmls_test::openmls_test]
fn keep_all_policy_with_duration<Provider: crate::storage::OpenMlsProvider>(
    ciphersuite: Ciphersuite,
    provider: &Provider,
) {
    let policy = PastEpochDeletionPolicy::KeepAll;
    // set up a provider, signer and group
    let (alice_provider, alice_signer, mut alice_group) =
        setup::<Provider>(ciphersuite, policy.clone());

    let start = Instant::now();

    // apply and merge commits to advance the group epoch
    apply_and_merge_commits(4, &alice_provider, &alice_signer, &mut alice_group, policy);

    // sleep for INTERVAL + elapsed time`
    std::thread::sleep(INTERVAL + start.elapsed());

    // manually delete all before
    alice_group
        .delete_past_epoch_secrets(
            &alice_provider,
            PastEpochDeletion::older_than_duration(INTERVAL),
        )
        .expect("error deleting past epoch secrets");
    // assert all past secrets deleted
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        0
    );

    // load from storage to check persistence
    let alice_group_stored = MlsGroup::load(alice_provider.storage(), alice_group.group_id())
        .expect("error loading group")
        .expect("no group for id");
    assert_eq!(
        alice_group_stored
            .message_secrets_store()
            .num_past_epoch_trees(),
        0
    );
}

/// This test checks the case where:
/// - epoch deletion policy: KeepAll, and time-based cleanup with timestamp
#[openmls_test::openmls_test]
fn keep_all_policy_with_timestamp<Provider: crate::storage::OpenMlsProvider>(
    ciphersuite: Ciphersuite,
    provider: &Provider,
) {
    let policy = PastEpochDeletionPolicy::KeepAll;

    // set up a provider, signer and group
    let (alice_provider, alice_signer, mut alice_group) =
        setup::<Provider>(ciphersuite, policy.clone());

    // apply and merge commits to advance the group epoch
    apply_and_merge_commits(4, &alice_provider, &alice_signer, &mut alice_group, policy);

    // manually delete all before UNIX_EPOCH, leaving at most 5 entries
    alice_group
        .delete_past_epoch_secrets(
            &alice_provider,
            PastEpochDeletion::before_timestamp(SystemTime::UNIX_EPOCH).max_past_epochs(5),
        )
        .expect("error deleting past epoch secrets");
    // assert no past secrets deleted
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        4
    );

    // manually delete all before UNIX_EPOCH, leaving at most 3 entries
    alice_group
        .delete_past_epoch_secrets(
            &alice_provider,
            PastEpochDeletion::before_timestamp(SystemTime::UNIX_EPOCH).max_past_epochs(3),
        )
        .expect("error deleting past epoch secrets");
    // assert no past secrets deleted
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        3
    );

    // manually delete all before UNIX_EPOCH, leaving at most 1 entry
    alice_group
        .delete_past_epoch_secrets(
            &alice_provider,
            PastEpochDeletion::before_timestamp(SystemTime::UNIX_EPOCH).max_past_epochs(1),
        )
        .expect("error deleting past epoch secrets");
    // assert one past secret was kept
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        1
    );

    // manually delete all before SystemTime::now()
    alice_group
        .delete_past_epoch_secrets(
            &alice_provider,
            PastEpochDeletion::before_timestamp(SystemTime::now()),
        )
        .expect("error deleting past epoch secrets");
    // assert all past secrets deleted
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        0
    );

    // load from storage to check persistence
    let alice_group_stored = MlsGroup::load(alice_provider.storage(), alice_group.group_id())
        .expect("error loading group")
        .expect("no group for id");
    assert_eq!(
        alice_group_stored
            .message_secrets_store()
            .num_past_epoch_trees(),
        0
    );
}

/// This test checks the manual cleanup of all past epoch secrets.
#[openmls_test::openmls_test]
fn delete_all<Provider: crate::storage::OpenMlsProvider>() {
    // test several policies
    for policy in [
        PastEpochDeletionPolicy::KeepAll,
        PastEpochDeletionPolicy::MaxEpochs(2),
        PastEpochDeletionPolicy::MaxEpochs(0),
    ] {
        // set up a provider, signer and group
        let (alice_provider, alice_signer, mut alice_group) =
            setup::<Provider>(ciphersuite, policy.clone());

        // apply and merge commits to advance the group epoch
        apply_and_merge_commits(4, &alice_provider, &alice_signer, &mut alice_group, policy);

        // manually delete all before start, leaving at most 3 entries
        // NOTE: all entries were inserted after `start`
        alice_group
            .delete_past_epoch_secrets(&alice_provider, PastEpochDeletion::delete_all())
            .expect("error deleting past epoch secrets");
        // assert all past secrets deleted
        assert_eq!(
            alice_group.message_secrets_store().num_past_epoch_trees(),
            0
        );
        // load from storage to check persistence
        let alice_group_stored = MlsGroup::load(alice_provider.storage(), alice_group.group_id())
            .expect("error loading group")
            .expect("no group for id");
        assert_eq!(
            alice_group_stored
                .message_secrets_store()
                .num_past_epoch_trees(),
            0
        );
    }
}

/// Helper function to create a message secrets store with mixed
/// `Some` and `None` timestamp entries
fn setup_tree_store_with_timestamps<Provider: OpenMlsProvider>(
    ciphersuite: Ciphersuite,
    provider: &Provider,
    entries: &[Option<SystemTime>],
) -> MessageSecretsStore {
    // Create a store
    let mut message_secrets_store = MessageSecretsStore::new_with_secret(
        &PastEpochDeletionPolicy::KeepAll,
        MessageSecrets::random(ciphersuite, provider.crypto(), LeafNodeIndex::new(0)),
    );

    // Populate with past epoch trees
    // use the index as the epoch
    for (epoch, timestamp) in entries.iter().enumerate() {
        let message_secrets = MessageSecrets::random(
            ciphersuite,
            provider.crypto(),
            LeafNodeIndex::new(epoch as u32),
        );

        let message_secrets = match timestamp {
            Some(timestamp) => message_secrets.with_timestamp(*timestamp),
            None => message_secrets.without_timestamp(),
        };

        message_secrets_store.add_past_epoch_tree(epoch as u64, message_secrets);
    }

    message_secrets_store
}

/// Test persistence of an update to the past epoch deletion policy.
#[openmls_test::openmls_test]
fn test_update_policy_persistence<Provider: OpenMlsProvider>(ciphersuite: Ciphersuite) {
    // initial policy
    let initial_policy = PastEpochDeletionPolicy::MaxEpochs(3);
    // set up a provider, signer and group
    let (alice_provider, _alice_signer, mut alice_group) =
        setup::<Provider>(ciphersuite, initial_policy.clone());

    // load group from storage
    let alice_group_stored = MlsGroup::load(alice_provider.storage(), alice_group.group_id())
        .expect("error loading group")
        .expect("no group for id");
    // check policy
    assert_eq!(
        alice_group_stored.past_epoch_deletion_policy(),
        &initial_policy
    );

    for new_policy in [
        PastEpochDeletionPolicy::KeepAll,
        PastEpochDeletionPolicy::MaxEpochs(3),
        PastEpochDeletionPolicy::MaxEpochs(2),
    ] {
        alice_group
            .set_past_epoch_deletion_policy(&alice_provider, new_policy.clone())
            .unwrap();
        // load group from storage
        let alice_group_stored = MlsGroup::load(alice_provider.storage(), alice_group.group_id())
            .expect("error loading group")
            .expect("no group for id");
        // check policy
        assert_eq!(alice_group_stored.past_epoch_deletion_policy(), &new_policy);
    }
}

/// Test changing the past epoch deletion policy on a group.
#[openmls_test::openmls_test]
fn test_update_policy<Provider: OpenMlsProvider>(ciphersuite: Ciphersuite) {
    // initial policy
    let policy = PastEpochDeletionPolicy::MaxEpochs(3);
    // set up a provider, signer and group
    let (alice_provider, alice_signer, mut alice_group) =
        setup::<Provider>(ciphersuite, policy.clone());

    // apply and merge commits to advance the group epoch
    apply_and_merge_commits(4, &alice_provider, &alice_signer, &mut alice_group, policy);
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        3
    );

    // update the policy
    let new_policy = PastEpochDeletionPolicy::MaxEpochs(5);
    alice_group
        .set_past_epoch_deletion_policy(&alice_provider, new_policy.clone())
        .expect("error updating policy");

    // apply and merge additional commits to advance the group epoch
    for _ in 0..10 {
        alice_group
            .update_group_context_extensions(&alice_provider, Extensions::empty(), &alice_signer)
            .expect("error building commit");
        alice_group
            .merge_pending_commit(&alice_provider)
            .expect("error merging commit");
    }
    // check that the policy was updated on the group
    assert_eq!(alice_group.past_epoch_deletion_policy(), &new_policy);
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        5
    );

    // update the policy
    let new_policy = PastEpochDeletionPolicy::MaxEpochs(2);
    alice_group
        .set_past_epoch_deletion_policy(&alice_provider, new_policy.clone())
        .expect("error updating policy");
    // check that the policy was updated on the group
    assert_eq!(alice_group.past_epoch_deletion_policy(), &new_policy);
    // check that the store was resized correctly
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        2
    );

    // update the policy
    let new_policy = PastEpochDeletionPolicy::KeepAll;
    alice_group
        .set_past_epoch_deletion_policy(&alice_provider, new_policy.clone())
        .expect("error updating policy");

    // apply and merge additional commits to advance the group epoch
    for _ in 0..8 {
        alice_group
            .update_group_context_extensions(&alice_provider, Extensions::empty(), &alice_signer)
            .expect("error building commit");
        alice_group
            .merge_pending_commit(&alice_provider)
            .expect("error merging commit");
    }
    // check that the policy was updated on the group
    assert_eq!(alice_group.past_epoch_deletion_policy(), &new_policy);
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        10
    );

    // delete all past epoch secrets
    alice_group
        .delete_past_epoch_secrets(&alice_provider, PastEpochDeletion::delete_all())
        .expect("error deleting past epoch secrets");
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        0
    );

    // apply and merge an additional commit to advance the group epoch
    alice_group
        .update_group_context_extensions(&alice_provider, Extensions::empty(), &alice_signer)
        .expect("error building commit");
    alice_group
        .merge_pending_commit(&alice_provider)
        .expect("error merging commit");
    // NOTE: now, the number of past epoch secrets is less than the maximum
    // configured by the policy that will be applied next.
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        1
    );

    // update the policy
    let new_policy = PastEpochDeletionPolicy::MaxEpochs(2);
    alice_group
        .set_past_epoch_deletion_policy(&alice_provider, new_policy.clone())
        .expect("error updating policy");
    // check that the store was resized correctly
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        1
    );

    // load from storage to check persistence
    let alice_group_stored = MlsGroup::load(alice_provider.storage(), alice_group.group_id())
        .expect("error loading group")
        .expect("no group for id");
    assert_eq!(
        alice_group_stored
            .message_secrets_store()
            .num_past_epoch_trees(),
        1
    );
    assert_eq!(alice_group_stored.past_epoch_deletion_policy(), &new_policy);
}

/// Test that changing the past epoch deletion policy via `set_configuration`
/// resizes and persists the message secrets store, just like
/// `set_past_epoch_deletion_policy` does.
#[openmls_test::openmls_test]
fn test_update_policy_via_set_configuration<Provider: OpenMlsProvider>(ciphersuite: Ciphersuite) {
    // initial policy
    let policy = PastEpochDeletionPolicy::MaxEpochs(3);
    // set up a provider, signer and group
    let (alice_provider, alice_signer, mut alice_group) =
        setup::<Provider>(ciphersuite, policy.clone());

    // apply and merge commits to advance the group epoch
    apply_and_merge_commits(4, &alice_provider, &alice_signer, &mut alice_group, policy);
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        3
    );

    // raise the policy via `set_configuration`
    let new_policy = PastEpochDeletionPolicy::MaxEpochs(5);
    let mut new_config = alice_group.configuration().clone();
    new_config.past_epoch_deletion_policy = new_policy.clone();
    alice_group
        .set_configuration(alice_provider.storage(), &new_config)
        .expect("error updating configuration");

    // apply and merge additional commits to advance the group epoch
    for _ in 0..10 {
        alice_group
            .update_group_context_extensions(&alice_provider, Extensions::empty(), &alice_signer)
            .expect("error building commit");
        alice_group
            .merge_pending_commit(&alice_provider)
            .expect("error merging commit");
    }
    // check that the policy was updated on the group and the store was resized
    assert_eq!(alice_group.past_epoch_deletion_policy(), &new_policy);
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        5
    );

    // lower the policy via `set_configuration`
    let new_policy = PastEpochDeletionPolicy::MaxEpochs(2);
    let mut new_config = alice_group.configuration().clone();
    new_config.past_epoch_deletion_policy = new_policy.clone();
    alice_group
        .set_configuration(alice_provider.storage(), &new_config)
        .expect("error updating configuration");
    // check that the policy was updated and the store was shrunk
    assert_eq!(alice_group.past_epoch_deletion_policy(), &new_policy);
    assert_eq!(
        alice_group.message_secrets_store().num_past_epoch_trees(),
        2
    );

    // load from storage to check the resized store was persisted
    let alice_group_stored = MlsGroup::load(alice_provider.storage(), alice_group.group_id())
        .expect("error loading group")
        .expect("no group for id");
    assert_eq!(
        alice_group_stored
            .message_secrets_store()
            .num_past_epoch_trees(),
        2
    );
    assert_eq!(alice_group_stored.past_epoch_deletion_policy(), &new_policy);
}

/// Test a secret tree store with all legacy timestamps, where a timestamp is available for the
/// current MessageSecrets
#[openmls_test::openmls_test]
fn test_secret_tree_store_migration_next_epoch_timestamp() {
    let provider = &Provider::default();

    // Set up a secret tree store with mixed Some and None timestamps
    // NOTE: For completeness, this sequence of epoch tree timestamps is tested.
    // In practice, Some and None timestamps should not occur in this pattern.
    let mut message_secrets_store = setup_tree_store_with_timestamps(
        ciphersuite,
        provider,
        &[
            None, //0
            None, //1
        ],
    );

    // test deletion of all message secrets before the timestamp
    message_secrets_store
        .delete_past_epoch_secrets(PastEpochDeletion::before_timestamp(SystemTime::UNIX_EPOCH));
    assert_eq!(message_secrets_store.num_past_epoch_trees(), 2);

    // test deletion of all message secrets before the timestamp
    message_secrets_store
        .delete_past_epoch_secrets(PastEpochDeletion::before_timestamp(SystemTime::now()));
    assert_eq!(message_secrets_store.num_past_epoch_trees(), 0);
}

/// Test a secret tree store with all legacy timestamps, where a timestamp is available for the
/// current MessageSecrets
#[openmls_test::openmls_test]
fn test_secret_tree_store_migration_next_epoch_duration() {
    let provider = &Provider::default();

    // Set up a secret tree store with mixed Some and None timestamps
    // NOTE: For completeness, this sequence of epoch tree timestamps is tested.
    // In practice, Some and None timestamps should not occur in this pattern.
    let mut message_secrets_store = setup_tree_store_with_timestamps(
        ciphersuite,
        provider,
        &[
            None, //0
            None, //1
        ],
    );

    // test deletion of all message secrets before a longer duration
    message_secrets_store.delete_past_epoch_secrets(PastEpochDeletion::older_than_duration(
        Duration::from_hours(2),
    ));
    assert_eq!(message_secrets_store.num_past_epoch_trees(), 2);

    // test deletion of all message secrets before the timestamp
    message_secrets_store.delete_past_epoch_secrets(PastEpochDeletion::older_than_duration(
        Duration::from_nanos(0),
    ));
    assert_eq!(message_secrets_store.num_past_epoch_trees(), 0);
}

/// Test a secret tree store with a mix of legacy and current timestamps,
/// deleting by a provided timestamp
#[openmls_test::openmls_test]
fn test_secret_tree_store_mixed_delete_by_timestamp() {
    let provider = &Provider::default();

    let timestamp_before = SystemTime::now();

    // Set up a secret tree store with mixed Some and None timestamps
    // NOTE: For completeness, this sequence of epoch tree timestamps is tested.
    // In practice, Some and None timestamps should not occur in this pattern.
    let mut message_secrets_store = setup_tree_store_with_timestamps(
        ciphersuite,
        provider,
        &[
            None,                         //0
            Some(SystemTime::UNIX_EPOCH), //1
            None,                         //2
            Some(SystemTime::UNIX_EPOCH), //3
            None,                         //4
            Some(SystemTime::now()),      //5
            None,                         //6
        ],
    );

    // test deletion of all message secrets before the timestamp
    message_secrets_store
        .delete_past_epoch_secrets(PastEpochDeletion::before_timestamp(timestamp_before));

    // ensure that the past epoch secrets are now empty
    // assert all past secrets deleted
    // NOTE: the `None` tree at the end will not be deleted
    assert_eq!(message_secrets_store.num_past_epoch_trees(), 3);
    assert!(message_secrets_store.secrets_for_epoch(4).is_some());
    assert!(message_secrets_store.secrets_for_epoch(5).is_some());
    assert!(message_secrets_store.secrets_for_epoch(6).is_some());
}

/// Test a secret tree store with a mix of legacy and current timestamps
/// deleting by a provided duration
#[openmls_test::openmls_test]
fn test_secret_tree_store_mixed_delete_by_duration() {
    let provider = &Provider::default();

    // Set up a secret tree store with mixed Some and None timestamps
    // NOTE: For completeness, this sequence of epoch tree timestamps is tested.
    // In practice, Some and None timestamps should not occur in this pattern.
    let mut message_secrets_store = setup_tree_store_with_timestamps(
        ciphersuite,
        provider,
        &[
            None,                         //0
            Some(SystemTime::UNIX_EPOCH), //1
            None,                         //2
            Some(SystemTime::UNIX_EPOCH), //3
            None,                         //4
            Some(SystemTime::now()),      //5
            None,                         //6
        ],
    );

    // test deletion of all message secrets before `now()`
    message_secrets_store.delete_past_epoch_secrets(PastEpochDeletion::older_than_duration(
        Duration::from_hours(3),
    ));

    // ensure that the past epoch secrets are now empty
    // assert all past secrets deleted
    // NOTE: the `None` tree at epoch 3 will not be deleted
    assert_eq!(message_secrets_store.num_past_epoch_trees(), 3);
    assert!(message_secrets_store.secrets_for_epoch(4).is_some());
    assert!(message_secrets_store.secrets_for_epoch(5).is_some());
    assert!(message_secrets_store.secrets_for_epoch(6).is_some());
}

/// Basic test for the message secrets store
#[openmls_test::openmls_test]
fn test_secret_tree_store() {
    let provider = &Provider::default();
    // Create a store that keeps up to 3 epochs
    let mut message_secrets_store = MessageSecretsStore::new_with_secret(
        &PastEpochDeletionPolicy::MaxEpochs(3),
        MessageSecrets::random(ciphersuite, provider.crypto(), LeafNodeIndex::new(0)),
    );

    // Add message secrets to the store
    message_secrets_store.add_past_epoch_tree(
        0,
        MessageSecrets::random(ciphersuite, provider.crypto(), LeafNodeIndex::new(0))
            .with_timestamp(SystemTime::now()),
    );

    // Make sure we can access the message secrets we just stored
    assert!(message_secrets_store.secrets_for_epoch_mut(0).is_some());

    // Add 5 more message secrets, this should drop trees from earlier epochs
    for i in 1..6u64 {
        message_secrets_store.add_past_epoch_tree(
            i,
            MessageSecrets::random(ciphersuite, provider.crypto(), LeafNodeIndex::new(0))
                .with_timestamp(SystemTime::now()),
        );
    }

    // These epochs should be in the store
    assert!(message_secrets_store.secrets_for_epoch_mut(3).is_some());
    assert!(message_secrets_store.secrets_for_epoch_mut(4).is_some());
    assert!(message_secrets_store.secrets_for_epoch_mut(5).is_some());

    // These epochs should not be in the store
    assert!(message_secrets_store.secrets_for_epoch_mut(0).is_none());
    assert!(message_secrets_store.secrets_for_epoch_mut(1).is_none());
    assert!(message_secrets_store.secrets_for_epoch_mut(2).is_none());
    assert!(message_secrets_store.secrets_for_epoch_mut(6).is_none());
}

#[openmls_test::openmls_test]
fn test_empty_secret_tree_store() {
    let provider = &Provider::default();
    // Create a store that keeps no epochs
    let mut message_secrets_store = MessageSecretsStore::new_with_secret(
        &PastEpochDeletionPolicy::MaxEpochs(0),
        MessageSecrets::random(ciphersuite, provider.crypto(), LeafNodeIndex::new(0)),
    );

    // Add message secrets to the store
    message_secrets_store.add_past_epoch_tree(
        0,
        MessageSecrets::random(ciphersuite, provider.crypto(), LeafNodeIndex::new(0))
            .with_timestamp(SystemTime::now()),
    );

    // Make sure we cannot access the message secrets we just stored
    assert!(message_secrets_store.secrets_for_epoch_mut(0).is_none());
}

/// The past epochs the group can still read, oldest first.
fn retained_epochs(group: &MlsGroup) -> Vec<u64> {
    (0..group.epoch().as_u64())
        .filter(|epoch| group.message_secrets_for_epoch((*epoch).into()).is_ok())
        .collect()
}

/// Shrinking the retention keeps the most recent past epochs, whether or not
/// the store has reached its limit.
#[openmls_test::openmls_test]
fn shrink_policy_keeps_newest_epochs<Provider: OpenMlsProvider>(ciphersuite: Ciphersuite) {
    for (policy, commits, keep) in [
        (PastEpochDeletionPolicy::KeepAll, 8usize, 3usize),
        (PastEpochDeletionPolicy::MaxEpochs(10), 4, 2),
        (PastEpochDeletionPolicy::MaxEpochs(6), 5, 3),
        (PastEpochDeletionPolicy::MaxEpochs(4), 8, 2),
    ] {
        let (provider, signer, mut group) = setup::<Provider>(ciphersuite, policy.clone());
        apply_and_merge_commits(commits, &provider, &signer, &mut group, policy);
        let before = retained_epochs(&group);

        group
            .set_past_epoch_deletion_policy(&provider, PastEpochDeletionPolicy::MaxEpochs(keep))
            .expect("error updating policy");

        assert_eq!(retained_epochs(&group), &before[before.len() - keep..]);
    }
}

/// A shrink that drops nothing must still leave the store in order, so that
/// the next commit evicts the oldest epoch.
#[openmls_test::openmls_test]
fn shrink_policy_keeps_the_store_ordered<Provider: OpenMlsProvider>(ciphersuite: Ciphersuite) {
    let policy = PastEpochDeletionPolicy::MaxEpochs(3);
    let (provider, signer, mut group) = setup::<Provider>(ciphersuite, policy.clone());
    apply_and_merge_commits(2, &provider, &signer, &mut group, policy);

    let shrunk = PastEpochDeletionPolicy::MaxEpochs(2);
    group
        .set_past_epoch_deletion_policy(&provider, shrunk.clone())
        .expect("error updating policy");
    apply_and_merge_commits(1, &provider, &signer, &mut group, shrunk);

    assert_eq!(retained_epochs(&group), [1, 2]);
}

/// A store persisted by a version whose `resize` left the queue rotated comes back
/// in order, so that the next commit again evicts the oldest epoch.
#[openmls_test::openmls_test]
fn rotated_store_is_normalized_on_load<Provider: OpenMlsProvider>(ciphersuite: Ciphersuite) {
    let policy = PastEpochDeletionPolicy::MaxEpochs(3);
    let (provider, signer, mut group) = setup::<Provider>(ciphersuite, policy.clone());
    apply_and_merge_commits(2, &provider, &signer, &mut group, policy);
    assert_eq!(group.message_secrets_store().past_epochs(), [0, 1]);

    // What shrinking to `MaxEpochs(2)` used to leave behind and write out.
    let mut legacy = group.message_secrets_store().clone();
    legacy.resize_as_before_the_fix(&PastEpochDeletionPolicy::MaxEpochs(2));
    assert_eq!(legacy.past_epochs(), [1, 0]);
    provider
        .storage()
        .write_message_secrets(group.group_id(), &legacy)
        .expect("error writing message secrets");

    let mut group = MlsGroup::load(provider.storage(), group.group_id())
        .expect("error loading group")
        .expect("no group for id");
    assert_eq!(group.message_secrets_store().past_epochs(), [0, 1]);

    // Without the normalization this evicts epoch 1 and leaves `0, 2`.
    group
        .update_group_context_extensions(&provider, Extensions::empty(), &signer)
        .expect("error building commit");
    group
        .merge_pending_commit(&provider)
        .expect("error merging commit");
    assert_eq!(retained_epochs(&group), [1, 2]);
}

/// A member that joined Alice's group in `with_replaced_member`.
struct Joiner<Provider> {
    provider: Provider,
    signer: SignatureKeyPair,
    group: MlsGroup,
}

fn join<Provider: OpenMlsProvider + Default>(
    ciphersuite: Ciphersuite,
    name: &[u8],
    alice: (&Provider, &impl Signer, &mut MlsGroup),
    replaces: Option<LeafNodeIndex>,
) -> Joiner<Provider> {
    let (alice_provider, alice_signer, alice_group) = alice;
    let provider = Provider::default();
    let credential =
        generate_credential_with_key(name.to_vec(), ciphersuite.signature_algorithm(), &provider);
    let key_package = KeyPackage::builder()
        .build(
            ciphersuite,
            &provider,
            &credential.signer,
            credential.credential_with_key,
        )
        .expect("error building key package");
    let (_, welcome, _) = alice_group
        .commit_builder()
        .propose_removals(replaces)
        .propose_adds([key_package.key_package().clone()])
        .load_psks(alice_provider.storage())
        .expect("error loading psks")
        .build(alice_provider.crypto(), alice_signer, |_| true)
        .expect("error building commit")
        .stage_commit(alice_provider)
        .expect("error staging commit")
        .into_messages();
    alice_group
        .merge_pending_commit(alice_provider)
        .expect("error merging commit");
    let group = StagedWelcome::new_from_welcome(
        &provider,
        &MlsGroupJoinConfig::default(),
        welcome
            .expect("no welcome")
            .into_welcome()
            .expect("not a welcome"),
        Some(alice_group.export_ratchet_tree().into()),
    )
    .expect("error staging welcome")
    .into_group(&provider)
    .expect("error joining");
    Joiner {
        provider,
        signer: credential.signer,
        group,
    }
}

fn sender_of<Provider: OpenMlsProvider>(
    group: &mut MlsGroup,
    provider: &Provider,
    message: MlsMessageOut,
) -> Vec<u8> {
    let processed = group
        .process_message(
            provider,
            message.into_protocol_message().expect("not a message"),
        )
        .expect("error processing message");
    assert!(matches!(
        processed.content(),
        ProcessedMessageContent::ApplicationMessage(_)
    ));
    BasicCredential::try_from(processed.credential().clone())
        .expect("not a basic credential")
        .identity()
        .to_vec()
}

/// Bob sends a message and is replaced by Carol, who gets his leaf. Both are
/// credited with their own messages, also after loading the group.
#[openmls_test::openmls_test]
fn past_members_after_leaf_reuse<Provider: OpenMlsProvider>(ciphersuite: Ciphersuite) {
    let policy = PastEpochDeletionPolicy::MaxEpochs(3);
    let (provider, signer, mut alice) = setup::<Provider>(ciphersuite, policy.clone());
    let mut bob = join(ciphersuite, b"Bob", (&provider, &signer, &mut alice), None);
    let from_bob: Vec<_> = (0..2)
        .map(|_| {
            bob.group
                .create_message(&bob.provider, &bob.signer, b"hi")
                .expect("error creating message")
        })
        .collect();

    let leaf = bob.group.own_leaf_index();
    let mut carol = join(
        ciphersuite,
        b"Carol",
        (&provider, &signer, &mut alice),
        Some(leaf),
    );
    assert_eq!(carol.group.own_leaf_index(), leaf);
    let from_carol = carol
        .group
        .create_message(&carol.provider, &carol.signer, b"hi")
        .expect("error creating message");
    apply_and_merge_commits(1, &provider, &signer, &mut alice, policy.clone());

    let [first, second] = from_bob.try_into().expect("two messages");
    assert_eq!(sender_of(&mut alice, &provider, first), b"Bob");
    let mut alice = MlsGroup::load(provider.storage(), alice.group_id())
        .expect("error loading group")
        .expect("no group for id");
    assert_eq!(sender_of(&mut alice, &provider, second), b"Bob");
    assert_eq!(sender_of(&mut alice, &provider, from_carol), b"Carol");

    // The leaf was blank before Bob joined, and Bob is forgotten along with
    // the last epoch he was in.
    let store = alice.message_secrets_store();
    let member = |epoch| {
        let current = alice.public_group().treesync().leaf(leaf);
        store.past_member(epoch, leaf, current.map(CredentialWithKey::from))
    };
    assert_eq!(store.past_epochs(), [0, 1, 2]);
    assert!(member(1).is_some_and(|m| m.credential == BasicCredential::new(b"Bob".into()).into()));
    assert!(member(2).is_some_and(|m| m.credential == BasicCredential::new(b"Carol".into()).into()));
    assert!(member(0).is_none());
    assert_eq!(store.num_former_members(), 2);
    apply_and_merge_commits(3, &provider, &signer, &mut alice, policy);
    assert_eq!(alice.message_secrets_store().past_epochs(), [3, 4, 5]);
    assert_eq!(alice.message_secrets_store().num_former_members(), 0);
}

/// Updating an encryption key changes nothing that a past epoch needs.
#[openmls_test::openmls_test]
fn refresh_stores_no_members<Provider: OpenMlsProvider>(ciphersuite: Ciphersuite) {
    let policy = PastEpochDeletionPolicy::KeepAll;
    let (provider, signer, mut alice) = setup::<Provider>(ciphersuite, policy);
    for _ in 0..3 {
        alice
            .self_update(&provider, &signer, LeafNodeParameters::default())
            .expect("error updating");
        alice
            .merge_pending_commit(&provider)
            .expect("error merging commit");
    }
    assert_eq!(alice.message_secrets_store().num_past_epoch_trees(), 3);
    assert_eq!(alice.message_secrets_store().num_former_members(), 0);
}

/// An unread past epoch holds one secret for each level of the tree, and
/// nothing for each member.
#[openmls_test::openmls_test]
fn past_epoch_size_grows_with_tree_depth<Provider: OpenMlsProvider>(ciphersuite: Ciphersuite) {
    let policy = PastEpochDeletionPolicy::KeepAll;
    let (provider, signer, mut alice) = setup::<Provider>(ciphersuite, policy.clone());
    let mut growth = |joiners: usize| {
        for _ in 0..joiners {
            join(ciphersuite, b"Bob", (&provider, &signer, &mut alice), None);
        }
        let size = |group: &MlsGroup| {
            postcard::to_allocvec(group.message_secrets_store())
                .expect("error serializing")
                .len()
        };
        let before = size(&alice);
        apply_and_merge_commits(1, &provider, &signer, &mut alice, policy.clone());
        size(&alice) - before
    };
    // From 2 to 16 members adds three levels.
    assert!(growth(1) + 3 * 48 >= growth(14));
}

/// Data with the full member list of every epoch is still readable, in formats
/// that describe themselves and in formats that don't.
#[openmls_test::openmls_test]
fn earlier_storage_format_is_readable<Provider: OpenMlsProvider>(ciphersuite: Ciphersuite) {
    fn json(value: &impl serde::Serialize) -> Vec<u8> {
        serde_json::to_vec(value).expect("error serializing")
    }
    fn cbor(value: &impl serde::Serialize) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(value, &mut out).expect("error serializing");
        out
    }
    fn postcard(value: &impl serde::Serialize) -> Vec<u8> {
        postcard::to_allocvec(value).expect("error serializing")
    }

    let policy = PastEpochDeletionPolicy::MaxEpochs(5);
    let (provider, signer, mut alice) = setup::<Provider>(ciphersuite, policy.clone());
    let mut leaves: Vec<Vec<Member>> = vec![alice.members().collect()];
    let mut bob = join(ciphersuite, b"Bob", (&provider, &signer, &mut alice), None);
    leaves.push(alice.members().collect());
    let from_bob = bob
        .group
        .create_message(&bob.provider, &bob.signer, b"hi")
        .expect("error creating message");
    let leaf = bob.group.own_leaf_index();
    join(
        ciphersuite,
        b"Carol",
        (&provider, &signer, &mut alice),
        Some(leaf),
    );

    let store = alice.message_secrets_store().clone();
    let earlier = store.as_earlier_version(&leaves);
    let read = |name: &str, bytes: &[u8]| -> MessageSecretsStore {
        match name {
            "json" => serde_json::from_slice(bytes).expect("error deserializing"),
            "cbor" => ciborium::from_reader(bytes).expect("error deserializing"),
            _ => postcard::from_bytes(bytes).expect("error deserializing"),
        }
    };
    for (name, old, new) in [
        ("json", json(&earlier), json(&store)),
        ("cbor", cbor(&earlier), cbor(&store)),
        ("postcard", postcard(&earlier), postcard(&store)),
    ] {
        assert!(read(name, &new) == store, "{name}");

        let mut old = read(name, &old);
        assert_eq!(old.max_epochs, 5);
        for (epoch, leaves) in leaves.iter().enumerate() {
            for index in 0..3 {
                let index = LeafNodeIndex::new(index);
                let expected = leaves.iter().find(|m| m.index == index);
                // The current member must not be used for these epochs.
                let current = alice.public_group().treesync().leaf(index);
                let found =
                    old.past_member(epoch as u64, index, current.map(CredentialWithKey::from));
                assert!(found == expected.map(CredentialWithKey::from), "{name}");
            }
        }

        // It stays readable once it has been written again.
        let again = match name {
            "cbor" => cbor(&old),
            "postcard" => postcard(&old),
            _ => json(&old),
        };
        assert!(read(name, &again) == old, "{name}");
        old.resize(&PastEpochDeletionPolicy::MaxEpochs(1));
        assert_eq!(old.past_epochs(), [1]);
    }

    // A storage provider may return the fields in any order.
    for bytes in [json(&earlier), json(&store)] {
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("not json");
        let fields = value.as_object().expect("not an object");
        assert_eq!(fields.len(), 3);
        let fields: Vec<_> = fields.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let object = format!("{{{}}}", order.map(|i| fields[i].as_str()).join(","));
            assert!(
                read("json", object.as_bytes()) == read("json", &bytes),
                "{order:?}"
            );
        }
    }

    // A group stored by an earlier version carries on.
    let store = read("postcard", &postcard(&earlier));
    provider
        .storage()
        .write_message_secrets(alice.group_id(), &store)
        .expect("error writing message secrets");
    let mut alice = MlsGroup::load(provider.storage(), alice.group_id())
        .expect("error loading group")
        .expect("no group for id");
    apply_and_merge_commits(1, &provider, &signer, &mut alice, policy);
    assert_eq!(sender_of(&mut alice, &provider, from_bob), b"Bob");
}
