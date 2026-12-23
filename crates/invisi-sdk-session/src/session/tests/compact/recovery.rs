use super::*;

fn fresh_public(base: &WalletSession) -> Arc<crate::public_history::PublicHistory> {
    use crate::public_history::*;
    let store = Arc::new(
        PublicHistoryStore::new(
            Arc::new(MemoryAtomicRecords::default()),
            Retention::default(),
        )
        .unwrap(),
    );
    Arc::new(
        PublicHistory::new(
            store,
            base.public_history.as_ref().unwrap().scope.clone(),
            base.source.clone(),
        )
        .unwrap(),
    )
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_reset_restores_cold_payment_before_the_first_page() {
    let h = harness();
    h.source.compact_finalized.store(10, Ordering::SeqCst);
    h.chain.height.store(12, Ordering::SeqCst);
    h.source.indexed_height.store(12, Ordering::SeqCst);
    let note = project(&h.source.receipt.lock().unwrap());
    let (base, script) = session(
        &h,
        true,
        vec![(
            request(0, 12, "backward"),
            page(0, 12, "backward", vec![note.clone()]),
        )],
    );
    let path = std::env::temp_dir().join(format!("invisi-{}.sqlite", uuid::Uuid::new_v4()));
    let open = || {
        let records = Arc::new(sqlite::SQLiteRecords::open(&path).unwrap());
        WalletSession::connect_with_public_history(
            base.invisi.clone(),
            base.wallet.clone(),
            Arc::new(RecordWalletStore::with_recent_records(records, [17; 32], 0).unwrap()),
            base.source.clone(),
            "compact-rollback",
            fresh_public(&base),
        )
        .unwrap()
    };
    let s = open();
    let decryptor = AppDecryptor::default();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    let pending = s.prepare_transfer(transfer(&h)).unwrap();
    let mut state = s.snapshot().unwrap();
    let op = state.operations.get_mut(pending.id()).unwrap();
    op.transaction_hash = Some(B256::with_last_byte(42));
    op.externalized = true;
    op.status = OperationStatus::Confirmed;
    op.resolved_at = Some(block(12));
    op.broadcaster_submission_id = Some("existing-submission".into());
    let input = state.notes.get_mut(&h.commitment).unwrap();
    input.spent = true;
    input.reserved_by = None;
    s.commit(state).unwrap();
    assert!(s.snapshot().unwrap().operations.is_empty());
    let id = pending.id().to_owned();
    drop(pending);
    drop(s);
    h.chain.fork_from.store(11, Ordering::SeqCst);
    let mut tip = page(11, 12, "backward", vec![]);
    tip["covered"]["endHash"] = json!(h.chain.current_block(12).hash);
    tip["nextCursor"] = json!("continue");
    script
        .lock()
        .unwrap()
        .push_back((request(0, 12, "backward"), tip));
    let s = open();
    let cancel = CancellationToken::default();
    let interrupted = s.scan_with_progress(
        &decryptor,
        ScanOptions {
            reset: true,
            ..Default::default()
        },
        &cancel,
        |_| {
            let state = s.snapshot()?;
            assert_eq!(state.operations[&id].status, OperationStatus::Reorged);
            assert!(state.operations[&id].compact_reconciliation_only);
            assert!(!state.notes.contains_key(&h.commitment));
            cancel.cancel();
            Ok(())
        },
    );
    assert!(interrupted.unwrap_err().contains("cancelled"));
    drop(s);
    script.lock().unwrap().push_back((
        request(0, 10, "backward"),
        page(0, 10, "backward", vec![note]),
    ));
    let s = open();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    drop(s);
    let s = open();
    let state = s.snapshot().unwrap();
    assert_eq!(state.notes[&h.commitment].reserved_by.as_ref(), Some(&id));
    assert!(s.prepare_transfer(transfer(&h)).is_err());
    let op = &state.operations[&id];
    assert_eq!(op.status, OperationStatus::Reorged);
    assert_eq!(
        op.broadcaster_submission_id.as_deref(),
        Some("existing-submission")
    );
    assert!(op.compact_reconciliation_only);
    drop(s);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn abandoning_a_conflicting_draft_preserves_the_external_lock_in_either_journal_order() {
    for old_first in [true, false] {
        let h = harness();
        h.source.compact_finalized.store(10, Ordering::SeqCst);
        h.chain.height.store(12, Ordering::SeqCst);
        h.source.indexed_height.store(12, Ordering::SeqCst);
        let note = project(&h.source.receipt.lock().unwrap());
        let (base, script) = session(
            &h,
            true,
            vec![(
                request(0, 12, "backward"),
                page(0, 12, "backward", vec![note]),
            )],
        );
        let records = Arc::new(MemoryAtomicRecords::default());
        let reopen = || {
            WalletSession::connect_with_public_history(
                base.invisi.clone(),
                base.wallet.clone(),
                Arc::new(
                    RecordWalletStore::with_recent_records(records.clone(), [19; 32], 0).unwrap(),
                ),
                base.source.clone(),
                "locks",
                base.public_history.clone().unwrap(),
            )
            .unwrap()
        };
        let s = reopen();
        let decryptor = AppDecryptor::default();
        s.scan(&decryptor, ScanOptions::default()).unwrap();
        let pending = s.prepare_transfer(transfer(&h)).unwrap();
        let mut state = s.snapshot().unwrap();
        let mut op = state.operations.remove(pending.id()).unwrap();
        op.transaction_hash = Some(B256::with_last_byte(42));
        op.externalized = true;
        op.status = OperationStatus::Reverted;
        op.resolved_at = Some(block(12));
        let id = if old_first {
            "00000000-0000-4000-8000-000000000001"
        } else {
            "ffffffff-ffff-4fff-bfff-ffffffffffff"
        }
        .to_string();
        op.id = id.clone();
        state.operations.insert(id.clone(), op);
        state.notes.get_mut(&h.commitment).unwrap().reserved_by = None;
        s.commit(state).unwrap();
        let b = s.prepare_transfer(transfer(&h)).unwrap();
        let id2 = b.id().to_owned();
        assert_eq!(id2 > id, old_first);
        drop(b);
        h.chain.fork_from.store(11, Ordering::SeqCst);
        replacement(&h, &script, 11, 12, "forward");
        s.scan(&decryptor, ScanOptions::default()).unwrap();
        let state = s.snapshot().unwrap();
        assert_eq!(state.operations[&id].status, OperationStatus::Reorged);
        assert_eq!(
            state.notes[&h.commitment].reserved_by.as_deref(),
            Some(id2.as_str())
        );
        let s = reopen();
        if old_first {
            let mut b = s.resume(&id2, Some(&Backend)).unwrap();
            assert!(b
                .calldata(Address::ZERO)
                .unwrap_err()
                .contains("another outstanding operation"));
            b.abandon().unwrap();
        } else {
            s.abandon_operation(&id2, None).unwrap();
        }
        let s = reopen();
        let state = s.snapshot().unwrap();
        assert_eq!(state.notes[&h.commitment].reserved_by.as_ref(), Some(&id));
        assert!(s.prepare_transfer(transfer(&h)).is_err());
        // A wallet opened from a previous client may already have lost the
        // visible owner. The journal alone must protect the first balance read.
        let mut damaged = state;
        damaged.notes.get_mut(&h.commitment).unwrap().reserved_by = None;
        s.store
            .compare_and_swap(&s.scope.key(), damaged.revision, damaged)
            .unwrap();
        let s = reopen();
        assert_eq!(
            s.balance(transfer(&h).token).unwrap().available,
            Some(U256::ZERO)
        );
    }
}
#[test]
fn two_externalized_claims_survive_consecutive_forks_and_independent_expiry() {
    let h = harness();
    h.source.compact_finalized.store(10, Ordering::SeqCst);
    h.chain.height.store(12, Ordering::SeqCst);
    h.source.indexed_height.store(12, Ordering::SeqCst);
    let note = project(&h.source.receipt.lock().unwrap());
    let (s, script) = session(
        &h,
        true,
        vec![(
            request(0, 12, "backward"),
            page(0, 12, "backward", vec![note]),
        )],
    );
    let decryptor = AppDecryptor::default();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    let payment = s.prepare_transfer(transfer(&h)).unwrap();
    let first = payment.id();
    let mut state = s.snapshot().unwrap();
    let original = state.operations.get_mut(first).unwrap();
    original.externalized = true;
    original.transaction_hash = Some(B256::with_last_byte(41));
    original.status = OperationStatus::Reverted;
    original.resolved_at = Some(block(12));
    s.commit(state).unwrap();
    let retry = s.prepare_transfer(transfer(&h)).unwrap();
    let second = retry.id();
    let mut state = s.snapshot().unwrap();
    let newer = state.operations.get_mut(second).unwrap();
    newer.externalized = true;
    newer.transaction_hash = Some(B256::with_last_byte(42));
    newer.status = OperationStatus::Submitted;
    newer.deadline = block(11).timestamp;
    s.commit(state).unwrap();
    for fork in [11, 0] {
        h.chain.fork_from.store(fork, Ordering::SeqCst);
        replacement(&h, &script, 11, 12, "forward");
        s.scan(&decryptor, ScanOptions::default()).unwrap();
        let state = s.snapshot().unwrap();
        for id in [first, second] {
            assert_eq!(state.operations[id].status, OperationStatus::Reorged);
            assert!(state.operations[id].compact_reconciliation_only);
        }
        assert!(s.scan_status().unwrap().is_synced);
        assert!(s.prepare_transfer(transfer(&h)).is_err());
        s.expire_operation(second).unwrap();
        s.scan(&decryptor, ScanOptions::default()).unwrap();
        let state = s.snapshot().unwrap();
        assert_eq!(state.operations[second].status, OperationStatus::Expired);
        assert_eq!(
            state.notes[&h.commitment].reserved_by.as_deref(),
            Some(first)
        );
        assert!(s.prepare_transfer(transfer(&h)).is_err());
    }
    assert!(script.lock().unwrap().is_empty());
}

enum Recovery {
    Tail,
    FreshReset,
    FreshHandle,
    PrefetchReset,
    PrefetchHandle,
    SiblingHandle,
    SameChainReset,
    OfflineLag,
    OfflineDetached,
    OfflineConflict,
}

#[test]
fn lost_broadcaster_ack_on_compact_fork_is_read_only_after_resume() {
    check_handoff(Recovery::Tail);
}
#[test]
fn new_cache_with_same_generation_cannot_hide_a_detached_handoff() {
    check_handoff(Recovery::FreshReset);
}
#[test]
fn retry_before_first_scan_on_a_replacement_cache_checks_the_private_branch() {
    check_handoff(Recovery::FreshHandle);
}
#[test]
fn receipt_prefetch_before_reset_keeps_the_handoff_read_only() {
    check_handoff(Recovery::PrefetchReset);
}
#[test]
fn receipt_prefetch_fences_an_old_operation_without_a_balance_read() {
    check_handoff(Recovery::PrefetchHandle);
}
#[test]
fn sibling_rewind_fences_an_old_handle_before_transport() {
    check_handoff(Recovery::SiblingHandle);
}
#[test]
fn reset_without_a_fork_preserves_idempotent_retry() {
    check_handoff(Recovery::SameChainReset);
}
#[test]
fn offline_reset_retains_the_prior_anchor_until_verified() {
    check_handoff(Recovery::OfflineLag);
}
#[test]
fn online_resume_after_offline_reset_detects_a_detached_handoff() {
    check_handoff(Recovery::OfflineDetached);
}
#[test]
fn offline_reset_with_a_conflicting_header_fences_the_handoff_immediately() {
    check_handoff(Recovery::OfflineConflict);
}
fn check_handoff(case: Recovery) {
    use Recovery::*;
    let h = harness();
    h.source.compact_finalized.store(10, Ordering::SeqCst);
    let (s, script) = session(&h, true, vec![first(&h)]);
    let decryptor = AppDecryptor::default();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    let (client, replies) = refusal_client(&h, Value::Null, false);
    let op = refusal_credit_operation(&h, &s, "initial");
    let mut operation = quote_and_prove_refusal_operation(&h, op, &client);
    let id = operation.id().to_owned();
    assert!(client
        .submit(&mut operation, h.chain.as_ref())
        .unwrap_err()
        .contains("lost RPC response"));
    drop(operation);
    let original = s.snapshot().unwrap().operations[&id].clone();
    assert!(original.externalized && original.broadcaster_submission_id.is_none());
    assert_eq!(original.snapshot.anchor().number, 10);
    h.chain.height.store(12, Ordering::SeqCst);
    h.source.indexed_height.store(12, Ordering::SeqCst);
    replacement(&h, &script, 11, 12, "forward");
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    // A normal explicit retry still uses the frozen idempotent request.
    replies.lock().unwrap().push_back(Value::Null);
    let mut retry = s.resume(&id, Some(&Backend)).unwrap();
    assert!(client
        .submit(&mut retry, h.chain.as_ref())
        .unwrap_err()
        .contains("lost RPC response"));
    assert!(replies.lock().unwrap().is_empty());
    replies.lock().unwrap().push_back(Value::Null);
    if !matches!(case, SameChainReset | OfflineLag) {
        h.chain.fork_from.store(11, Ordering::SeqCst);
    }
    let history = s.public_history.clone().unwrap();
    let prior = history.snapshot().unwrap().generation;
    if matches!(case, PrefetchHandle | PrefetchReset) {
        assert!(history
            .sync(PublicSyncOptions::default(), &CancellationToken::default())
            .is_err());
    }
    if matches!(case, SiblingHandle) {
        let sibling = WalletSession::connect_with_public_history(
            s.invisi.clone(),
            s.wallet.clone(),
            Arc::new(MemoryWalletStore::default()),
            s.source.clone(),
            "other-account",
            history.clone(),
        )
        .unwrap();
        replacement(&h, &script, 0, 12, "backward");
        sibling.scan(&decryptor, ScanOptions::default()).unwrap();
    }
    if matches!(case, PrefetchHandle | SiblingHandle) {
        assert!(history.snapshot().unwrap().generation > prior);
        let err = client.submit(&mut retry, h.chain.as_ref()).unwrap_err();
        assert!(err.contains("stale operation handle"), "{err}");
        assert_eq!(replies.lock().unwrap().len(), 1);
        return;
    }
    let s = if matches!(
        case,
        FreshReset | FreshHandle | SameChainReset | OfflineLag | OfflineDetached | OfflineConflict
    ) {
        s.clone().with_public_history(fresh_public(&s)).unwrap()
    } else {
        s
    };
    if matches!(case, FreshHandle) {
        let mut resumed = s.resume(&id, Some(&Backend)).unwrap();
        let err = client.submit(&mut resumed, h.chain.as_ref()).unwrap_err();
        assert!(err.contains("chain reorg"), "{err}");
        assert_eq!(replies.lock().unwrap().len(), 1);
        return;
    }
    if matches!(case, OfflineLag | OfflineDetached | OfflineConflict) {
        if !matches!(case, OfflineConflict) {
            h.source.indexed_height.store(10, Ordering::SeqCst);
        }
        s.public_history
            .as_ref()
            .unwrap()
            .sync(PublicSyncOptions::default(), &CancellationToken::default())
            .unwrap();
        h.chain.offline.store(true, Ordering::SeqCst);
        s.scan(
            &decryptor,
            ScanOptions {
                offline: true,
                reset: true,
                ..Default::default()
            },
        )
        .unwrap();
        h.chain.offline.store(false, Ordering::SeqCst);
        let mut resumed = s.resume(&id, Some(&Backend)).unwrap();
        let err = client.submit(&mut resumed, h.chain.as_ref()).unwrap_err();
        if matches!(case, OfflineConflict) {
            assert!(err.contains("submission ID unknown"), "{err}");
        } else {
            assert!(err.contains("online branch verification"), "{err}");
        }
        assert_eq!(replies.lock().unwrap().len(), 1);
        h.source.indexed_height.store(12, Ordering::SeqCst);
        s.scan_with_receipts(
            &decryptor,
            ScanOptions::default(),
            &CancellationToken::default(),
            |_| Ok(()),
        )
        .unwrap();
    } else {
        let reset = !matches!(case, Tail);
        if reset {
            replacement(&h, &script, 0, 12, "backward");
        } else {
            replacement(&h, &script, 11, 12, "forward");
        }
        s.scan(
            &decryptor,
            ScanOptions {
                reset,
                ..Default::default()
            },
        )
        .unwrap();
    }
    let mut resumed = s.resume(&id, Some(&Backend)).unwrap();
    let err = client.submit(&mut resumed, h.chain.as_ref()).unwrap_err();
    if matches!(case, SameChainReset | OfflineLag) {
        assert!(err.contains("lost RPC response"), "{err}");
        assert!(replies.lock().unwrap().is_empty());
        return;
    }
    assert!(err.contains("submission ID unknown"), "{err}");
    let op = s.snapshot().unwrap().operations[&id].clone();
    assert!(op.externalized);
    assert_eq!(op.call, original.call);
    assert_eq!(op.broadcaster_id, original.broadcaster_id);
    assert_eq!(replies.lock().unwrap().len(), 1);
    assert!(s.abandon_operation(&id, None).is_err());
}

#[test]
fn receipt_prefetch_retains_the_verified_rollback_checkpoint() {
    let h = harness();
    h.source.compact_finalized.store(7, Ordering::SeqCst);
    let (s, script) = session(&h, true, vec![first(&h)]);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    h.chain.fork_from.store(8, Ordering::SeqCst);
    let public = s.public_history.clone().unwrap();
    assert!(public
        .sync(PublicSyncOptions::default(), &CancellationToken::default())
        .is_err());
    let state = s.snapshot().unwrap();
    assert_eq!(state.discovery_through, Some(block(7)));
    assert_eq!(state.compact_checkpoint, Some(block(7)));
    assert!(!state.invalidated);
    replacement(&h, &script, 8, 10, "forward");
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert!(s.scan_status().unwrap().is_synced);
}

#[test]
fn lower_index_never_hides_the_wallet_target_after_receipt_prefetch_or_cache_replacement() {
    let h = harness();
    let (s, _) = session(
        &h,
        true,
        vec![(request(0, 10, "backward"), page(0, 7, "backward", vec![]))],
    );
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert!(!s.scan_status().unwrap().is_synced);
    h.source.indexed_height.store(7, Ordering::SeqCst);
    let public = s.public_history.clone().unwrap();
    public
        .sync(PublicSyncOptions::default(), &CancellationToken::default())
        .unwrap();
    assert_eq!(s.scan_status().unwrap().indexed_height, Some(10));
    assert_eq!(
        s.scan_status_with_receipts().unwrap().indexed_height,
        Some(7)
    );
    assert!(!s.scan_status().unwrap().is_synced);
    let s = s.clone().with_public_history(fresh_public(&s)).unwrap();
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let status = s.scan_status().unwrap();
    assert_eq!(status.indexed_height, Some(10));
    assert_eq!(status.unscanned_ranges.len(), 1);
    assert_eq!(
        (
            status.unscanned_ranges[0].from_block,
            status.unscanned_ranges[0].to_block
        ),
        (8, 10)
    );
    assert!(!status.is_synced);
}

#[test]
fn an_empty_first_poll_retains_its_target_without_inventing_coverage() {
    let h = harness();
    let mut pending = page(0, 10, "backward", vec![]);
    pending["covered"] = Value::Null;
    let (s, _) = session(
        &h,
        true,
        vec![
            (request(0, 10, "backward"), pending),
            (request(0, 7, "backward"), page(0, 7, "backward", vec![])),
        ],
    );
    let decryptor = AppDecryptor::default();
    assert_eq!(
        s.scan(&decryptor, ScanOptions::default()).unwrap_err(),
        COMPACT_HISTORY_PENDING
    );
    let s = s.clone().with_public_history(fresh_public(&s)).unwrap();
    let status = s.scan_status().unwrap();
    assert_eq!(status.indexed_height, Some(10));
    assert!(status.account_through.is_none() && !status.is_synced);
    h.source.indexed_height.store(7, Ordering::SeqCst);
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    assert_eq!(s.scan_status().unwrap().indexed_height, Some(10));
    assert!(!s.scan_status().unwrap().is_synced);
}

#[test]
fn higher_authenticated_target_survives_an_empty_poll_and_cache_loss() {
    let h = harness();
    let mut pending = page(11, 12, "forward", vec![]);
    pending["covered"] = Value::Null;
    let (s, _) = session(
        &h,
        true,
        vec![first(&h), (request(11, 12, "forward"), pending)],
    );
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    h.source.indexed_height.store(12, Ordering::SeqCst);
    h.chain.height.store(12, Ordering::SeqCst);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let s = s.clone().with_public_history(fresh_public(&s)).unwrap();
    h.source.indexed_height.store(10, Ordering::SeqCst);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert_eq!(s.scan_status().unwrap().indexed_height, Some(12));
    assert!(!s.scan_status().unwrap().is_synced);
}

#[test]
fn confirmed_fork_allows_replacing_the_old_target_and_a_second_rewind() {
    let h = harness();
    h.source.compact_finalized.store(7, Ordering::SeqCst);
    let (s, script) = session(&h, true, vec![first(&h)]);
    let decryptor = AppDecryptor::default();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    h.chain.fork_from.store(8, Ordering::SeqCst);
    h.source.indexed_height.store(8, Ordering::SeqCst);
    replacement(&h, &script, 8, 8, "forward");
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    assert_eq!(
        s.snapshot().unwrap().compact_indexed_head,
        Some(h.chain.current_block(8))
    );
    assert!(s.scan_status().unwrap().is_synced);
    assert_eq!(s.snapshot().unwrap().public_history_generation, Some(2));
    let s = s.clone().with_public_history(fresh_public(&s)).unwrap();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    assert_eq!(s.snapshot().unwrap().public_history_generation, Some(1));
    assert!(s.scan_status().unwrap().is_synced);
    h.chain.fork_from.store(0, Ordering::SeqCst);
    h.source.indexed_height.store(10, Ordering::SeqCst);
    replacement(&h, &script, 8, 10, "forward");
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    assert!(s.scan_status().unwrap().is_synced);
    assert_eq!(s.snapshot().unwrap().compact_indexed_head, Some(block(10)));
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn receipt_prefetch_cannot_replace_conflicting_compact_finality() {
    let h = harness();
    h.source.compact_finalized.store(8, Ordering::SeqCst);
    let (s, _) = session(&h, true, vec![first(&h)]);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let history = s.public_history.as_ref().unwrap();
    let before = history.snapshot().unwrap();
    h.chain.fork_from.store(8, Ordering::SeqCst);
    let error = history
        .sync(PublicSyncOptions::default(), &CancellationToken::default())
        .unwrap_err();
    assert!(error.contains("finalized checkpoint conflict"));
    let after = history.snapshot().unwrap();
    assert_eq!(before.revision, after.revision);
    assert_eq!(before.finalized_head, after.finalized_head);
}

#[test]
fn a_new_trusted_wallet_reports_compact_progress_on_a_shared_cache() {
    let h = harness();
    let (s, _) = session(&h, true, vec![first(&h)]);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let sibling = WalletSession::connect_with_public_history(
        s.invisi.clone(),
        s.wallet.clone(),
        Arc::new(MemoryWalletStore::default()),
        s.source.clone(),
        "sibling",
        s.public_history.clone().unwrap(),
    )
    .unwrap();
    let status = sibling.scan_status().unwrap();
    assert!(status.compact_history && !status.is_synced);
    assert!(status.account_through.is_none());
    assert_eq!(status.indexed_height, Some(10));
    assert!(!sibling.scan_status_with_receipts().unwrap().compact_history);
}

#[test]
fn a_longer_receipt_range_cannot_hide_a_detached_compact_endpoint_at_new_finality() {
    use crate::public_history::PublicHistoryPage;
    let h = harness();
    h.source.compact_finalized.store(7, Ordering::SeqCst);
    let (s, script) = session(&h, true, vec![first(&h)]);
    let decryptor = AppDecryptor::default();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    let history = s.public_history.clone().unwrap();
    // A second reader finished acquiring a receipt interval across the fork.
    // The combined range ends at 12, concealing the old compact hash at 10.
    h.chain.fork_from.store(8, Ordering::SeqCst);
    h.chain.height.store(12, Ordering::SeqCst);
    h.source.indexed_height.store(12, Ordering::SeqCst);
    let branch = PublicHistoryPage {
        from_block: 0,
        block: h.chain.current_block(12),
        headers: (0..=12).map(|n| h.chain.current_block(n)).collect(),
        receipts: vec![],
        memberships: vec![],
        verified_positions: vec![],
    };
    history.store.append(&history.scope, branch, 1).unwrap();
    h.source.compact_finalized.store(10, Ordering::SeqCst);
    let sibling = WalletSession::connect_with_public_history(
        s.invisi.clone(),
        s.wallet.clone(),
        Arc::new(MemoryWalletStore::default()),
        s.source.clone(),
        "sibling",
        history.clone(),
    )
    .unwrap();
    replacement(&h, &script, 0, 12, "backward");
    sibling.scan(&decryptor, ScanOptions::default()).unwrap();
    let current = history.snapshot().unwrap();
    assert_eq!(current.generation, 2);
    assert_eq!(current.finalized_head, Some(h.chain.current_block(10)));
    assert_eq!(s.snapshot().unwrap().discovery_through, Some(block(7)));
    replacement(&h, &script, 8, 12, "forward");
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    assert!(s.scan_status().unwrap().is_synced);
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn receipt_reset_preserves_idempotent_retry_but_replacement_branch_stops_transport() {
    for compact in [false, true] {
        let h = harness();
        h.source.compact_finalized.store(10, Ordering::SeqCst);
        let (s, script) = session(&h, compact, if compact { vec![first(&h)] } else { vec![] });
        let d = AppDecryptor::default();
        s.scan(&d, ScanOptions::default()).unwrap();
        let (client, replies) = refusal_client(&h, Value::Null, false);
        let op = refusal_credit_operation(&h, &s, "initial");
        let mut operation = quote_and_prove_refusal_operation(&h, op, &client);
        let id = operation.id().to_owned();
        assert!(client
            .submit(&mut operation, h.chain.as_ref())
            .unwrap_err()
            .contains("lost RPC response"));
        let original = s.snapshot().unwrap().operations[&id].clone();
        drop(operation);
        h.chain.height.store(12, Ordering::SeqCst);
        h.source.indexed_height.store(12, Ordering::SeqCst);
        if compact {
            replacement(&h, &script, 11, 12, "forward");
        }
        s.scan(&d, ScanOptions::default()).unwrap();
        s.scan_with_receipts(
            &d,
            ScanOptions {
                reset: true,
                ..Default::default()
            },
            &CancellationToken::default(),
            |_| Ok(()),
        )
        .unwrap();
        let state = s.snapshot().unwrap();
        assert!(!state.compact_history);
        assert_eq!(state.observed_through, Some(block(12)));
        let mut retry = s.resume(&id, Some(&Backend)).unwrap();
        replies.lock().unwrap().push_back(Value::Null);
        assert!(client
            .submit(&mut retry, h.chain.as_ref())
            .unwrap_err()
            .contains("lost RPC response"));
        assert!(replies.lock().unwrap().is_empty());
        assert_eq!(s.snapshot().unwrap().operations[&id].call, original.call);

        // The authorization at 10 still matches. The later wallet endpoint does not.
        h.chain.fork_from.store(11, Ordering::SeqCst);
        let s = s.clone().with_public_history(fresh_public(&s)).unwrap();
        replies.lock().unwrap().push_back(Value::Null);
        let mut retry = s.resume(&id, Some(&Backend)).unwrap();
        assert!(client
            .submit(&mut retry, h.chain.as_ref())
            .unwrap_err()
            .contains("chain reorg"));
        let op = s.snapshot().unwrap().operations[&id].clone();
        assert_eq!(op.status, OperationStatus::Reorged);
        assert!(op.externalized && op.compact_reconciliation_only);
        assert_eq!(op.call, original.call);
        assert_eq!(op.broadcaster_id, original.broadcaster_id);
        assert!(s.abandon_operation(&id, None).is_err());
        let mut retry = s.resume(&id, Some(&Backend)).unwrap();
        assert!(client
            .submit(&mut retry, h.chain.as_ref())
            .unwrap_err()
            .contains("submission ID unknown"));
        assert_eq!(replies.lock().unwrap().len(), 1);
        assert!(script.lock().unwrap().is_empty());
    }
}

fn offline_receipt_wallet(h: &Harness) -> (WalletSession, Script) {
    h.chain.height.store(12, Ordering::SeqCst);
    h.source.indexed_height.store(12, Ordering::SeqCst);
    h.source.compact_finalized.store(10, Ordering::SeqCst);
    h.source.receipt.lock().unwrap().block = block(50);
    let (s, script) = session(
        h,
        true,
        vec![(request(0, 12, "backward"), page(0, 12, "backward", vec![]))],
    );
    let d = AppDecryptor::default();
    s.scan(&d, ScanOptions::default()).unwrap();
    s.public_history
        .as_ref()
        .unwrap()
        .sync(PublicSyncOptions::default(), &CancellationToken::default())
        .unwrap();
    h.chain.offline.store(true, Ordering::SeqCst);
    s.scan(
        &d,
        ScanOptions {
            offline: true,
            reset: true,
            ..Default::default()
        },
    )
    .unwrap();
    h.chain.offline.store(false, Ordering::SeqCst);
    let state = s.snapshot().unwrap();
    assert!(!state.compact_history);
    assert_eq!(state.discovery_through, Some(block(12)));
    assert_eq!(state.compact_checkpoint, Some(block(10)));
    assert!(state.observed_through.is_none());
    h.chain.height.store(13, Ordering::SeqCst);
    h.source.indexed_height.store(13, Ordering::SeqCst);
    (s, script)
}

#[test]
fn receipt_increment_after_offline_rebuild_checks_old_endpoint_before_merging() {
    for fork in [false, true] {
        let h = harness();
        let (s, script) = offline_receipt_wallet(&h);
        if fork {
            h.chain.fork_from.store(11, Ordering::SeqCst);
        }
        let received = h.chain.current_block(if fork { 12 } else { 13 });
        h.source.receipt.lock().unwrap().block = received.clone();
        let s = s.clone().with_public_history(fresh_public(&s)).unwrap();
        let scan = |reset| {
            s.scan_with_receipts(
                &AppDecryptor::default(),
                ScanOptions {
                    reset,
                    ..Default::default()
                },
                &CancellationToken::default(),
                |_| Ok(()),
            )
        };
        if fork {
            assert!(scan(false).unwrap_err().contains("rebuild required"));
            let status = s.scan_status_with_receipts().unwrap();
            assert!(status.invalidated && !status.is_synced);
            assert!(status.account_through.is_none());
            assert!(s.snapshot().unwrap().notes.is_empty());
        }
        assert_eq!(scan(fork).unwrap().notes, 1);
        let state = s.snapshot().unwrap();
        assert_eq!(state.notes[&h.commitment].block, received);
        assert_eq!(state.discovery_through, Some(h.chain.current_block(13)));
        assert!(s.scan_status_with_receipts().unwrap().is_synced);
        assert_eq!(scan(false).unwrap().notes, 0);
        assert_eq!(s.snapshot().unwrap().notes.len(), 1);
        assert!(script.lock().unwrap().is_empty());
    }
}

#[test]
fn compact_scan_rejects_detached_offline_receipt_coverage_with_or_without_original_cache() {
    for replace in [false, true] {
        let h = harness();
        let (s, script) = offline_receipt_wallet(&h);
        h.chain.fork_from.store(11, Ordering::SeqCst);
        h.source.receipt.lock().unwrap().block = h.chain.current_block(12);
        let s = if replace {
            s.clone().with_public_history(fresh_public(&s)).unwrap()
        } else {
            s
        };
        assert!(s
            .scan(&AppDecryptor::default(), ScanOptions::default())
            .is_err());
        assert!(!s.scan_status().unwrap().is_synced);
        assert!(s.snapshot().unwrap().notes.is_empty());
        assert!(script.lock().unwrap().is_empty());
    }
}

#[test]
fn interrupted_rebuild_replaces_the_boundary_only_with_its_first_committed_page() {
    for compact in [false, true] {
        let h = harness();
        let (s, script) = session(&h, compact, if compact { vec![first(&h)] } else { vec![] });
        let d = AppDecryptor::default();
        s.scan(&d, ScanOptions::default()).unwrap();
        assert_eq!(s.scan_status().unwrap().recovery_boundary, 0);
        h.chain.height.store(20, Ordering::SeqCst);
        h.source.indexed_height.store(20, Ordering::SeqCst);
        if compact {
            let mut tip = page(13, 20, "backward", vec![]);
            tip["nextCursor"] = json!("continue");
            script
                .lock()
                .unwrap()
                .push_back((request(0, 20, "backward"), tip));
        } else {
            s.public_history
                .as_ref()
                .unwrap()
                .sync(
                    PublicSyncOptions {
                        from_block: Some(13),
                        page_size: 8,
                        ..Default::default()
                    },
                    &CancellationToken::default(),
                )
                .unwrap();
        }
        let cancel = CancellationToken::default();
        let error = s
            .scan_with_progress(
                &d,
                ScanOptions {
                    reset: true,
                    page_size: 8,
                    ..Default::default()
                },
                &cancel,
                |_| {
                    assert_eq!(s.scan_status()?.recovery_boundary, 13);
                    cancel.cancel();
                    Ok(())
                },
            )
            .unwrap_err();
        assert!(error.contains("cancelled"));
        let status = s.scan_status().unwrap();
        assert_eq!(status.recovery_boundary, 13);
        let progress = status.progress.unwrap();
        assert!(progress.recent.complete);
        assert_eq!(progress.recovery.scanned_blocks, 0);
        assert_eq!(progress.recovery.total_blocks, 13);
        assert_eq!(
            status.unscanned_ranges,
            vec![ScanRange {
                from_block: 0,
                to_block: 12,
                direction: "backward".into()
            }]
        );
        if compact {
            let note = project(&h.source.receipt.lock().unwrap());
            script.lock().unwrap().push_back((
                request(0, 12, "backward"),
                page(0, 12, "backward", vec![note]),
            ));
        }
        s.scan(&d, ScanOptions::default()).unwrap();
        let status = s.scan_status().unwrap();
        assert_eq!(status.recovery_boundary, 13);
        assert!(status.is_synced);
        assert_eq!(s.snapshot().unwrap().notes.len(), 1);
        assert!(script.lock().unwrap().is_empty());
    }
}

#[test]
fn archived_expiry_above_coverage_restores_the_lock_until_the_outcome_is_verified() {
    for (compact, fork) in [(true, true), (false, true), (true, false)] {
        let h = harness();
        h.source.compact_finalized.store(10, Ordering::SeqCst);
        let (base, script) = session(&h, compact, if compact { vec![first(&h)] } else { vec![] });
        let records = Arc::new(MemoryAtomicRecords::default());
        let reopen = || {
            WalletSession::connect_with_public_history(
                base.invisi.clone(),
                base.wallet.clone(),
                Arc::new(
                    RecordWalletStore::with_recent_records(records.clone(), [19; 32], 0).unwrap(),
                ),
                base.source.clone(),
                "locks",
                base.public_history.clone().unwrap(),
            )
            .unwrap()
        };
        let s = reopen();
        let d = AppDecryptor::default();
        s.scan(&d, ScanOptions::default()).unwrap();
        let mut opts = transfer(&h);
        opts.deadline = block(15).timestamp;
        let mut operation = s
            .prepare_transfer(opts)
            .unwrap()
            .prove(&Backend, false)
            .unwrap();
        let id = operation.id().to_owned();
        operation
            .calldata(h.session.wallet.owner_address())
            .unwrap();
        operation
            .track_transaction(B256::with_last_byte(8))
            .unwrap();
        h.chain.height.store(16, Ordering::SeqCst);
        s.expire_operation(&id).unwrap();
        drop(operation);
        drop(s);
        let s = reopen();
        assert_eq!(s.snapshot().unwrap().observed_through.unwrap(), block(10));
        assert!(s.snapshot().unwrap().operations.is_empty());

        assert_eq!(
            s.snapshot().unwrap().uncovered_outcomes,
            Some(vec![block(16)])
        );
        if !compact {
            // Existing encrypted manifests have no index of outlying resolutions.
            let mut legacy = s.snapshot().unwrap();
            legacy.uncovered_outcomes = None;
            s.store
                .compare_and_swap(&s.scope.key(), legacy.revision, legacy)
                .unwrap();
        }
        if fork {
            h.chain.fork_from.store(11, Ordering::SeqCst);
        }
        h.chain.height.store(14, Ordering::SeqCst);
        h.source.indexed_height.store(14, Ordering::SeqCst);
        if compact {
            replacement(&h, &script, 11, 14, "forward");
        }
        s.scan(&d, ScanOptions::default()).unwrap();
        let s = reopen();
        let state = s.snapshot().unwrap();
        let record = &state.operations[&id];
        assert_eq!(record.status, OperationStatus::Reorged);
        assert_eq!(record.transaction_hash, Some(B256::with_last_byte(8)));
        assert_eq!(
            record.pending_reset_check,
            Some((OperationStatus::Expired, block(16)))
        );
        assert_eq!(state.notes[&h.commitment].reserved_by.as_ref(), Some(&id));
        assert!(s.prepare_transfer(transfer(&h)).is_err());
        assert!(s.expire_operation(&id).is_err());

        h.chain.height.store(16, Ordering::SeqCst);
        h.source.indexed_height.store(16, Ordering::SeqCst);
        if compact {
            replacement(&h, &script, 15, 16, "forward");
        }
        s.scan(&d, ScanOptions::default()).unwrap();
        let s = reopen();
        let state = s.snapshot().unwrap();
        if fork {
            let record = &state.operations[&id];
            assert!(record.compact_reconciliation_only);
            assert!(record.pending_reset_check.is_none() && record.resolved_at.is_none());
            assert_eq!(state.notes[&h.commitment].reserved_by.as_ref(), Some(&id));
            assert!(s.prepare_transfer(transfer(&h)).is_err());
            s.expire_operation(&id).unwrap();
        }
        assert!(s.snapshot().unwrap().notes[&h.commitment]
            .reserved_by
            .is_none());
        let prior = s
            .history(None)
            .unwrap()
            .outgoing
            .into_iter()
            .find(|o| o.id == id)
            .unwrap();
        assert_eq!(prior.status, OperationStatus::Expired);
        assert!(s.prepare_transfer(transfer(&h)).is_ok());
        assert!(script.lock().unwrap().is_empty());
    }
}

#[test]
fn receipt_rebuild_cannot_erase_private_finality_on_a_fresh_cache() {
    let h = harness();
    h.source.compact_finalized.store(8, Ordering::SeqCst);
    let (s, script) = session(&h, true, vec![first(&h)]);
    let d = AppDecryptor::default();
    s.scan(&d, ScanOptions::default()).unwrap();
    let before = s.snapshot().unwrap();
    assert_eq!(before.compact_checkpoint, Some(block(8)));
    h.chain.fork_from.store(8, Ordering::SeqCst);
    h.source.receipt.lock().unwrap().block = h.chain.current_block(10);
    let s = s.clone().with_public_history(fresh_public(&s)).unwrap();
    let reset = ScanOptions {
        reset: true,
        ..Default::default()
    };
    assert!(s
        .scan(&d, reset.clone())
        .unwrap_err()
        .contains("finalized checkpoint conflict"));
    let scan =
        || s.scan_with_receipts(&d, reset.clone(), &CancellationToken::default(), |_| Ok(()));
    assert!(scan()
        .unwrap_err()
        .contains("finalized checkpoint conflict"));
    let after = s.snapshot().unwrap();
    assert_eq!(after.compact_checkpoint, before.compact_checkpoint);
    assert_eq!(after.revision, before.revision);
    assert_eq!(after.discovery_ranges, before.discovery_ranges);
    assert!(!s.scan_status_with_receipts().unwrap().is_synced);

    h.chain.fork_from.store(0, Ordering::SeqCst);
    h.source.receipt.lock().unwrap().block = block(10);
    scan().unwrap();
    let after = s.snapshot().unwrap();
    assert!(!after.compact_history);
    assert_eq!(after.compact_checkpoint, before.compact_checkpoint);
    assert!(s.scan_status_with_receipts().unwrap().is_synced);
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn first_pending_compact_poll_on_receipt_wallet_persists_target_across_cache_loss() {
    let h = harness();
    let mut pending = page(11, 12, "forward", vec![]);
    pending["covered"] = Value::Null;
    let (s, script) = session(&h, true, vec![(request(11, 12, "forward"), pending)]);
    let d = AppDecryptor::default();
    s.scan_with_receipts(
        &d,
        ScanOptions::default(),
        &CancellationToken::default(),
        |_| Ok(()),
    )
    .unwrap();
    h.source.indexed_height.store(12, Ordering::SeqCst);
    h.chain.height.store(12, Ordering::SeqCst);
    assert_eq!(
        s.scan_compact(&d, ScanOptions::default()).unwrap_err(),
        COMPACT_HISTORY_PENDING
    );
    assert_eq!(s.scan_status().unwrap().indexed_height, Some(12));
    let s = s.clone().with_public_history(fresh_public(&s)).unwrap();
    assert_eq!(s.scan_status().unwrap().indexed_height, Some(12));
    assert_eq!(s.snapshot().unwrap().discovery_through, Some(block(10)));
    assert!(!s.snapshot().unwrap().compact_history);
    h.source.indexed_height.store(11, Ordering::SeqCst);
    replacement(&h, &script, 11, 11, "forward");
    s.scan_compact(&d, ScanOptions::default()).unwrap();
    let status = s.scan_status().unwrap();

    assert_eq!(status.indexed_height, Some(12));
    assert!(!status.is_synced);
    assert_eq!(
        status.unscanned_ranges,
        vec![ScanRange {
            from_block: 12,
            to_block: 12,
            direction: "backward".into()
        }]
    );
    h.source.indexed_height.store(12, Ordering::SeqCst);
    replacement(&h, &script, 12, 12, "forward");
    s.scan_compact(&d, ScanOptions::default()).unwrap();
    assert!(s.scan_status().unwrap().is_synced);
    assert_eq!(s.snapshot().unwrap().notes.len(), 1);
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn future_compact_request_keeps_authenticated_goal_when_both_readers_lag() {
    let h = harness();
    h.chain.height.store(12, Ordering::SeqCst);
    h.source.indexed_height.store(12, Ordering::SeqCst);
    let (s, script) = session(&h, true, vec![]);
    let d = AppDecryptor::default();
    assert_eq!(
        s.scan(
            &d,
            ScanOptions {
                from_block: Some(13),
                ..Default::default()
            }
        )
        .unwrap_err(),
        COMPACT_HISTORY_PENDING
    );
    assert!(s.snapshot().unwrap().discovery_ranges.is_empty());
    let s = s.clone().with_public_history(fresh_public(&s)).unwrap();
    h.chain.height.store(11, Ordering::SeqCst);
    h.source.indexed_height.store(11, Ordering::SeqCst);
    replacement(&h, &script, 0, 11, "backward");
    s.scan(&d, ScanOptions::default()).unwrap();
    let status = s.scan_status().unwrap();
    assert_eq!(status.indexed_height, Some(12));
    assert!(!status.is_synced);
    assert_eq!(status.unscanned_ranges[0].from_block, 12);
    assert_eq!(s.snapshot().unwrap().compact_indexed_head, Some(block(12)));
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn offline_append_checks_the_join_against_the_private_endpoint() {
    for fork in [false, true] {
        let h = harness();
        let (s, _) = offline_receipt_wallet(&h);
        let s = s.clone().with_public_history(fresh_public(&s)).unwrap();
        if fork {
            h.chain.fork_from.store(11, Ordering::SeqCst);
        }
        s.public_history
            .as_ref()
            .unwrap()
            .sync(
                PublicSyncOptions {
                    from_block: Some(13),
                    ..Default::default()
                },
                &CancellationToken::default(),
            )
            .unwrap();
        h.chain.offline.store(true, Ordering::SeqCst);
        let before = s.snapshot().unwrap();
        let result = s.scan(
            &AppDecryptor::default(),
            ScanOptions {
                offline: true,
                ..Default::default()
            },
        );
        let after = s.snapshot().unwrap();
        assert!(after.observed_through.is_none());
        if fork {
            assert!(result
                .unwrap_err()
                .contains("cannot verify previous coverage"));
            assert_eq!(before.discovery_ranges, after.discovery_ranges);
            assert_eq!(before.revision, after.revision);
            assert!(!s.scan_status().unwrap().is_synced);
        } else {
            result.unwrap();
            assert_eq!(after.discovery_through, Some(block(13)));
        }
    }
}

#[test]
fn standalone_reader_blocks_frozen_retry_when_original_authorization_is_detached() {
    let h = harness();
    let (client, replies) = refusal_client(&h, Value::Null, false);
    let op = refusal_credit_operation(&h, &h.session, "initial");
    let mut operation = quote_and_prove_refusal_operation(&h, op, &client);
    let id = operation.id().to_owned();
    assert!(client
        .submit(&mut operation, h.chain.as_ref())
        .unwrap_err()
        .contains("lost RPC response"));
    assert!(h.session.public_history.is_none());
    h.chain.fork_from.store(10, Ordering::SeqCst);
    replies.lock().unwrap().push_back(Value::Null);
    let mut retry = h.session.resume(&id, None).unwrap();
    assert!(client
        .submit(&mut retry, h.chain.as_ref())
        .unwrap_err()
        .contains("chain reorg"));
    assert_eq!(replies.lock().unwrap().len(), 1);
    let state = h.session.snapshot().unwrap();
    assert!(state.operations[&id].compact_reconciliation_only);
    assert!(state.operations[&id].externalized);
}

#[test]
fn replacement_page_parent_fences_retry_even_when_native_reader_still_sees_old_branch() {
    use crate::public_history::PublicHistoryPage;
    let h = harness();
    let (s, _) = session(&h, true, vec![first(&h)]);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let (client, replies) = refusal_client(&h, Value::Null, false);
    let op = refusal_credit_operation(&h, &s, "initial");
    let mut operation = quote_and_prove_refusal_operation(&h, op, &client);
    let id = operation.id().to_owned();
    assert!(client
        .submit(&mut operation, h.chain.as_ref())
        .unwrap_err()
        .contains("lost RPC response"));
    for fork in [false, true] {
        let history = fresh_public(&s);
        if fork {
            h.chain.fork_from.store(10, Ordering::SeqCst);
        }
        let headers = (11..=14)
            .map(|n| h.chain.current_block(n))
            .collect::<Vec<_>>();
        h.chain.fork_from.store(0, Ordering::SeqCst);
        history
            .store
            .append(
                &history.scope,
                PublicHistoryPage {
                    from_block: 11,
                    block: headers.last().unwrap().clone(),
                    headers,
                    receipts: vec![],
                    memberships: vec![],
                    verified_positions: vec![],
                },
                1,
            )
            .unwrap();
        let other = s.clone().with_public_history(history).unwrap();
        let mut retry = other.resume(&id, None).unwrap();
        replies.lock().unwrap().push_back(Value::Null);
        let error = client.submit(&mut retry, h.chain.as_ref()).unwrap_err();
        if fork {
            assert!(error.contains("public history conflicts"), "{error}");
            assert!(s.snapshot().unwrap().operations[&id].compact_reconciliation_only);
            assert_eq!(replies.lock().unwrap().len(), 1);
        } else {
            assert!(error.contains("lost RPC response"), "{error}");
            assert!(replies.lock().unwrap().is_empty());
        }
    }
    let mut retry = s.resume(&id, None).unwrap();
    assert!(client
        .submit(&mut retry, h.chain.as_ref())
        .unwrap_err()
        .contains("submission ID unknown"));
    assert_eq!(replies.lock().unwrap().len(), 1);
}
