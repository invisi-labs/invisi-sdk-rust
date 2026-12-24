use super::*;

fn spent_block(h: &Harness, height: u64) -> Value {
    let token = sdk::word_address(h.note.token_address).unwrap();
    let params = abi::CrossTreeTransactParams {
        token,
        sources: vec![abi::InputSource {
            treeId: U256::from(1),
            merkleRoot: B256::with_last_byte(8),
        }],
        nullifiers: vec![sdk::field_word(h.note.nullifier().unwrap())],
        noteCommitments: vec![],
        withdrawalAddress: Address::ZERO,
        withdrawalAmount: U256::ZERO,
        deadline: U256::from(2000001000u64),
        feeRecipient: Address::ZERO,
        feeAmount: U256::ZERO,
    };
    let id = crate::protocol::note_operation_id(
        context().chain_id,
        core(),
        1,
        &params,
        Address::ZERO,
        U256::ZERO,
        &[],
    )
    .unwrap();
    let op = P::NoteOperation {
        operationId: id,
        token,
        kind: 1,
        outputCount: U256::ZERO,
        deadline: params.deadline,
        feeRecipient: Address::ZERO,
        feeAmount: U256::ZERO,
    };
    let transition = P::NoteStateTransition {
        operationId: id,
        sources: params.sources,
        nullifiers: params.nullifiers,
    };
    project(&CanonicalReceipt {
        transaction_hash: B256::with_last_byte(21),
        block: block(height),
        success: true,
        logs: vec![log(&op, 0), log(&transition, 1)],
    })
}

fn tip(h: &Harness, n: u64) {
    h.chain.height.store(n, Ordering::SeqCst);
    h.source.indexed_height.store(n, Ordering::SeqCst);
}

fn scan(s: &WalletSession, options: ScanOptions) -> Result<RefreshResult> {
    s.scan_compact_incremental(
        &AppDecryptor::default(),
        options,
        &CancellationToken::default(),
        |_| Ok(()),
    )
}

#[test]
fn empty_then_consumed_then_reorg_restores_exact_balance() {
    let h = harness();
    h.source.compact_finalized.store(10, Ordering::SeqCst);
    let (s, script) = session(&h, true, vec![first(&h)]);
    let token = sdk::word_address(h.note.token_address).unwrap();
    scan(&s, ScanOptions::default()).unwrap();
    assert_eq!(s.balance(token).unwrap().available, Some(h.note.amount));
    let count = h.chain.nullifier_reads.load(Ordering::SeqCst);
    assert!(count > 0);
    tip(&h, 14);
    script
        .lock()
        .unwrap()
        .push_back((request(11, 14, "forward"), page(11, 14, "forward", vec![])));
    scan(&s, ScanOptions::default()).unwrap();
    assert_eq!(h.chain.nullifier_reads.load(Ordering::SeqCst), count);
    assert_eq!(s.balance(token).unwrap().checked_through, Some(block(10)));
    assert_eq!(s.snapshot().unwrap().discovery_through, Some(block(14)));
    tip(&h, 15);
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(sdk::field_word(h.note.nullifier().unwrap()));
    script.lock().unwrap().push_back((
        request(15, 15, "forward"),
        page(15, 15, "forward", vec![spent_block(&h, 15)]),
    ));
    scan(&s, ScanOptions::default()).unwrap();
    assert_eq!(s.balance(token).unwrap().available, Some(U256::ZERO));
    assert_eq!(h.chain.nullifier_reads.load(Ordering::SeqCst), count + 1);
    h.chain.fork_from.store(15, Ordering::SeqCst);
    h.chain.spent.lock().unwrap().clear();
    replacement(&h, &script, 11, 15, "forward");
    scan(&s, ScanOptions::default()).unwrap();
    assert_eq!(s.balance(token).unwrap().available, Some(h.note.amount));
    assert!(s.scan_status().unwrap().is_synced);
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn late_receipt_after_restart_is_not_counted_again_and_history_drains() {
    let h = harness();
    tip(&h, 20);
    let nf = sdk::field_word(h.note.nullifier().unwrap());
    h.chain.spent.lock().unwrap().insert(nf);
    let (s, script) = session(
        &h,
        true,
        vec![(
            request(15, 20, "backward"),
            page(15, 20, "backward", vec![spent_block(&h, 19)]),
        )],
    );
    scan(
        &s,
        ScanOptions {
            from_block: Some(15),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(script.lock().unwrap().is_empty());
    let stored = s.snapshot().unwrap();
    assert!(stored.notes.is_empty());
    assert!(!s.scan_status().unwrap().is_synced);
    let raw = serde_json::to_value(&stored).unwrap();
    assert_eq!(raw["compactInventory"]["unmatched"][format!("{nf:#x}")], 19);
    drop(s);
    let output = project(&h.source.receipt.lock().unwrap());
    let (s, script) = session(
        &h,
        true,
        vec![(
            request(0, 14, "backward"),
            page(0, 14, "backward", vec![output]),
        )],
    );
    scan(&s, ScanOptions::default()).unwrap();
    assert!(script.lock().unwrap().is_empty());
    let state = s.snapshot().unwrap();
    assert!(state.notes[&h.commitment].spent);
    assert_eq!(state.discovery_through, Some(block(20)));
    assert_eq!(
        s.balance(sdk::word_address(h.note.token_address).unwrap())
            .unwrap()
            .available,
        Some(U256::ZERO)
    );
    assert!(s.scan_status().unwrap().is_synced);
    assert_eq!(
        serde_json::to_value(&state).unwrap()["compactInventory"]["unmatched"],
        json!({})
    );
}

#[test]
fn periodic_audit_repairs_an_unreported_spend() {
    let h = harness();
    let (s, script) = session(&h, true, vec![first(&h)]);
    scan(&s, ScanOptions::default()).unwrap();
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(sdk::field_word(h.note.nullifier().unwrap()));
    tip(&h, 330);
    script.lock().unwrap().push_back((
        request(11, 330, "forward"),
        page(11, 330, "forward", vec![]),
    ));
    scan(&s, ScanOptions::default()).unwrap();
    assert!(s.scan_status().unwrap().inventory_review_due);
    let before = s.snapshot().unwrap();
    assert_eq!(before.discovery_through, Some(block(330)));
    let cancel = CancellationToken::default();
    cancel.cancel();
    assert!(s
        .review_compact_inventory(&AppDecryptor::default(), &cancel)
        .is_err());
    assert_eq!(s.snapshot().unwrap().revision, before.revision);
    assert!(s
        .review_compact_inventory(&AppDecryptor::default(), &CancellationToken::default())
        .unwrap());
    assert!(!s.scan_status().unwrap().inventory_review_due);
    assert_eq!(
        s.snapshot().unwrap().discovery_through,
        before.discovery_through
    );
    assert!(s.snapshot().unwrap().notes[&h.commitment].spent);
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn missed_spend_is_still_rejected_by_live_payment_preparation() {
    let h = harness();
    let (s, _) = session(&h, true, vec![first(&h)]);
    scan(&s, ScanOptions::default()).unwrap();
    let nf = sdk::field_word(h.note.nullifier().unwrap());
    h.chain.spent.lock().unwrap().insert(nf);
    let before = h.chain.nullifier_reads.load(Ordering::SeqCst);
    assert!(s.prepare_transfer(transfer(&h)).is_err());
    assert!(h.chain.nullifier_reads.load(Ordering::SeqCst) > before);
    assert!(s.snapshot().unwrap().operations.is_empty());
}

#[test]
fn spend_disagreement_never_advances_a_page_or_releases_reservations() {
    let h = harness();
    let (s, script) = session(&h, true, vec![first(&h)]);
    scan(&s, ScanOptions::default()).unwrap();
    let op = s.prepare_transfer(transfer(&h)).unwrap();
    tip(&h, 11);
    let p = (
        request(11, 11, "forward"),
        page(11, 11, "forward", vec![spent_block(&h, 11)]),
    );
    script.lock().unwrap().extend([p.clone(), p]);
    let error = scan(&s, ScanOptions::default()).unwrap_err();
    assert!(error.contains("consumption conflicts"), "{error}");
    let state = s.snapshot().unwrap();
    assert_eq!(state.discovery_through, Some(block(10)));
    assert_eq!(
        state.notes[&h.commitment].reserved_by.as_deref(),
        Some(op.id())
    );
    assert!(s.prepare_transfer(transfer(&h)).is_err());
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(sdk::field_word(h.note.nullifier().unwrap()));
    scan(&s, ScanOptions::default()).unwrap();
    let after = s.snapshot().unwrap();
    assert!(after.notes[&h.commitment].spent);
    assert_eq!(after.operations.len(), 1);
    assert_eq!(after.discovery_through, Some(block(11)));
}

#[test]
fn credit_revocation_rechecks_the_matching_grant_once_for_both_roles() {
    let (h, delivery, commitment) = synced_credit(true, false);
    let (s, script) = session(&h, true, vec![first(&h)]);
    scan(&s, ScanOptions::default()).unwrap();
    let reads = h.chain.revocation_reads.load(Ordering::SeqCst);
    let n = delivery.note;
    let mut b = spent_block(&h, 11);
    b["transactions"][0]["changes"] = json!([{"logIndex":0,"emitter":core(),"name":"CreditRevoked",
        "args":{"owner":sdk::word_address(n.owner_wallet_identity).unwrap(),"token":sdk::word_address(n.token_address).unwrap(),
        "grantId":n.grant_id.to_string(),"feeRecipient":Address::ZERO,"feeAmount":"0"}}]);
    h.chain.revoked.store(true, Ordering::SeqCst);
    tip(&h, 11);
    script
        .lock()
        .unwrap()
        .push_back((request(11, 11, "forward"), page(11, 11, "forward", vec![b])));
    scan(&s, ScanOptions::default()).unwrap();
    for role in [CreditRole::Owner, CreditRole::Spender] {
        assert!(s.snapshot().unwrap().credits[&credit_key(commitment, role)].revoked);
    }
    assert_eq!(h.chain.revocation_reads.load(Ordering::SeqCst), reads + 1);
}

fn pinned(mut pair: (Value, Value)) -> (Value, Value) {
    pair.0["blockHash"] = pair.1["covered"]["endHash"].clone();
    pair
}

#[test]
fn shared_page_is_downloaded_once_but_each_wallet_scans_and_commits_separately() {
    let h = harness();
    let cache = Arc::new(CompactPageCache::default());
    let (s, script) = session(&h, true, vec![pinned(first(&h))]);
    let a = s.with_compact_cache(cache.clone());
    let b = WalletSession::connect(
        h.session.invisi.clone(),
        wallet(2),
        Arc::new(MemoryWalletStore::default()),
        a.source.clone(),
        "other",
    )
    .unwrap()
    .with_compact_cache(cache);
    let token = sdk::word_address(h.note.token_address).unwrap();
    assert_eq!(a.plan_compact_height().unwrap(), Some(10));
    scan(&a, ScanOptions::default()).unwrap();
    assert!(script.lock().unwrap().is_empty());
    assert!(b.snapshot().unwrap().discovery_ranges.is_empty());
    b.scan_compact_incremental(
        &AppDecryptor {
            nonrecipient: true,
            ..Default::default()
        },
        ScanOptions::default(),
        &CancellationToken::default(),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(a.balance(token).unwrap().available, Some(h.note.amount));
    assert_eq!(b.balance(token).unwrap().available, Some(U256::ZERO));
    assert_eq!(b.snapshot().unwrap().discovery_through, Some(block(10)));
    let before = a.snapshot().unwrap().revision;
    scan(&a, ScanOptions::default()).unwrap();
    assert_eq!(a.snapshot().unwrap().revision, before);
    tip(&h, 14);
    script.lock().unwrap().push_back(pinned((
        request(11, 14, "forward"),
        page(11, 14, "forward", vec![]),
    )));
    let reads = h.chain.nullifier_reads.load(Ordering::SeqCst);
    scan(&a, ScanOptions::default()).unwrap();
    scan(&b, ScanOptions::default()).unwrap();
    assert_eq!(h.chain.nullifier_reads.load(Ordering::SeqCst), reads);
    assert_eq!(a.snapshot().unwrap().discovery_through, Some(block(14)));
    assert_eq!(b.snapshot().unwrap().discovery_through, Some(block(14)));
    assert_eq!(
        h.chain.discovery_reads.lock().unwrap().as_slice(),
        &[
            (vec![10], true),
            (vec![10], true),
            (vec![10, 14], false),
            (vec![10, 14], false)
        ]
    );
    tip(&h, 15);
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(sdk::field_word(h.note.nullifier().unwrap()));
    script.lock().unwrap().push_back(pinned((
        request(15, 15, "forward"),
        page(15, 15, "forward", vec![spent_block(&h, 15)]),
    )));
    scan(&a, ScanOptions::default()).unwrap();
    assert_eq!(a.balance(token).unwrap().available, Some(U256::ZERO));
    assert_eq!(b.snapshot().unwrap().discovery_through, Some(block(14)));
    scan(&b, ScanOptions::default()).unwrap();
    assert_eq!(b.balance(token).unwrap().available, Some(U256::ZERO));
    assert_eq!(a.snapshot().unwrap().operations.len(), 0);
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn compact_batch_failure_never_advances_coverage_and_does_not_hide_a_history_gap() {
    let h = harness();
    let (s, script) = session(
        &h,
        true,
        vec![pinned((
            request(7, 10, "backward"),
            page(7, 10, "backward", vec![]),
        ))],
    );
    let s = s.with_compact_cache(Arc::default());
    scan(
        &s,
        ScanOptions {
            from_block: Some(7),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!s.scan_status().unwrap().is_synced);
    let gap = (request(0, 6, "backward"), page(0, 6, "backward", vec![]));
    script.lock().unwrap().push_back(gap.clone());
    h.chain.offline.store(true, Ordering::SeqCst);
    assert!(scan(&s, ScanOptions::default()).is_err());
    assert!(s.snapshot().unwrap().discovery_through.is_none());
    h.chain.offline.store(false, Ordering::SeqCst);
    if script.lock().unwrap().is_empty() {
        script.lock().unwrap().push_back(gap);
    }
    scan(&s, ScanOptions::default()).unwrap();
    assert_eq!(s.snapshot().unwrap().discovery_through, Some(block(10)));
    assert!(s.scan_status().unwrap().is_synced);
}

#[test]
fn cached_page_never_masks_a_same_height_reorg() {
    let h = harness();
    let (s, script) = session(&h, true, vec![pinned(first(&h))]);
    let s = s.with_compact_cache(Arc::default());
    scan(&s, ScanOptions::default()).unwrap();
    assert_eq!(s.snapshot().unwrap().notes.len(), 1);
    h.chain.fork_from.store(10, Ordering::SeqCst);
    replacement(&h, &script, 0, 10, "backward");
    scan(&s, ScanOptions::default()).unwrap();
    assert!(s.scan_status().unwrap().is_synced);
    assert_eq!(
        s.snapshot().unwrap().discovery_through,
        Some(h.chain.current_block(10))
    );
    assert!(s.snapshot().unwrap().notes.is_empty());
    assert!(s.snapshot().unwrap().operations.is_empty());
    assert!(script.lock().unwrap().is_empty());
}
