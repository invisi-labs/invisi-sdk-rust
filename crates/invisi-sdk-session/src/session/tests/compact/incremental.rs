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

#[test]
fn tracked_payment_batches_planning_but_rechecks_exact_call_and_live_inventory() {
    let mut h = harness();
    let (s, script) = session(&h, true, vec![first(&h)]);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let s = s.with_compact_cache(Arc::default());
    h.session = s.clone();
    let payment = tracked_sweep(&h);
    tip(&h, 11);
    h.chain.height.store(12, Ordering::SeqCst);
    let hash = B256::with_last_byte(8);
    h.source
        .extra_receipts
        .lock()
        .unwrap()
        .push(CanonicalReceipt {
            transaction_hash: hash,
            block: block(11),
            logs: vec![],
            success: false,
        });
    {
        let mut tx = h.source.transaction.lock().unwrap();
        let tx = tx.as_mut().unwrap();
        tx.block = Some(block(11));
        tx.input.push(1);
    }
    script.lock().unwrap().push_back(pinned((
        request(11, 11, "forward"),
        page(11, 11, "forward", vec![]),
    )));
    let reads = h.chain.nullifier_reads.load(Ordering::SeqCst);
    let receipts = h.source.receipt_reads.load(Ordering::SeqCst);
    assert!(scan(&s, ScanOptions::default())
        .unwrap_err()
        .contains("exported call"));
    let state = s.snapshot().unwrap();
    assert_eq!(state.discovery_through, Some(block(10)));
    assert_eq!(
        state.notes[&h.commitment].reserved_by.as_deref(),
        Some(payment.id())
    );
    h.source
        .transaction
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .input
        .pop();
    scan(&s, ScanOptions::default()).unwrap();
    assert!(script.lock().unwrap().is_empty());
    let state = s.snapshot().unwrap();
    assert_eq!(state.discovery_through, Some(block(11)));
    assert_eq!(state.observed_through, Some(block(12)));
    assert_eq!(
        state.operations[payment.id()].status,
        OperationStatus::Reverted
    );
    assert!(state.notes[&h.commitment].reserved_by.is_none());
    assert_eq!(h.chain.nullifier_reads.load(Ordering::SeqCst), reads + 2);
    assert_eq!(h.source.receipt_reads.load(Ordering::SeqCst), receipts + 2);
    assert_eq!(
        h.chain.discovery_reads.lock().unwrap().as_slice(),
        &[(vec![10, 11, 12], false), (vec![10, 11, 12], false)]
    );
}

#[test]
fn receipt_ahead_of_discovery_never_replays_history_from_the_original_note() {
    let h = harness();
    let (s, script) = session(&h, true, vec![first(&h)]);
    scan(&s, ScanOptions::default()).unwrap();
    let payment = s.prepare_transfer(transfer(&h)).unwrap();
    let mut state = s.snapshot().unwrap();
    let op = state.operations.get_mut(payment.id()).unwrap();
    op.transaction_hash = Some(B256::with_last_byte(42));
    op.externalized = true;
    op.status = OperationStatus::Confirmed;
    op.resolved_at = Some(block(12));
    state.observed_through = Some(block(12));
    let note = state.notes.get_mut(&h.commitment).unwrap();
    note.spent = true;
    note.reserved_by = None;
    s.commit(state).unwrap();
    assert_eq!(s.history(None).unwrap().missing_spends_from, None);
    let calls = h.source.block_reads.load(Ordering::SeqCst);
    assert_eq!(
        s.recover_spend_history(None, &CancellationToken::default())
            .unwrap(),
        None
    );
    assert_eq!(h.source.block_reads.load(Ordering::SeqCst), calls);
    assert!(script.lock().unwrap().is_empty());
    let mut state = s.snapshot().unwrap();
    assert_eq!(state.discovery_through, Some(block(10)));
    state.discovery_through = Some(block(12));
    // A genuine missing entry on a covered interval must remain repairable.
    assert_eq!(state.spend_index.project(&state, None).unwrap().1, Some(10));
}

// Count physical transport calls (a JSON-RPC batch is one HTTP request).
// Run the same wallet against both planners while its receipt is still pending.
#[test]
fn tracked_payment_protocol_request_budget() {
    use std::sync::atomic::{AtomicU64, AtomicUsize};
    struct Endpoint {
        deployment: rpc::ProtocolDeployment,
        tip: Arc<AtomicU64>,
        calls: Arc<AtomicUsize>,
    }
    impl Endpoint {
        fn reply(&self, q: &Value) -> Value {
            let current = self.tip.load(Ordering::SeqCst);
            let number = match q["params"][0]["block"].as_str() {
                Some("0xa") => 10,
                _ => current,
            };
            let header = |number, parent_hash| alloy_consensus::Header {
                number,
                timestamp: block(number).timestamp,
                parent_hash,
                ..Default::default()
            };
            let parent = if number == 10 {
                block(9).hash
            } else {
                header(10, block(9).hash).hash_slow()
            };
            let value = header(number, parent);
            let hash = value.hash_slow();
            let mut result =
                json!({"deployment":self.deployment,"apiVersion":"v1","protocolVersion":"1"});
            match q["method"].as_str().unwrap() {
                "invisi_getStatus" => {
                    result["indexedHead"] = json!(CanonicalBlock {
                        hash,
                        parent_hash: parent,
                        ..block(number)
                    });
                }
                "invisi_getEvents" => {
                    result = if number == 10 {
                        page(0, 10, "backward", vec![])
                    } else {
                        page(11, 11, "forward", vec![])
                    };
                    result["covered"]["endHash"] = json!(hash);
                }
                "invisi_readChainState" => match q["params"][0]["kind"].as_str().unwrap() {
                    "header" => {
                        result["header"] = json!(value);
                        result["headerHash"] = json!(hash);
                    }
                    "code" => result["data"] = json!("0x1234"),
                    "receipt" => result["receipt"] = Value::Null,
                    _ => panic!("unexpected state read {q}"),
                },
                _ => panic!("unexpected request {q}"),
            }
            json!({"jsonrpc":"2.0", "id": q["id"], "result":result})
        }
    }
    impl rpc::RpcTransport for Endpoint {
        fn send(&self, q: &Value) -> rpc::Result<Value> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(match q.as_array() {
                Some(rows) => Value::Array(rows.iter().map(|q| self.reply(q)).collect()),
                None => self.reply(q),
            })
        }
    }
    let run = |fast: bool| {
        let h = harness();
        let deployment = rpc::ProtocolDeployment {
            chain_id: context().chain_id.to_string(),
            protocol: rpc::ContractDeployment {
                address: core(),
                runtime_code_hash: alloy_primitives::keccak256([0x12, 0x34]),
                from_block: 0,
            },
            registry: None,
            broadcaster_registry: None,
        };
        let reject = || Transport(Arc::new(Mutex::new(VecDeque::new())));
        let source = Arc::new(
            rpc::ProtocolRpcClient::new(
                reject(),
                rpc::TrustedProvider::new(reject(), deployment.clone()).unwrap(),
                deployment.clone(),
            )
            .unwrap(),
        );
        let tip = Arc::new(AtomicU64::new(10));
        let calls = Arc::new(AtomicUsize::new(0));
        let mut s = WalletSession::connect(
            h.session.invisi.clone(),
            h.session.wallet.clone(),
            h.store.clone(),
            source,
            "count-tracked",
        )
        .unwrap()
        .with_trusted_compact_sync(
            Endpoint {
                deployment: deployment.clone(),
                tip: tip.clone(),
                calls: calls.clone(),
            },
            deployment,
        )
        .unwrap();
        scan(&s, ScanOptions::default()).unwrap();
        let mut funding = sdk::empty_funding();
        funding.payer = h.session.wallet.owner_address();
        funding.amount = h.note.amount;
        let mut op = h
            .session
            .prepare_shield(sdk::ShieldPreparation {
                token: sdk::word_address(h.note.token_address).unwrap(),
                outputs: vec![sdk::NoteOutput::from_note(
                    h.note.clone(),
                    Some(h.session.wallet.receiving_keys()),
                )
                .unwrap()],
                funding,
                fee: sdk::Fee::default(),
                deadline: 2_000_000_100,
            })
            .unwrap()
            .ready()
            .unwrap();
        op.calldata(h.session.wallet.owner_address()).unwrap();
        op.track_transaction(B256::with_last_byte(7)).unwrap();
        let mut state = s.snapshot().unwrap();
        state.operations = h.session.snapshot().unwrap().operations;
        s.commit(state).unwrap();
        tip.store(11, Ordering::SeqCst);
        h.chain.offline.store(true, Ordering::SeqCst);
        if !fast {
            s.discovery = None;
        }
        calls.store(0, Ordering::SeqCst);
        scan(&s, ScanOptions::default()).unwrap();
        let state = s.snapshot().unwrap();
        assert_eq!(state.discovery_through.unwrap().number, 11);
        assert_eq!(state.operations[op.id()].status, OperationStatus::Submitted);
        calls.load(Ordering::SeqCst)
    };
    let full = run(false);
    let fast = run(true);
    eprintln!("pending receipt HTTP requests: full={full}, incremental={fast}");
    assert!(fast < full && fast <= 12);
}
