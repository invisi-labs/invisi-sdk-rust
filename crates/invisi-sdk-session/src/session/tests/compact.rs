use super::*;
use crate::{
    public_history::{CancellationToken, PublicSyncOptions},
    rpc,
};
use serde_json::{json, Value};
use std::collections::VecDeque;

type Script = Arc<Mutex<VecDeque<(Value, Value)>>>;
struct Transport(Script);
impl rpc::RpcTransport for Transport {
    fn send(&self, q: &Value) -> rpc::Result<Value> {
        assert_eq!(q["method"], "invisi_getEvents");
        let (expected, result) = self
            .0
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected request");
        assert_eq!(q["params"], json!([expected]));
        if let Some(error) = result.get("error") {
            return Ok(json!({"id":q["id"],"jsonrpc":"2.0","error":error}));
        }
        Ok(json!({"id":q["id"],"jsonrpc":"2.0","result":result}))
    }
}
struct Reader(Arc<Chain>);
impl rpc::CanonicalChain for Reader {
    fn chain_id(&self) -> rpc::Result<u64> {
        Ok(context().chain_id)
    }
    fn block(&self, n: u64) -> rpc::Result<CanonicalBlock> {
        Ok(self.0.current_block(n))
    }
    fn code_at(&self, _: Address, _: Option<u64>) -> rpc::Result<Vec<u8>> {
        unreachable!()
    }
    fn call(&self, _: Address, _: &[u8], _: u64) -> rpc::Result<Vec<u8>> {
        unreachable!()
    }
}
struct Wrapped {
    audit: Option<Audit>,
    source: Arc<Source>,
    client: rpc::ProtocolRpcClient<Transport, Reader>,
    trusted: bool,
}
impl SessionSource for Wrapped {
    fn compact_audit_headers(&self, numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        self.audit.map(|read| read(numbers))
    }
    fn discovery_status(&self) -> Result<Option<rpc::ProtocolStatus>> {
        Ok(Some(rpc::ProtocolStatus {
            indexed_head: Some(self.indexed_head()?),
            finality: None,
        }))
    }
    fn discovery_page(&self, range: &rpc::EventRange) -> Result<rpc::EventPage> {
        self.client
            .get_events(range, None)
            .map_err(|e| e.to_string())
    }
    fn context(&self) -> ProtocolContext {
        self.source.context()
    }
    fn deployment_start(&self) -> u64 {
        0
    }
    fn runtime_code_hash(&self) -> Option<B256> {
        Some(B256::with_last_byte(5))
    }
    fn indexed_head(&self) -> Result<CanonicalBlock> {
        self.block(self.source.indexed_height.load(Ordering::SeqCst))
    }
    fn compact_heads(
        &self,
        through: u64,
    ) -> Result<Option<(CanonicalBlock, Option<CanonicalBlock>)>> {
        let indexed = self.compact_target(through)?.unwrap();
        let n = self.source.compact_finalized.load(Ordering::SeqCst);
        let finalized = if n == 0 {
            None
        } else {
            Some(self.block(n.min(indexed.number))?)
        };
        Ok(Some((indexed, finalized)))
    }
    fn block(&self, n: u64) -> Result<CanonicalBlock> {
        if self.source.chain.fork_from.load(Ordering::SeqCst) > 0 {
            return Ok(self.source.chain.current_block(n));
        }
        self.source.block(n)
    }
    fn canonical_blocks(&self, numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        self.source
            .compact_batches
            .lock()
            .unwrap()
            .push(numbers.to_vec());
        Some(numbers.iter().map(|n| self.block(*n)).collect())
    }
    fn receipt(&self, hash: B256) -> Result<Option<CanonicalReceipt>> {
        self.source.receipt(hash)
    }
    fn transaction(&self, hash: B256) -> Result<Option<CanonicalTransaction>> {
        self.source.transaction(hash)
    }
    fn discover(&self, from: u64, to: u64) -> Result<Vec<B256>> {
        self.source.discover(from, to)
    }
    fn membership(&self, input: &MembershipInput, anchor: &CanonicalBlock) -> Result<Membership> {
        self.source.membership(input, anchor)
    }
    fn known_root(&self, tree: u64, root: B256, anchor: &CanonicalBlock) -> Result<bool> {
        self.source.known_root(tree, root, anchor)
    }
    fn trusts_compact_events(&self) -> bool {
        self.trusted
    }
    fn compact_scanner(&self, range: &rpc::EventRange) -> Result<rpc::EventScanner<'_>> {
        self.client.event_scanner(range).map_err(|e| e.to_string())
    }
}
fn core() -> Address {
    sdk::word_address(context().protocol_address).unwrap()
}
fn session(h: &Harness, trusted: bool, replies: Vec<(Value, Value)>) -> (WalletSession, Script) {
    session_with_audit(h, trusted, replies, None)
}
type Audit = fn(&[u64]) -> Result<Vec<CanonicalBlock>>;
fn session_with_audit(
    h: &Harness,
    trusted: bool,
    replies: Vec<(Value, Value)>,
    audit: Option<Audit>,
) -> (WalletSession, Script) {
    let script = Arc::new(Mutex::new(replies.into()));
    let client = rpc::ProtocolRpcClient::new(
        Transport(script.clone()),
        Reader(h.chain.clone()),
        rpc::ProtocolDeployment {
            chain_id: context().chain_id.to_string(),
            protocol: rpc::ContractDeployment {
                address: core(),
                runtime_code_hash: B256::with_last_byte(5),
                from_block: 0,
            },
            registry: None,
            broadcaster_registry: None,
        },
    )
    .unwrap();
    let source = Arc::new(Wrapped {
        audit,
        source: h.source.clone(),
        client,
        trusted,
    });
    let session = WalletSession::connect(
        h.session.invisi.clone(),
        h.session.wallet.clone(),
        h.store.clone(),
        source,
        "compact",
    )
    .unwrap();
    (session, script)
}
fn request(from: u64, to: u64, direction: &str) -> Value {
    json!({"fromBlock":from,"toBlock":to,"direction":direction})
}
fn page(from: u64, to: u64, direction: &str, blocks: Vec<Value>) -> Value {
    json!({"compactVersion":1,"chainId":"31337","protocolAddress":core(),"direction":direction,
        "covered":{"from":from,"through":to,"endHash":block(to).hash},"blocks":blocks,"nextCursor":null})
}
fn event<E: SolEvent>(log: &CanonicalLog) -> E {
    E::decode_raw_log_validate(log.topics.clone(), &log.data).unwrap()
}
// Feed real authenticated SDK ciphertexts through the public ABI shape.
fn project(receipt: &CanonicalReceipt) -> Value {
    let changes = receipt.logs.iter().map(|log| {
        let (name,args) = match log.topics[0] {
            P::CommitmentsInserted::SIGNATURE_HASH => {
                let e = event::<P::CommitmentsInserted>(log);
                ("CommitmentsInserted",json!({"treeId":e.treeId.to_string(),"startLeafIndex":e.startLeafIndex.to_string(),"commitments":e.commitments}))
            }
            P::CreditCreated::SIGNATURE_HASH => {
                let e = event::<P::CreditCreated>(log);
                let deliveries = e.deliveries.iter().map(|d|json!({"ciphertext":d.ciphertext,"clue":d.clue})).collect::<Vec<_>>();
                ("CreditCreated",json!({"outputTreeId":e.outputTreeId.to_string(),"token":e.token,"owner":e.owner,"grantId":e.grantId.to_string(),
                    "creditCommitment":e.creditCommitment,"leafIndex":e.leafIndex.to_string(),"deadline":e.deadline.to_string(),
                    "feeAmount":e.feeAmount.to_string(),"feeRecipient":e.feeRecipient,"deliveries":deliveries}))
            }
            P::CreditDraw::SIGNATURE_HASH => {
                let e = event::<P::CreditDraw>(log);
                ("CreditDraw",json!({
                    "token":e.token, "outputTreeId":e.outputTreeId.to_string(), "noteCommitment":e.noteCommitment,
                    "noteLeafIndex":e.noteLeafIndex.to_string(), "totalAmount":e.totalAmount.to_string(),
                    "deadline":e.deadline.to_string(), "feeRecipient":e.feeRecipient, "feeAmount":e.feeAmount.to_string(),
                    "delivery":{"ciphertext":e.delivery.ciphertext, "clue":e.delivery.clue}
                }))
            }
            P::CreditStateTransition::SIGNATURE_HASH => {
                let e = event::<P::CreditStateTransition>(log);
                let sources = e.state.sources.iter().map(|s|json!({"treeId":s.treeId.to_string(),"merkleRoot":s.merkleRoot})).collect::<Vec<_>>();
                let payers = e.state.payers.iter().map(|p|json!({"payer":p.payer,"amount":p.amount.to_string()})).collect::<Vec<_>>();
                let refs = e.state.grantRefs.iter().map(|r|json!({"payerIndex":r.payerIndex.to_string(),"grantId":r.grantId.to_string()})).collect::<Vec<_>>();
                let deliveries = e.creditDeliveries.iter().map(|d|json!({"ciphertext":d.ciphertext,"clue":d.clue})).collect::<Vec<_>>();
                let indices = e.creditLeafIndices.iter().map(u32::to_string).collect::<Vec<_>>();
                ("CreditStateTransition",json!({
                    "outputTreeId":e.outputTreeId.to_string(),"noteCommitment":e.noteCommitment,
                    "state":{"sources":sources,"payers":payers,"grantRefs":refs,"nullifiers":e.state.nullifiers,
                        "creditCommitments":e.state.creditCommitments,"recoveryAmounts":e.state.recoveryAmounts},
                    "creditLeafIndices":indices,"creditDeliveries":deliveries
                }))
            }
            P::NoteStateTransition::SIGNATURE_HASH => {
                let e = event::<P::NoteStateTransition>(log);
                let sources = e.sources.iter().map(|s|json!({"treeId":s.treeId.to_string(),"merkleRoot":s.merkleRoot})).collect::<Vec<_>>();
                ("NoteStateTransition",json!({"operationId":e.operationId,"sources":sources,"nullifiers":e.nullifiers}))
            }
            P::NoteOperation::SIGNATURE_HASH => {
                let e = event::<P::NoteOperation>(log);
                ("NoteOperation",json!({"operationId":e.operationId,"token":e.token,"kind":e.kind.to_string(),
                    "outputCount":e.outputCount.to_string(),"deadline":e.deadline.to_string(),"feeAmount":e.feeAmount.to_string(),"feeRecipient":e.feeRecipient}))
            }
            P::PublicDeposit::SIGNATURE_HASH => {
                let e = event::<P::PublicDeposit>(log);
                ("PublicDeposit",json!({"operationId":e.operationId,"token":e.token,"payer":e.payer,"amount":e.amount.to_string()}))
            }
            P::NoteOutputs::SIGNATURE_HASH => {
                let e = event::<P::NoteOutputs>(log);
                ("NoteOutputs",json!({"operationId":e.operationId,"treeId":e.treeId.to_string(),"startLeafIndex":e.startLeafIndex.to_string(),"packedDeliveries":e.packedDeliveries}))
            }
            _ => unreachable!(),
        };
        json!({"logIndex":log.log_index,"emitter":log.address,"name":name,"args":args})
    }).collect::<Vec<_>>();
    let h = &receipt.block;
    json!({"height":h.number,"hash":h.hash,"parentHash":h.parent_hash,"timestamp":h.timestamp,"part":0,"parts":1,
        "transactions":[{"txHash":receipt.transaction_hash,"txIndex":0,"changes":changes}]})
}
fn first(h: &Harness) -> (Value, Value) {
    let b = project(&h.source.receipt.lock().unwrap());
    (request(0, 10, "backward"), page(0, 10, "backward", vec![b]))
}

#[test]
fn trusted_note_uses_local_detection_membership_spending_checks_and_a_separate_audit_cache() {
    let h = harness();
    let (s, script) = session(&h, true, vec![first(&h)]);
    let result = s
        .scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert!(script.lock().unwrap().is_empty());
    assert_eq!(result.notes, 1);
    assert_eq!(
        s.snapshot().unwrap().notes[&h.commitment].input.note,
        h.note
    );
    assert!(s.scan_status().unwrap().is_synced);
    assert_eq!(h.source.membership_reads.load(Ordering::SeqCst), 1);
    assert_eq!(h.source.discovery_reads.load(Ordering::SeqCst), 0);
    assert_eq!(h.source.receipt_reads.load(Ordering::SeqCst), 0);
    let nullifier = s.snapshot().unwrap().notes[&h.commitment].nullifier;
    h.chain.spent.lock().unwrap().insert(nullifier);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert!(s.snapshot().unwrap().notes[&h.commitment].spent);
    let public = s.public_history.as_ref().unwrap();
    assert!(public.acquire_offline(0, 10).is_err());
    public
        .sync(PublicSyncOptions::default(), &CancellationToken::default())
        .unwrap();
    assert_eq!(public.acquire_offline(0, 10).unwrap().0.receipts.len(), 1);
    assert_eq!(h.source.receipt_reads.load(Ordering::SeqCst), 1);
}

#[test]
fn compact_inventory_refresh_observes_spending_without_preparing_proofs_or_redownloading() {
    let h = harness();
    let (s, script) = session(&h, true, vec![first(&h)]);
    let refresh = || {
        s.scan_compact_with_behavior(
            &AppDecryptor::default(),
            ScanOptions::default(),
            RefreshBehavior {
                inventory_only: true,
            },
            &CancellationToken::default(),
            |_| Ok(()),
        )
        .unwrap();
        s.snapshot().unwrap()
    };
    let first = refresh();
    assert!(first.preparation_snapshot.is_none());
    let input = &first.notes[&h.commitment];
    assert!(!input.spent);
    assert!(script.lock().unwrap().is_empty());
    let reads = h.source.membership_reads.load(Ordering::SeqCst);
    h.chain.spent.lock().unwrap().insert(input.nullifier);
    let next = refresh();
    assert!(next.notes[&h.commitment].spent);
    assert_eq!(next.discovery_through, first.discovery_through);
    assert_eq!(h.source.membership_reads.load(Ordering::SeqCst), reads);
    assert_eq!(h.source.receipt_reads.load(Ordering::SeqCst), 0);
}

#[test]
fn compact_credit_checks_both_roles_and_live_revocation() {
    let (h, _, commitment) = synced_credit(true, false);
    let before = h.source.receipt_reads.load(Ordering::SeqCst);
    let (s, _) = session(&h, true, vec![first(&h)]);
    let result = s
        .scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert_eq!(result.credits, 2);
    assert_eq!(h.source.receipt_reads.load(Ordering::SeqCst), before);
    h.chain.revoked.store(true, Ordering::SeqCst);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    for role in [CreditRole::Owner, CreditRole::Spender] {
        assert!(s.snapshot().unwrap().credits[&credit_key(commitment, role)].revoked);
    }
}

#[test]
fn independent_compact_scan_checks_only_owned_transactions_and_rejects_disagreement() {
    for (owned, conflict) in [(false, false), (true, false), (true, true)] {
        let h = harness();
        let (s, _) = session(&h, false, vec![first(&h)]);
        if conflict {
            h.source.receipt.lock().unwrap().logs.pop();
        }
        let result = s.scan_compact(
            &AppDecryptor {
                nonrecipient: !owned,
                ..Default::default()
            },
            ScanOptions::default(),
        );
        assert_eq!(result.is_err(), conflict);
        assert_eq!(
            h.source.receipt_reads.load(Ordering::SeqCst),
            // The fixture's deposit payer is ours even for an external recipient.
            1
        );
        assert_eq!(
            h.source.membership_reads.load(Ordering::SeqCst),
            usize::from(owned && !conflict)
        );
        let state = s.snapshot().unwrap();
        assert_eq!(state.discovery_through.is_none(), conflict);
        assert_eq!(state.notes.len(), usize::from(owned && !conflict));
    }
}

#[test]
fn million_height_ranges_clip_retry_real_gaps_and_leave_pending_resets_untouched() {
    let h = harness();
    h.chain.height.store(1_999_999, Ordering::SeqCst);
    h.source.indexed_height.store(1_999_999, Ordering::SeqCst);
    let mut pending = page(0, 10, "forward", vec![]);
    pending["covered"] = Value::Null;
    let (s, script) = session(
        &h,
        true,
        vec![
            (
                request(1_000_000, 1_999_999, "backward"),
                page(1_000_000, 1_999_997, "backward", vec![]),
            ),
            (
                request(0, 999_999, "backward"),
                page(0, 999_999, "backward", vec![]),
            ),
            (request(1_999_998, 1_999_999, "forward"), pending),
            (
                request(1_999_998, 1_999_999, "forward"),
                page(1_999_998, 1_999_999, "forward", vec![]),
            ),
        ],
    );
    let mut progress = vec![];
    let result = s
        .scan_with_progress(
            &AppDecryptor::default(),
            ScanOptions::default(),
            &CancellationToken::default(),
            |r| {
                progress.push(r.block.number);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(progress, [1_999_997, 999_999]);
    assert_eq!(result.block.number, 1_999_997);
    let status = s.scan_status().unwrap();
    assert!(!status.scan_complete && !status.is_synced);
    assert_eq!(status.chain_height, Some(1_999_999));
    assert_eq!(status.indexed_height, Some(1_999_999));
    assert_eq!(status.finalized_height, None);
    assert_eq!(status.unscanned_ranges[0].from_block, 1_999_998);
    assert_eq!(status.next_action, "update-head");
    let progress = status.progress.unwrap();
    assert_eq!(progress.overall.total_blocks, 2_000_000);
    assert!(progress.overall.ratio.unwrap() < 1.0);
    assert!(progress.recent.ratio.unwrap() < 1.0);
    assert_eq!(progress.recovery.ratio, Some(1.0));
    assert!(h.source.block_reads.load(Ordering::SeqCst) < 20);
    let before = s.snapshot().unwrap().revision;
    let unchanged = s
        .scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert_eq!(unchanged.block.number, 1_999_997);
    assert_eq!(s.snapshot().unwrap().revision, before);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert!(s.scan_status().unwrap().is_synced);
    assert_eq!(s.scan_status().unwrap().finalized_height, None);
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn compact_reopen_only_rechecks_reversible_gaps_and_batches_the_first_verification() {
    for finalized in [0, 300] {
        let h = harness();
        h.chain.height.store(320, Ordering::SeqCst);
        h.source.indexed_height.store(320, Ordering::SeqCst);
        h.source
            .compact_finalized
            .store(finalized, Ordering::SeqCst);
        let (s, script) = session(
            &h,
            true,
            vec![(
                request(320, 320, "backward"),
                page(320, 320, "backward", vec![]),
            )],
        );
        let options = ScanOptions {
            from_block: Some(320),
            to_block: Some(320),
            ..Default::default()
        };
        s.scan(&AppDecryptor::default(), options.clone()).unwrap();
        let mut state = s.snapshot().unwrap();
        let history = s.public_history.as_ref().unwrap();
        let generation = history.snapshot().unwrap().generation;
        let ranges = (1..300)
            .step_by(2)
            .map(|i| crate::public_history::CoverageRange {
                from_block: i,
                block: block(i),
            })
            .collect::<Vec<_>>();
        for range in &ranges {
            history
                .store
                .record_compact_coverage(&history.scope, range.clone(), generation)
                .unwrap();
        }
        state.discovery_ranges.splice(..0, ranges);
        s.commit(state).unwrap();
        // A newly reported finalized height is not evidence for the old records.
        h.source.compact_finalized.store(310, Ordering::SeqCst);
        let before = h.source.block_reads.load(Ordering::SeqCst);
        h.source.compact_batches.lock().unwrap().clear();
        s.scan(&AppDecryptor::default(), options).unwrap();
        let batches = h.source.compact_batches.lock().unwrap();
        // Old and new finality anchors share one independent batch. Only
        // ranges not yet covered by the old anchor require additional reads.
        let (anchors, ranges) = batches.split_first().unwrap();
        if finalized == 0 {
            assert_eq!(anchors, &[310]);
            assert_eq!(ranges.len(), 8);
            assert!(ranges.iter().all(|b| b.len() <= 20));
            assert_eq!(ranges.concat(), (1..300).step_by(2).collect::<Vec<_>>());
        } else {
            assert_eq!(anchors, &[300, 310]);
            assert!(ranges.is_empty());
            assert!(h.source.block_reads.load(Ordering::SeqCst) - before < 10);
        }
        assert_eq!(s.snapshot().unwrap().discovery_ranges.len(), 151);
        assert!(!s.scan_status().unwrap().is_synced);
        drop(batches);
        script.lock().unwrap().push_back((
            request(0, 319, "backward"),
            page(0, 319, "backward", vec![]),
        ));
        s.scan_compact(
            &AppDecryptor::default(),
            ScanOptions {
                from_block: Some(0),
                to_block: Some(319),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(s.scan_status().unwrap().is_synced);
        assert_eq!(s.snapshot().unwrap().discovery_ranges.len(), 1);
        assert!(script.lock().unwrap().is_empty());
    }
}

#[test]
fn joined_history_does_not_apply_the_same_delivery_twice() {
    let h = harness();
    let note = project(&h.source.receipt.lock().unwrap());
    let (s, script) = session(
        &h,
        true,
        vec![
            (
                request(10, 10, "backward"),
                page(10, 10, "backward", vec![note.clone()]),
            ),
            (request(20, 20, "forward"), page(20, 20, "forward", vec![])),
            (
                request(0, 19, "backward"),
                page(0, 19, "backward", vec![note]),
            ),
        ],
    );
    let scan = |from, to| {
        s.scan_compact(
            &AppDecryptor::default(),
            ScanOptions {
                from_block: Some(from),
                to_block: Some(to),
                ..Default::default()
            },
        )
        .unwrap()
    };
    assert_eq!(scan(10, 10).notes, 1);
    h.chain.height.store(20, Ordering::SeqCst);
    h.source.indexed_height.store(20, Ordering::SeqCst);
    scan(20, 20);
    assert_eq!(s.scan_status().unwrap().unscanned_ranges.len(), 2);
    assert_eq!(scan(0, 19).notes, 0);
    assert_eq!(s.snapshot().unwrap().notes.len(), 1);
    assert!(s.scan_status().unwrap().is_synced);
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn finalized_tip_is_not_a_substitute_for_historical_coverage() {
    let h = harness();
    h.source.compact_finalized.store(5, Ordering::SeqCst);
    let mut wait = page(9, 10, "forward", vec![]);
    wait["covered"] = Value::Null;
    let (s, script) = session(
        &h,
        true,
        vec![
            (request(0, 2, "backward"), page(0, 2, "backward", vec![])),
            (request(7, 10, "forward"), page(7, 8, "forward", vec![])),
            (request(9, 10, "forward"), wait),
            (request(3, 6, "backward"), page(3, 6, "backward", vec![])),
            (
                request(9, 10, "forward"),
                page(
                    9,
                    10,
                    "forward",
                    vec![project(&h.source.receipt.lock().unwrap())],
                ),
            ),
        ],
    );
    let scan = |from_block, to_block| {
        s.scan(
            &AppDecryptor::default(),
            ScanOptions {
                from_block,
                to_block,
                ..Default::default()
            },
        )
        .unwrap()
    };
    scan(None, Some(2));
    let low = s.scan_status().unwrap();
    assert!(!low.is_synced && low.finalized_height == Some(5));
    scan(Some(7), None);
    let recent = s.scan_status().unwrap();
    assert_eq!(recent.finalized_height, Some(5));
    assert_eq!(recent.max_scanned_height, Some(8));
    assert_eq!(recent.fully_scanned_height, Some(2));
    assert!(!recent.scan_complete && !recent.is_synced);
    assert_eq!(recent.next_action, "update-head");
    let gaps = &recent.unscanned_ranges;
    assert_eq!(gaps.len(), 2);
    assert_eq!((gaps[0].from_block, gaps[0].to_block), (3, 6));
    assert_eq!((gaps[1].from_block, gaps[1].to_block), (9, 10));
    let p = recent.progress.unwrap();
    assert_eq!((p.overall.scanned_blocks, p.overall.total_blocks), (5, 11));
    scan(None, None);
    let filled = s.scan_status().unwrap();
    assert!(!filled.is_synced && filled.unscanned_ranges.len() == 1);
    assert_eq!(filled.finalized_height, Some(5));
    assert_eq!(filled.next_action, "update-head");
    // Progress can finish even if native finality still trails the index.
    assert_eq!(scan(None, None).notes, 1);
    let status = s.scan_status().unwrap();
    assert!(status.is_synced && status.unscanned_ranges.is_empty());
    assert_eq!(status.finalized_height, Some(5));
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn interrupted_forward_walk_does_not_publish_an_intermediate_target() {
    let h = harness();
    let mut partial = page(6, 7, "forward", vec![]);
    partial["nextCursor"] = json!("next");
    let (s, script) = session(
        &h,
        true,
        vec![
            (request(0, 10, "backward"), page(0, 5, "backward", vec![])),
            (request(6, 10, "forward"), partial),
            (request(8, 10, "forward"), page(8, 9, "forward", vec![])),
        ],
    );
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert_eq!(s.scan_status().unwrap().finalized_height, None);
    let cancel = CancellationToken::default();
    let interrupted = s.scan_with_progress(
        &AppDecryptor::default(),
        ScanOptions::default(),
        &cancel,
        |_| {
            cancel.cancel();
            Ok(())
        },
    );
    assert!(interrupted.is_err());
    let status = s.scan_status().unwrap();
    assert_eq!(status.fully_scanned_height, Some(7));
    assert!(status.finalized_height.is_none() && !status.is_synced);
    assert_eq!(status.suggested_scan_ranges[0].from_block, 8);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let status = s.scan_status().unwrap();
    assert_eq!(status.finalized_height, None);
    assert_eq!(status.unscanned_ranges[0].from_block, 10);
    assert!(!status.is_synced && script.lock().unwrap().is_empty());
}

#[test]
fn empty_poll_requires_an_adjacent_verified_endpoint_even_after_reopening() {
    use crate::public_history::{PublicHistory, PublicHistoryStore, Retention};
    let h = harness();
    let mut wait = page(0, 10, "backward", vec![]);
    wait["covered"] = Value::Null;
    let mut empty = page(9, 10, "forward", vec![]);
    empty["covered"] = Value::Null;
    let (s, script) = session(
        &h,
        true,
        vec![
            (request(0, 10, "backward"), wait),
            (request(0, 8, "backward"), page(0, 8, "backward", vec![])),
            (request(10, 10, "forward"), empty.clone()),
            (request(9, 10, "forward"), empty),
        ],
    );
    let scan = |session: &WalletSession, from_block, to_block| {
        session.scan(
            &AppDecryptor::default(),
            ScanOptions {
                from_block,
                to_block,
                ..Default::default()
            },
        )
    };
    assert_eq!(scan(&s, None, None).unwrap_err(), COMPACT_HISTORY_PENDING);
    assert!(!s.scan_status().unwrap().is_synced);
    scan(&s, None, Some(8)).unwrap();
    assert!(!s.scan_status().unwrap().is_synced);
    let public = Arc::new(
        PublicHistory::new(
            Arc::new(
                PublicHistoryStore::new(
                    Arc::new(MemoryAtomicRecords::default()),
                    Retention::default(),
                )
                .unwrap(),
            ),
            s.public_history.as_ref().unwrap().scope.clone(),
            s.source.clone(),
        )
        .unwrap(),
    );
    let s = s.with_public_history(public.clone()).unwrap();
    assert_eq!(
        scan(&s, Some(10), None).unwrap_err(),
        COMPACT_HISTORY_PENDING
    );
    assert!(!s.scan_status().unwrap().is_synced);
    let before = s.snapshot().unwrap().revision;
    assert_eq!(scan(&s, None, None).unwrap().block, block(8));
    assert_eq!(s.snapshot().unwrap().revision, before);
    let status = s.scan_status().unwrap();
    assert!(!status.is_synced && status.public_through.is_none());
    assert_eq!(status.finalized_height, None);
    assert!(public.snapshot().unwrap().coverage.is_empty());
    assert!(script.lock().unwrap().is_empty());
    public.store.rewind(&public.scope, None).unwrap();
    let status = s.scan_status().unwrap();
    assert!(status.invalidated && !status.is_synced && status.finalized_height.is_none());
}

#[test]
fn split_block_defers_coverage_and_failures_cannot_reset_or_advance() {
    for broken in [true, false] {
        let h = harness();
        let (params, mut first_page) = first(&h);
        first_page["blocks"][0]["parts"] = json!(2);
        first_page["covered"] = Value::Null;
        first_page["nextCursor"] = json!("A");
        let mut last = first_page["blocks"][0].clone();
        last["part"] = json!(1);
        last["transactions"] = json!([{"txHash":B256::with_last_byte(20),"txIndex":1,"changes":[
            {"logIndex":4,"emitter":core(),"name":"TreeCreated","args":{"treeId":"2"}}]}]);
        if broken {
            last["timestamp"] = json!(1234);
        }
        let mut continuation = params.clone();
        continuation["cursor"] = json!("A");
        let (s, script) = session(
            &h,
            true,
            vec![
                (params, first_page),
                (continuation, page(0, 10, "backward", vec![last])),
            ],
        );
        let mut progress = vec![];
        let result = s.scan_with_progress(
            &AppDecryptor::default(),
            ScanOptions::default(),
            &CancellationToken::default(),
            |r| {
                progress.push(r.block.number);
                Ok(())
            },
        );
        assert_eq!(result.is_err(), broken);
        assert!(script.lock().unwrap().is_empty());
        assert_eq!(progress.len(), usize::from(!broken));
        assert_eq!(s.snapshot().unwrap().notes.len(), usize::from(!broken));
        assert_eq!(s.scan_status().unwrap().public_through.is_none(), broken);
    }
}

#[test]
fn decrypt_failure_bad_membership_and_mid_commit_fork_leave_coverage_pending() {
    for mode in 0..3 {
        let h = harness();
        let (s, _) = session(&h, true, vec![first(&h)]);
        match mode {
            1 => h.chain.roots.lock().unwrap().clear(),
            2 => {
                let source = h.source.clone();
                *h.source.membership_hook.lock().unwrap() =
                    Some(Box::new(move || source.fork.store(true, Ordering::SeqCst)));
            }
            _ => {}
        }
        assert!(s
            .scan(
                &AppDecryptor {
                    fail: mode == 0,
                    ..Default::default()
                },
                ScanOptions::default()
            )
            .is_err());
        assert_eq!(s.snapshot().unwrap().revision, 0);
        assert!(s.scan_status().unwrap().public_through.is_none());
    }
}

#[test]
fn inconsistent_header_read_preserves_inventory_and_locks() {
    let h = harness();
    let (s, script) = session(&h, true, vec![first(&h)]);
    let decryptor = AppDecryptor::default();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    assert_eq!(s.scan_status().unwrap().finalized_height, None);
    let pending = s.prepare_transfer(transfer(&h)).unwrap();

    // The index alone reports a different branch. The independent chain
    // rejects it, so this is not a confirmed reorg.
    let before = s.snapshot().unwrap().revision;
    h.source.fork.store(true, Ordering::SeqCst);
    assert!(s.scan(&decryptor, ScanOptions::default()).is_err());
    let status = s.scan_status().unwrap();
    assert!(!status.invalidated);
    assert_eq!(s.snapshot().unwrap().revision, before);
    assert!(script.lock().unwrap().is_empty());
    h.source.fork.store(false, Ordering::SeqCst);
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    assert!(s.scan_status().unwrap().is_synced);
    let state = s.snapshot().unwrap();
    assert_eq!(state.operations.len(), 1);
    assert_eq!(
        state.notes[&h.commitment].reserved_by.as_deref(),
        Some(pending.id())
    );
    assert!(s.prepare_transfer(transfer(&h)).is_err());
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn pending_tip_does_not_starve_older_history_and_pending_reset_preserves_revision() {
    let h = harness();
    h.chain.height.store(1_000_010, Ordering::SeqCst);
    h.source.indexed_height.store(1_000_010, Ordering::SeqCst);
    let mut pending = page(0, 10, "backward", vec![]);
    pending["covered"] = Value::Null;
    let (s, script) = session(
        &h,
        true,
        vec![
            (request(11, 1_000_010, "backward"), pending.clone()),
            first(&h),
            (request(11, 1_000_010, "backward"), pending.clone()),
            (request(0, 10, "backward"), pending),
        ],
    );
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let mut request = transfer(&h);
    request.deadline = block(1_000_010).timestamp + 100;
    let operation = s.prepare_transfer(request).unwrap();
    let before = s.snapshot().unwrap();
    assert_eq!(before.discovery_through, Some(block(10)));
    let options = ScanOptions {
        reset: true,
        from_block: Some(0),
        ..Default::default()
    };
    assert_eq!(
        s.scan(&AppDecryptor::default(), options).unwrap_err(),
        COMPACT_HISTORY_PENDING
    );
    let after = s.snapshot().unwrap();
    assert_eq!(before.revision, after.revision);
    assert_eq!(before.discovery_ranges, after.discovery_ranges);
    assert_eq!(
        after.notes[&h.commitment].reserved_by.as_deref(),
        Some(operation.id())
    );
    assert_eq!(
        after.operations[operation.id()].status,
        before.operations[operation.id()].status
    );
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn expired_cursor_only_restarts_the_gap_and_never_releases_a_reserved_note() {
    let h = harness();
    let (params, mut first_page) = first(&h);
    first_page["covered"]["from"] = json!(8);
    first_page["nextCursor"] = json!("expired");
    let mut next = params.clone();
    next["cursor"] = json!("expired");
    let mut check = request(10, 10, "backward");
    check["blockHash"] = json!(block(10).hash);
    let recheck = page(10, 10, "backward", vec![first_page["blocks"][0].clone()]);
    let (s, script) = session(
        &h,
        true,
        vec![
            first(&h),
            (params, first_page),
            (
                next,
                json!({"error":{"code":-32102,"message":"expired","data":{"reason":"CURSOR_INVALID"}}}),
            ),
            (check, recheck),
            (request(0, 7, "backward"), page(0, 7, "backward", vec![])),
        ],
    );
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let pending = s.prepare_transfer(transfer(&h)).unwrap();
    let mut progress = vec![];
    let result = s
        .scan_with_progress(
            &AppDecryptor::default(),
            ScanOptions {
                reset: true,
                ..Default::default()
            },
            &CancellationToken::default(),
            |r| {
                let state = s.snapshot()?;
                assert_eq!(state.notes.len(), 1);
                assert_eq!(state.operations.len(), 1);
                assert_eq!(
                    state.notes[&h.commitment].reserved_by.as_deref(),
                    Some(pending.id())
                );
                progress.push((r.block.number, r.notes));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(progress, [(10, 1), (7, 0)]);
    assert_eq!(result.notes, 1);
    assert!(s.scan_status().unwrap().is_synced);
    assert!(script.lock().unwrap().is_empty());
    assert!(s.prepare_transfer(transfer(&h)).is_err());
    assert_eq!(s.snapshot().unwrap().operations.len(), 1);
}

#[test]
fn cancellation_resumes_only_the_uncommitted_gap_at_a_new_cursor() {
    let h = harness();
    let (params, mut data) = first(&h);
    data["covered"]["from"] = json!(8);
    data["nextCursor"] = json!("do-not-persist");
    let (s, script) = session(
        &h,
        true,
        vec![
            (params, data),
            (request(0, 7, "backward"), page(0, 7, "backward", vec![])),
        ],
    );
    let token = CancellationToken::default();
    let stopped = s.scan_with_progress(
        &AppDecryptor::default(),
        ScanOptions::default(),
        &token,
        |_| {
            token.cancel();
            Ok(())
        },
    );
    assert!(stopped.is_err());
    let state = s.snapshot().unwrap();
    assert!(state.discovery_through.is_none());
    assert_eq!(state.discovery_ranges[0].from_block, 8);
    assert_eq!(state.notes.len(), 1);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert!(s.scan_status().unwrap().is_synced);
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn compact_older_parent_replays_draw_forward_without_receipt_discovery() {
    reverse_credit_discovery_fixture(true, false, true);
}

pub(super) fn check_credit_replay(
    h: &Harness,
    decryptor: &dyn crate::delivery::DeliveryDecryptor,
    parent: B256,
    successor: B256,
) {
    h.source.compact_finalized.store(6, Ordering::SeqCst);
    let draw = project(&h.source.receipt.lock().unwrap());
    let create = project(&h.source.extra_receipts.lock().unwrap()[0]);
    // The native chain already reports the parent spent, but its successor
    // is not indexed yet. Even with zero recent records both roles are needed
    // after reopening: this decryptor recognizes only the parent ciphertexts.
    let (base, late) = session(
        h,
        true,
        vec![
            (
                request(0, 6, "backward"),
                page(0, 6, "backward", vec![create.clone()]),
            ),
            (
                request(7, 10, "forward"),
                page(7, 10, "forward", vec![draw.clone()]),
            ),
        ],
    );
    let records = Arc::new(MemoryAtomicRecords::default());
    let open = || {
        WalletSession::connect_with_public_history(
            base.invisi.clone(),
            base.wallet.clone(),
            Arc::new(RecordWalletStore::with_recent_records(records.clone(), [27; 32], 0).unwrap()),
            base.source.clone(),
            "lagging-credit-index",
            base.public_history.clone().unwrap(),
        )
        .unwrap()
    };
    h.source.indexed_height.store(6, Ordering::SeqCst);
    open().scan(decryptor, ScanOptions::default()).unwrap();
    let parents = open().snapshot().unwrap();
    h.source.indexed_height.store(10, Ordering::SeqCst);
    open().scan(decryptor, ScanOptions::default()).unwrap();
    let children = open().snapshot().unwrap();
    for role in [CreditRole::Owner, CreditRole::Spender] {
        assert!(parents.credits[&credit_key(parent, role)].consumed);
        assert!(!children.credits[&credit_key(successor, role)].consumed);
    }
    assert!(late.lock().unwrap().is_empty());
    assert!(open().scan_status().unwrap().is_synced);
    let (s, script) = session(
        h,
        true,
        vec![
            (
                request(0, 10, "backward"),
                page(0, 10, "backward", vec![draw.clone(), create.clone()]),
            ),
            (
                request(4, 10, "forward"),
                page(4, 10, "forward", vec![create, draw]),
            ),
        ],
    );
    s.scan(
        decryptor,
        ScanOptions {
            page_size: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let state = s.snapshot().unwrap();
    assert!(state.credit_replay_from.is_none());
    for role in [CreditRole::Owner, CreditRole::Spender] {
        assert!(state.credits[&credit_key(parent, role)].consumed);
        assert!(!state.credits[&credit_key(successor, role)].consumed);
    }
    h.chain.fork_from.store(7, Ordering::SeqCst);
    h.chain.spent.lock().unwrap().clear();
    replacement(h, &script, 7, 10, "forward");
    s.scan(decryptor, ScanOptions::default()).unwrap();
    let state = s.snapshot().unwrap();
    for role in [CreditRole::Owner, CreditRole::Spender] {
        assert!(!state.credits[&credit_key(parent, role)].consumed);
        assert!(!state.credits.contains_key(&credit_key(successor, role)));
    }
    assert!(script.lock().unwrap().is_empty());
    assert_eq!(h.source.receipt_reads.load(Ordering::SeqCst), 0);
    assert_eq!(h.source.discovery_reads.load(Ordering::SeqCst), 0);
}

#[test]
fn receipt_and_offline_scans_require_reset_after_compact_even_on_encrypted_reopen() {
    for offline in [false, true] {
        let h = harness();
        let (base, _) = session(&h, true, vec![first(&h)]);
        let records = Arc::new(MemoryAtomicRecords::default());
        let history = base.public_history.clone().unwrap();
        let reopen = || {
            WalletSession::connect_with_public_history(
                base.invisi.clone(),
                base.wallet.clone(),
                Arc::new(RecordWalletStore::new(records.clone(), [17; 32]).unwrap()),
                base.source.clone(),
                "receipt-switch",
                history.clone(),
            )
            .unwrap()
        };
        let original = reopen();
        original
            .scan(&AppDecryptor::default(), ScanOptions::default())
            .unwrap();
        let before = original.snapshot().unwrap();
        assert!(before.compact_history);
        drop(original);
        let reopened = reopen();
        let audit = reopened.scan_status_with_receipts().unwrap();
        assert!(audit.compact_history && audit.invalidated && !audit.is_synced);
        assert_eq!(audit.public_through, None);
        assert_eq!(audit.account_through, None);
        assert!(reopened.scan_status().unwrap().is_synced);
        assert!(reopened
            .refresh(RefreshOptions::from_block(0))
            .unwrap_err()
            .contains("requires reset"));
        history
            .sync(PublicSyncOptions::default(), &CancellationToken::default())
            .unwrap();
        if offline {
            h.chain.offline.store(true, Ordering::SeqCst);
        }
        let scan = |reset, fail| {
            let options = ScanOptions {
                offline,
                reset,
                ..Default::default()
            };
            let decryptor = AppDecryptor {
                fail,
                ..Default::default()
            };
            if offline {
                reopened.scan(&decryptor, options)
            } else {
                reopened.scan_with_receipts(
                    &decryptor,
                    options,
                    &CancellationToken::default(),
                    |_| Ok(()),
                )
            }
        };
        assert!(scan(false, false).unwrap_err().contains("requires reset"));
        assert!(scan(true, true).is_err());
        let unchanged = reopened.snapshot().unwrap();
        assert!(unchanged.compact_history);
        assert_eq!(unchanged.revision, before.revision);
        assert_eq!(unchanged.discovery_ranges, before.discovery_ranges);
        assert_eq!(scan(true, false).unwrap().notes, 1);
        let status = reopened.scan_status_with_receipts().unwrap();
        assert!(!status.compact_history && !status.invalidated && status.is_synced);
        assert!(reopened
            .snapshot()
            .unwrap()
            .notes
            .contains_key(&h.commitment));
        assert_eq!(
            reopened.snapshot().unwrap().observed_through.is_none(),
            offline
        );
        scan(false, false).unwrap();
    }
}

#[test]
fn pending_tip_allows_credit_replay_without_claiming_new_discovery() {
    let h = harness();
    let mut pending = page(11, 12, "forward", vec![]);
    pending["covered"] = Value::Null;
    let (s, script) = session(
        &h,
        true,
        vec![
            first(&h),
            (request(11, 12, "forward"), pending),
            (request(4, 10, "forward"), page(4, 10, "forward", vec![])),
        ],
    );
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let mut state = s.snapshot().unwrap();
    state.credit_replay_from = Some(4);
    state.credit_replay_target = Some(10);
    state.credit_replay_revision = 1;
    s.commit(state).unwrap();
    let status = s.scan_status().unwrap();
    assert!(status.scan_complete && !status.is_synced && status.credit_recovery_pending);
    assert_eq!(status.next_action, "recover-credit");
    h.source.indexed_height.store(12, Ordering::SeqCst);
    h.chain.height.store(12, Ordering::SeqCst);
    s.scan_with_progress(
        &AppDecryptor::default(),
        ScanOptions::default(),
        &CancellationToken::default(),
        |_| panic!("replay reported as new discovery"),
    )
    .unwrap();
    let status = s.scan_status().unwrap();
    assert!(!status.credit_recovery_pending && !status.is_synced);
    assert_eq!(status.account_through, Some(block(10)));
    assert_eq!(status.finalized_height, None);
    assert_eq!(status.unscanned_ranges[0].from_block, 11);
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn reset_validates_the_requested_range_and_allows_an_internal_tip_first_receipt_page() {
    let h = harness();
    let (s, _) = session(&h, true, vec![first(&h)]);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let operation = s.prepare_transfer(transfer(&h)).unwrap();
    let before = s.snapshot().unwrap();
    let bad = ScanOptions {
        from_block: Some(1),
        reset: true,
        ..Default::default()
    };
    let cancel = CancellationToken::default();
    assert!(s
        .scan_compact(&AppDecryptor::default(), bad.clone())
        .unwrap_err()
        .contains("deployment"));
    assert!(s
        .scan_with_receipts(&AppDecryptor::default(), bad.clone(), &cancel, |_| Ok(()))
        .unwrap_err()
        .contains("deployment"));
    assert!(s
        .scan(
            &AppDecryptor::default(),
            ScanOptions {
                offline: true,
                ..bad
            }
        )
        .unwrap_err()
        .contains("deployment"));
    assert!(s
        .refresh(RefreshOptions {
            reset: true,
            ..RefreshOptions::from_block(1)
        })
        .unwrap_err()
        .contains("deployment"));
    assert_eq!(s.snapshot().unwrap().revision, before.revision);
    let reset = ScanOptions {
        from_block: Some(0),
        page_size: 3,
        reset: true,
        ..Default::default()
    };
    let fail = AppDecryptor {
        fail: true,
        ..Default::default()
    };
    assert!(s
        .scan_with_receipts(&fail, reset.clone(), &cancel, |_| Ok(()))
        .is_err());
    let intact = s.snapshot().unwrap();
    assert_eq!(intact.revision, before.revision);
    assert_eq!(
        intact.notes[&h.commitment].reserved_by.as_deref(),
        Some(operation.id())
    );
    assert_eq!(
        intact.operations[operation.id()].status,
        before.operations[operation.id()].status
    );
    let mut windows = vec![];
    s.scan_with_receipts(&AppDecryptor::default(), reset, &cancel, |_| {
        windows.push(s.snapshot()?.discovery_ranges[0].from_block);
        Ok(())
    })
    .unwrap();
    assert_eq!(windows, [8, 5, 2, 0]);
    let after = s.snapshot().unwrap();
    assert!(!after.compact_history);
    assert_eq!(after.discovery_through, Some(block(10)));
    assert_eq!(
        after.notes[&h.commitment].reserved_by.as_deref(),
        Some(operation.id())
    );
}

#[test]
fn compact_reader_caps_status_and_owned_membership_before_authenticating_an_ahead_index() {
    struct Local {
        receipt: CanonicalReceipt,
        reads: Mutex<Vec<u64>>,
    }
    impl rpc::CanonicalChain for Local {
        fn chain_id(&self) -> rpc::Result<u64> {
            Ok(context().chain_id)
        }
        fn block(&self, n: u64) -> rpc::Result<CanonicalBlock> {
            self.reads.lock().unwrap().push(n);
            if n > 10 {
                return Err(rpc::Error::Invalid("future header unavailable"));
            }
            Ok(block(n))
        }
        fn code_at(&self, _: Address, _: Option<u64>) -> rpc::Result<Vec<u8>> {
            unreachable!()
        }
        fn call(&self, address: Address, _: &[u8], n: u64) -> rpc::Result<Vec<u8>> {
            assert_eq!((address, n), (core(), 10));
            Ok(B256::with_last_byte(1).to_vec())
        }
    }
    impl rpc::CanonicalHead for Local {
        fn head(&self) -> rpc::Result<CanonicalBlock> {
            Ok(block(10))
        }
    }
    impl rpc::ChainTransactions for Local {
        fn transaction(&self, _: B256) -> rpc::Result<Option<CanonicalTransaction>> {
            unreachable!()
        }
    }
    impl rpc::ChainReceipts for Local {
        fn receipt(&self, hash: B256) -> rpc::Result<Option<CanonicalReceipt>> {
            assert_eq!(hash, self.receipt.transaction_hash);
            Ok(Some(self.receipt.clone()))
        }
    }
    struct Ahead {
        deployment: rpc::ProtocolDeployment,
        advertised: CanonicalBlock,
        target: u64,
        projected: Value,
        root: B256,
        commitment: B256,
    }
    impl rpc::RpcTransport for Ahead {
        fn send(&self, q: &Value) -> rpc::Result<Value> {
            let root = json!({"treeId":"1","root":self.root,"leafCount":1,"block":block(10)});
            let result = match q["method"].as_str().unwrap() {
                "invisi_getStatus" => {
                    json!({"deployment":self.deployment,"apiVersion":"v1","protocolVersion":"1","indexedHead":self.advertised})
                }
                "invisi_getEvents" => {
                    assert_eq!(q["params"], json!([request(0, self.target, "backward")]));
                    let changes = if self.target == 10 {
                        vec![self.projected.clone()]
                    } else {
                        vec![]
                    };
                    page(0, self.target, "backward", changes)
                }
                "invisi_getRoots" => json!([root]),
                "invisi_getMembership" => {
                    json!({"anchor":root,"leafIndex":0,"commitment":self.commitment,"siblings":vec![B256::ZERO;16]})
                }
                _ => panic!("unexpected call {}", q["method"]),
            };
            Ok(json!({"jsonrpc":"2.0","id":q["id"],"result":result}))
        }
    }
    for (requested, expected, conflict) in
        [(None, 10, false), (Some(8), 8, false), (None, 10, true)]
    {
        let h = harness();
        let pinned = rpc::ProtocolDeployment {
            chain_id: context().chain_id.to_string(),
            protocol: rpc::ContractDeployment {
                address: core(),
                runtime_code_hash: B256::with_last_byte(5),
                from_block: 0,
            },
            registry: None,
            broadcaster_registry: None,
        };
        let receipt = h.source.receipt.lock().unwrap().clone();
        let mut advertised = block(20);
        if conflict {
            advertised = block(10);
            advertised.hash = B256::with_last_byte(100);
        }
        let source = Arc::new(
            rpc::ProtocolRpcClient::new(
                Ahead {
                    deployment: pinned.clone(),
                    advertised,
                    target: expected,
                    projected: project(&receipt),
                    root: sdk::field_word(h.source.proofs.lock().unwrap()[&h.commitment].3),
                    commitment: h.commitment,
                },
                Local {
                    receipt,
                    reads: Mutex::default(),
                },
                pinned,
            )
            .unwrap(),
        );
        let wallet = WalletSession::connect(
            h.session.invisi.clone(),
            h.session.wallet.clone(),
            h.store.clone(),
            source.clone(),
            "ahead",
        )
        .unwrap();
        let result = wallet.scan_compact(
            &AppDecryptor::default(),
            ScanOptions {
                to_block: requested,
                ..Default::default()
            },
        );
        if conflict {
            assert!(result.is_err());
            assert_eq!(wallet.snapshot().unwrap().revision, 0);
            continue;
        }
        assert_eq!(result.unwrap().notes, usize::from(expected == 10));
        let status = wallet.scan_status().unwrap();
        assert_eq!(status.chain_height, Some(10));
        assert_eq!(status.indexed_height, Some(10));
        assert_eq!(status.account_through, Some(block(expected)));
        assert_eq!(status.is_synced, expected == 10);
        assert!(source.chain.reads.lock().unwrap().iter().all(|n| *n <= 10));
        // Exact APIs must still authenticate the full advertised header.
        assert!(source.get_indexed_head().is_err());
        assert!(source.get_status().is_err());
        assert_eq!(source.chain.reads.lock().unwrap().last(), Some(&20));
    }
}

#[test]
fn receipt_reset_fences_old_compact_archive_until_rediscovery() {
    let h = harness();
    let (base, _) = session(&h, true, vec![first(&h)]);
    let records = Arc::new(MemoryAtomicRecords::default());
    let history = base.public_history.clone().unwrap();
    let s = WalletSession::connect_with_public_history(
        base.invisi.clone(),
        base.wallet.clone(),
        Arc::new(RecordWalletStore::with_recent_records(records.clone(), [17; 32], 0).unwrap()),
        base.source.clone(),
        "receipt-switch-2",
        history.clone(),
    )
    .unwrap();
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(sdk::field_word(h.note.nullifier().unwrap()));
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert!(s.snapshot().unwrap().compact_history);
    let before = s.record_page(None, 100).unwrap();
    assert!(before.entries[0].archived);
    assert_eq!(before.entries[0].canonical, "current");
    s.scan_with_receipts(
        &AppDecryptor::default(),
        ScanOptions {
            reset: true,
            to_block: Some(9),
            ..Default::default()
        },
        &CancellationToken::default(),
        |_| Ok(()),
    )
    .unwrap();
    assert!(!s.snapshot().unwrap().compact_history);
    assert_eq!(s.snapshot().unwrap().discovery_through.unwrap().number, 9);
    let after = s.record_page(None, 100).unwrap();
    assert_eq!(after.entries.len(), 1);
    assert!(after.entries[0].archived);
    assert_eq!(after.entries[0].canonical, "unknown");
    assert!(s.snapshot().unwrap().notes.is_empty());
    // A new receipt-backed discovery replaces the archived row, not its ID.
    s.scan_with_receipts(
        &AppDecryptor::default(),
        ScanOptions::default(),
        &CancellationToken::default(),
        |_| Ok(()),
    )
    .unwrap();
    let verified = s
        .history_page(HistoryDirection::Incoming, None, 100, None)
        .unwrap();
    assert_eq!(verified.items.len(), 1);
    assert!(verified.items[0].archived);
    assert_eq!(verified.items[0].canonical, "current");
}
#[test]
fn bounded_compact_scan_preserves_offline_receipt_head() {
    let h = harness();
    let (s, _) = session(
        &h,
        true,
        vec![(request(0, 9, "backward"), page(0, 9, "backward", vec![]))],
    );
    let history = s.public_history.clone().unwrap();
    history
        .sync(PublicSyncOptions::default(), &CancellationToken::default())
        .unwrap();
    assert_eq!(history.snapshot().unwrap().indexed_head.unwrap().number, 10);
    s.scan(
        &AppDecryptor::default(),
        ScanOptions {
            to_block: Some(9),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(history.acquire_offline(0, 10).is_ok());
    assert_eq!(history.snapshot().unwrap().indexed_head.unwrap().number, 10);
    assert_eq!(s.scan_status().unwrap().account_through, Some(block(9)));
    assert_eq!(
        s.scan_status_with_receipts().unwrap().indexed_height,
        Some(10)
    );
    let audit = s
        .scan_with_receipts(
            &AppDecryptor::default(),
            ScanOptions {
                reset: true,
                offline: true,
                to_block: Some(10),
                ..Default::default()
            },
            &CancellationToken::default(),
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(audit.block, block(10));
    assert_eq!(audit.notes, 1);
}
// The old note's own root has fallen outside the RPC root window. Both paths
// must be verified against a retained root without extending discovery to it.
#[test]
fn compact_old_note_at_lagging_index_keeps_distinct_proof_and_discovery_heights() {
    struct Local;
    impl rpc::CanonicalChain for Local {
        fn trusts_compact_events(&self, _: &rpc::ProtocolDeployment) -> bool {
            true
        }
        fn batch_compact_memberships(&self, _: &rpc::ProtocolDeployment) -> bool {
            true
        }
        fn chain_id(&self) -> rpc::Result<u64> {
            Ok(context().chain_id)
        }
        fn block(&self, n: u64) -> rpc::Result<CanonicalBlock> {
            assert!(n <= 10);
            Ok(block(n))
        }
        fn code_at(&self, _: Address, _: Option<u64>) -> rpc::Result<Vec<u8>> {
            unreachable!()
        }
        fn call(&self, address: Address, _: &[u8], n: u64) -> rpc::Result<Vec<u8>> {
            assert_eq!((address, n), (core(), 10));
            Ok(B256::with_last_byte(1).to_vec())
        }
    }
    impl rpc::CanonicalHead for Local {
        fn head(&self) -> rpc::Result<CanonicalBlock> {
            Ok(block(10))
        }
    }
    impl rpc::ChainTransactions for Local {
        fn transaction(&self, _: B256) -> rpc::Result<Option<CanonicalTransaction>> {
            unreachable!()
        }
    }
    impl rpc::ChainReceipts for Local {
        fn receipt(&self, _: B256) -> rpc::Result<Option<CanonicalReceipt>> {
            unreachable!()
        }
    }
    struct Behind {
        deployment: rpc::ProtocolDeployment,
        old: Value,
        recent: Value,
        root: B256,
        leaves: [B256; 2],
        batches: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl rpc::RpcTransport for Behind {
        fn send(&self, q: &Value) -> rpc::Result<Value> {
            if let Some(requests) = q.as_array() {
                assert_eq!(requests.len(), 2);
                let mut rows = requests
                    .iter()
                    .rev()
                    .map(|q| {
                        assert_eq!(q["method"], "invisi_getMembership");
                        self.send(q)
                    })
                    .collect::<rpc::Result<Vec<_>>>()?;
                // The first attempt loses one path. It must leave the page pending.
                if self.batches.fetch_add(1, Ordering::SeqCst) == 0 {
                    rows.pop();
                }
                return Ok(Value::Array(rows));
            }
            let root = json!({"treeId":"1","root":self.root,"leafCount":2,"block":block(9)});
            let result = match q["method"].as_str().unwrap() {
                "invisi_getStatus" => {
                    json!({"deployment":self.deployment,"apiVersion":"v1","protocolVersion":"1","indexedHead":block(9)})
                }
                "invisi_getEvents" => {
                    let target = q["params"][0]["toBlock"].as_u64().unwrap();
                    assert_eq!(q["params"], json!([request(0, target, "backward")]));
                    let changes = match target {
                        9 => vec![self.recent.clone(), self.old.clone()],
                        4 => vec![self.old.clone()],
                        _ => panic!("unexpected target {target}"),
                    };
                    page(0, target, "backward", changes)
                }
                // A concurrent update must not be used past the indexed bound.
                "invisi_getRoots" => {
                    json!([{"treeId":"1","root":B256::with_last_byte(17),"leafCount":3,"block":block(10)},root])
                }
                "invisi_getMembership" => {
                    assert_eq!(q["params"][2], json!(self.root));
                    let index = q["params"][1].as_u64().unwrap() as usize;
                    let mut path = vec![B256::ZERO; 16];
                    path[0] = self.leaves[1 - index];
                    json!({"anchor":root,"leafIndex":index,"commitment":self.leaves[index],"siblings":path})
                }
                _ => panic!("unexpected call {}", q["method"]),
            };
            Ok(json!({"jsonrpc":"2.0","id":q["id"],"result":result}))
        }
    }
    let h = harness();
    let pinned = rpc::ProtocolDeployment {
        chain_id: context().chain_id.to_string(),
        protocol: rpc::ContractDeployment {
            address: core(),
            runtime_code_hash: B256::with_last_byte(5),
            from_block: 0,
        },
        registry: None,
        broadcaster_registry: None,
    };
    h.chain.preparation_enabled.store(true, Ordering::SeqCst);
    let mut old = h.source.receipt.lock().unwrap().clone();
    old.block = block(4);
    let other = harness_for_note_amount(context(), 994);
    let mut recent = other.source.receipt.lock().unwrap().clone();
    recent.block = block(9);
    recent.transaction_hash = B256::with_last_byte(39);
    let mut insertion = event::<P::CommitmentsInserted>(&recent.logs[2]);
    insertion.startLeafIndex = 1;
    recent.logs[2] = log(&insertion, 2);
    let mut outputs = event::<P::NoteOutputs>(&recent.logs[3]);
    outputs.startLeafIndex = 1;
    recent.logs[3] = log(&outputs, 3);
    let mut path = [U256::ZERO; 16];
    path[0] = U256::from_be_slice(h.commitment.as_slice());
    let root =
        sdk::merkle_root(U256::from_be_slice(other.commitment.as_slice()), 1, &path).unwrap();
    h.chain.roots.lock().unwrap().insert(sdk::field_word(root));
    let batches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let source = Arc::new(
        rpc::ProtocolRpcClient::new(
            Behind {
                deployment: pinned.clone(),
                old: project(&old),
                recent: project(&recent),
                root: sdk::field_word(root),
                leaves: [h.commitment, other.commitment],
                batches: batches.clone(),
            },
            Local,
            pinned,
        )
        .unwrap(),
    );
    for target in [9, 4] {
        let wallet = WalletSession::connect(
            h.session.invisi.clone(),
            h.session.wallet.clone(),
            Arc::new(MemoryWalletStore::default()),
            source.clone(),
            "behind",
        )
        .unwrap();
        let mut progress = vec![];
        let result = wallet
            .scan_compact_with_progress(
                &AppDecryptor::default(),
                ScanOptions {
                    to_block: if target == 9 { None } else { Some(target) },
                    page_size: 1,
                    ..Default::default()
                },
                &CancellationToken::default(),
                |r| {
                    progress.push(r.block.number);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(progress, if target == 9 { vec![9, 8] } else { vec![4] });
        assert_eq!(result.block, block(target));
        let state = wallet.snapshot().unwrap();
        assert_eq!(state.discovery_through, Some(block(target)));
        assert_eq!(state.observed_through, Some(block(10)));
        assert_eq!(state.notes.len(), progress.len());
        assert_eq!(state.notes[&h.commitment].block, block(4));
        assert!(state.notes.values().all(|n| n.input.root == root));
        assert_eq!(state.preparation_snapshot.unwrap().facts.block, block(10));
    }
    let fresh = WalletSession::connect(
        h.session.invisi.clone(),
        h.session.wallet.clone(),
        Arc::new(MemoryWalletStore::default()),
        source,
        "first-sync",
    )
    .unwrap();
    let before = fresh.snapshot().unwrap();
    let scan = || fresh.scan_compact(&AppDecryptor::default(), ScanOptions::default());
    assert!(scan()
        .unwrap_err()
        .contains("batch response count mismatch"));
    let failed = fresh.snapshot().unwrap();
    assert_eq!(failed.revision, before.revision);
    assert!(failed.notes.is_empty());
    assert!(failed.discovery_through.is_none());
    scan().unwrap();
    assert_eq!(batches.load(Ordering::SeqCst), 2);
    let state = fresh.snapshot().unwrap();
    assert_eq!(state.discovery_through, Some(block(9)));
    assert!(missing_ranges(&account_coverage(&state, 0), 0, 9).is_empty());
    assert_eq!(state.notes.len(), 2);
    let token = sdk::word_address(h.note.token_address).unwrap();
    let total = h.note.amount + other.note.amount;
    assert_eq!(fresh.balance(token).unwrap().known, total);
    assert_eq!(fresh.balance(token).unwrap().available, Some(total));
}

fn replacement(h: &Harness, script: &Script, from: u64, to: u64, direction: &str) {
    let mut next = page(from, to, direction, vec![]);
    next["covered"]["endHash"] = json!(h.chain.current_block(to).hash);
    script
        .lock()
        .unwrap()
        .push_back((request(from, to, direction), next));
}

#[test]
fn same_height_reorg_clips_disjoint_ranges_before_new_finality_and_removes_orphan() {
    let h = harness();
    h.source.compact_finalized.store(7, Ordering::SeqCst);
    let note = project(&h.source.receipt.lock().unwrap());
    let (s, script) = session(
        &h,
        true,
        vec![
            (request(0, 2, "backward"), page(0, 2, "backward", vec![])),
            (
                request(6, 10, "forward"),
                page(6, 10, "forward", vec![note]),
            ),
        ],
    );
    let decryptor = AppDecryptor::default();
    s.scan(
        &decryptor,
        ScanOptions {
            to_block: Some(2),
            ..Default::default()
        },
    )
    .unwrap();
    s.scan(
        &decryptor,
        ScanOptions {
            from_block: Some(6),
            ..Default::default()
        },
    )
    .unwrap();
    let status = s.scan_status().unwrap();
    assert_eq!(status.finalized_height, Some(7));
    assert!(!status.is_synced);
    assert_eq!(s.snapshot().unwrap().notes.len(), 1);
    let prior = s
        .public_history
        .as_ref()
        .unwrap()
        .snapshot()
        .unwrap()
        .generation;
    h.chain.fork_from.store(8, Ordering::SeqCst);
    h.source.compact_finalized.store(10, Ordering::SeqCst);
    replacement(&h, &script, 8, 10, "forward");
    replacement(&h, &script, 3, 5, "backward");
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    let status = s.scan_status().unwrap();
    assert!(status.is_synced && !status.invalidated);
    assert_eq!(status.account_through, Some(h.chain.current_block(10)));
    assert_eq!(status.finalized_height, Some(10));
    assert!(s.snapshot().unwrap().notes.is_empty());
    let public = s.public_history.as_ref().unwrap().snapshot().unwrap();
    assert_eq!(public.generation, prior + 1);
    assert_eq!(public.reorg_from, Some(8));
    assert_eq!(public.through, Some(h.chain.current_block(10)));
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn reorg_restores_cold_inputs_and_externalized_locks_without_resubmitting() {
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
    let open = || {
        WalletSession::connect_with_public_history(
            base.invisi.clone(),
            base.wallet.clone(),
            Arc::new(RecordWalletStore::with_recent_records(records.clone(), [17; 32], 0).unwrap()),
            base.source.clone(),
            "compact-rollback",
            base.public_history.clone().unwrap(),
        )
        .unwrap()
    };
    let s = open();
    let decryptor = AppDecryptor::default();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    let pending = s.prepare_transfer(transfer(&h)).unwrap();
    let mut state = s.snapshot().unwrap();
    let hash = B256::with_last_byte(42);
    let op = state.operations.get_mut(pending.id()).unwrap();
    op.transaction_hash = Some(hash);
    op.externalized = true;
    op.status = OperationStatus::Confirmed;
    op.resolved_at = Some(block(12));
    op.broadcaster_submission_id = Some("existing-submission".into());
    let input = state.notes.get_mut(&h.commitment).unwrap();
    input.spent = true;
    input.reserved_by = None;
    s.commit(state).unwrap();
    assert!(s.snapshot().unwrap().notes.is_empty());
    assert!(s.snapshot().unwrap().operations.is_empty());
    h.chain.fork_from.store(11, Ordering::SeqCst);
    h.source.compact_finalized.store(12, Ordering::SeqCst);
    replacement(&h, &script, 11, 12, "forward");
    let s = open();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    let state = open().snapshot().unwrap();
    let op = &state.operations[pending.id()];
    assert!(op.externalized && op.status == OperationStatus::Reorged);
    assert_eq!(op.transaction_hash, Some(hash));
    assert_eq!(
        op.broadcaster_submission_id.as_deref(),
        Some("existing-submission")
    );
    assert!(op.resolved_at.is_none());
    assert!(!state.notes[&h.commitment].spent);
    assert_eq!(
        state.notes[&h.commitment].reserved_by.as_deref(),
        Some(pending.id())
    );
    assert!(s.prepare_transfer(transfer(&h)).is_err());
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn missing_checkpoint_replays_only_after_confirmed_conflict_and_ignores_legacy_tip() {
    let h = harness();
    let (s, script) = session(&h, true, vec![first(&h)]);
    let decryptor = AppDecryptor::default();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    let public = s.public_history.as_ref().unwrap().snapshot().unwrap();
    let mut serialized = json!(public);
    serialized["finalized_head"] = json!(block(10));
    let decoded: crate::public_history::PublicHistorySnapshot =
        serde_json::from_value(serialized).unwrap();
    assert!(decoded.finalized_head.is_none());
    h.source.indexed_height.store(7, Ordering::SeqCst);
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    assert_eq!(s.scan_status().unwrap().indexed_height, Some(10));
    assert_eq!(s.snapshot().unwrap().notes.len(), 1);
    h.chain.fork_from.store(10, Ordering::SeqCst);
    h.source.indexed_height.store(10, Ordering::SeqCst);
    replacement(&h, &script, 0, 10, "backward");
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    assert!(s.scan_status().unwrap().is_synced);
    assert!(s.snapshot().unwrap().notes.is_empty());
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn finalized_conflict_does_not_promote_or_discard_wallet_state() {
    let h = harness();
    h.source.compact_finalized.store(8, Ordering::SeqCst);
    let (s, script) = session(&h, true, vec![first(&h)]);
    let decryptor = AppDecryptor::default();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    let before = s.snapshot().unwrap();
    h.chain.fork_from.store(8, Ordering::SeqCst);
    h.source.compact_finalized.store(10, Ordering::SeqCst);
    assert_eq!(
        s.scan(&decryptor, ScanOptions::default()).unwrap_err(),
        "compact finalized checkpoint conflict"
    );
    let after = s.snapshot().unwrap();
    assert_eq!(after.revision, before.revision);
    assert_eq!(after.compact_checkpoint, Some(block(8)));
    assert_eq!(after.notes.len(), 1);
    assert!(script.lock().unwrap().is_empty());
}

mod recovery;

#[test]
fn regressed_index_cannot_complete_a_previously_missing_tail() {
    let h = harness();
    let (s, script) = session(
        &h,
        true,
        vec![(request(0, 10, "backward"), page(0, 7, "backward", vec![]))],
    );
    let decryptor = AppDecryptor::default();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    h.source.indexed_height.store(7, Ordering::SeqCst);
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    let status = s.scan_status().unwrap();
    assert_eq!(status.indexed_height, Some(10));
    assert_eq!(status.unscanned_ranges[0].from_block, 8);
    assert!(!status.is_synced);
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn detached_note_returns_with_its_original_reservation_after_interrupted_recovery() {
    let h = harness();
    h.source.compact_finalized.store(8, Ordering::SeqCst);
    let (s, script) = session(&h, true, vec![first(&h)]);
    let decryptor = AppDecryptor::default();
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    let op = s.prepare_transfer(transfer(&h)).unwrap();
    h.chain.fork_from.store(9, Ordering::SeqCst);
    let mut reappeared = h.source.receipt.lock().unwrap().clone();
    reappeared.block = h.chain.current_block(10);
    let mut replay = page(9, 10, "forward", vec![project(&reappeared)]);
    replay["covered"]["endHash"] = json!(reappeared.block.hash);
    script.lock().unwrap().extend([
        (
            request(9, 10, "forward"),
            json!({"error":{"code":-32101,"message":"indexer busy"}}),
        ),
        (request(9, 10, "forward"), replay),
    ]);
    assert!(s.scan(&decryptor, ScanOptions::default()).is_err());
    let partial = s.snapshot().unwrap();
    assert!(partial.notes.is_empty() && partial.observed_through.is_none());
    assert_eq!(partial.discovery_through, Some(block(8)));
    assert_eq!(s.balance(transfer(&h).token).unwrap().available, None);
    assert!(
        !s.funds_status(transfer(&h).token)
            .unwrap()
            .are_funds_spendable
    );
    s.scan(&decryptor, ScanOptions::default()).unwrap();
    let state = s.snapshot().unwrap();
    assert_eq!(state.notes[&h.commitment].block, reappeared.block);
    assert_eq!(
        state.notes[&h.commitment].reserved_by.as_deref(),
        Some(op.id())
    );
    assert!(s.prepare_transfer(transfer(&h)).is_err());
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn conflicting_earlier_coverage_cannot_be_clipped_to_a_later_checkpoint() {
    let h = harness();
    h.source.compact_finalized.store(8, Ordering::SeqCst);
    let (s, script) = session(
        &h,
        true,
        vec![(request(0, 4, "backward"), page(0, 4, "backward", vec![]))],
    );
    let options = ScanOptions {
        to_block: Some(4),
        ..Default::default()
    };
    s.scan(&AppDecryptor::default(), options.clone()).unwrap();
    let mut state = s.snapshot().unwrap();
    state.discovery_ranges[0].block.hash = B256::with_last_byte(91);
    s.commit(state).unwrap();
    let revision = s.snapshot().unwrap().revision;
    let err = s.scan(&AppDecryptor::default(), options).unwrap_err();
    assert!(err.contains("wallet coverage conflicts with finalized history"));
    assert_eq!(s.snapshot().unwrap().revision, revision);
    assert!(script.lock().unwrap().is_empty());
}

#[test]
fn historical_coverage_without_an_index_observation_cannot_report_completion() {
    let h = harness();
    let (s, _) = session(&h, true, vec![first(&h)]);
    s.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let mut state = s.snapshot().unwrap();
    let history = s.public_history.as_ref().unwrap();
    let mut cached = history.snapshot().unwrap();
    assert!(!cached.coverage.is_empty());
    cached.indexed_head = None;
    assert_eq!(state.compact_indexed_head, Some(block(10)));
    assert!(crate::session::scan_status(&state, &cached, &history.scope, 0).is_synced);
    state.compact_indexed_head = None;
    let status = crate::session::scan_status(&state, &cached, &history.scope, 0);
    assert!(!status.is_synced && !status.scan_complete);
    assert_eq!(status.indexed_height, None);
    assert!(status.progress.is_none());
    assert_eq!(status.next_action, "discover-head");
}

mod incremental;

#[test]
fn compact_batch_failure_never_commits_private_coverage_or_notes() {
    let cases: [(bool, Audit); 5] = [
        (true, |n| Ok(n.iter().copied().map(block).collect())),
        (false, |_| Ok(vec![])),
        (false, |n| Ok(vec![block(n[0]), block(n[0])])),
        (false, |n| {
            let mut b = block(n[0]);
            b.hash = B256::ZERO;
            Ok(vec![b])
        }),
        (false, |_| Err("interrupted".into())),
    ];
    for (valid, audit) in cases {
        for owned in [true, false] {
            let h = harness();
            let (s, _) = session_with_audit(&h, false, vec![first(&h)], Some(audit));
            let before = s.snapshot().unwrap();
            let result = s.scan_compact(
                &AppDecryptor {
                    nonrecipient: !owned,
                    ..Default::default()
                },
                ScanOptions::default(),
            );
            assert_eq!(result.is_ok(), valid, "{result:?}");
            let after = s.snapshot().unwrap();
            assert_eq!(after.discovery_through.is_some(), valid);
            assert_eq!(after.notes.len(), usize::from(valid && owned));
            assert_eq!(h.source.receipt_reads.load(Ordering::SeqCst), 0);
            if !valid {
                assert_eq!(before.revision, after.revision);
            }
        }
    }
}

#[test]
fn compact_both_credit_roles_share_one_membership_and_keep_both_records() {
    let (h, _, commitment) = synced_credit(true, false);
    let (s, _) = session(&h, true, vec![first(&h)]);
    let before = h.source.membership_reads.load(Ordering::SeqCst);
    let result = s
        .scan_compact_with_behavior(
            &AppDecryptor::default(),
            ScanOptions::default(),
            RefreshBehavior {
                inventory_only: true,
            },
            &CancellationToken::default(),
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(result.credits, 2);
    assert_eq!(h.source.membership_reads.load(Ordering::SeqCst) - before, 1);
    let state = s.snapshot().unwrap();
    for role in [CreditRole::Owner, CreditRole::Spender] {
        assert!(state.credits.contains_key(&credit_key(commitment, role)));
    }
}

#[test]
fn trusted_sync_routes_both_readers_and_never_replaces_payment_chain() {
    struct Protocol {
        deployment: rpc::ProtocolDeployment,
        fail: Arc<AtomicBool>,
    }
    impl rpc::RpcTransport for Protocol {
        fn send(&self, q: &Value) -> rpc::Result<Value> {
            if let Some(batch) = q.as_array() {
                return batch
                    .iter()
                    .map(|r| self.send(r))
                    .collect::<rpc::Result<Vec<_>>>()
                    .map(Value::Array);
            }
            let header = alloy_consensus::Header {
                number: 10,
                timestamp: block(10).timestamp,
                parent_hash: block(9).hash,
                ..Default::default()
            };
            let hash = header.hash_slow();
            let mut result =
                json!({"deployment":self.deployment,"apiVersion":"v1","protocolVersion":"1"});
            match q["method"].as_str().unwrap() {
                "invisi_getStatus" => {
                    result["indexedHead"] = json!(CanonicalBlock { hash, ..block(10) })
                }
                "invisi_getEvents" => {
                    assert_eq!(q["params"][0]["blockHash"], json!(hash));
                    result = page(0, 10, "backward", vec![]);
                    result["covered"]["endHash"] = json!(hash);
                }
                "invisi_readChainState" => {
                    if self.fail.load(Ordering::SeqCst) {
                        return Err(rpc::Error::Invalid("trusted unavailable"));
                    }
                    match q["params"][0]["kind"].as_str().unwrap() {
                        "header" => {
                            result["header"] = json!(header);
                            result["headerHash"] = json!(hash);
                        }
                        "code" => result["data"] = json!("0x1234"),
                        _ => panic!("unexpected state read {q}"),
                    }
                }
                _ => panic!("unexpected request {q}"),
            }
            Ok(json!({"jsonrpc":"2.0","id":q["id"],"result":result}))
        }
    }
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
    let s = WalletSession::connect(
        h.session.invisi.clone(),
        h.session.wallet.clone(),
        h.store.clone(),
        source,
        "trust-test",
    )
    .unwrap();
    let mut wrong = deployment.clone();
    wrong.protocol.from_block = 1;
    assert!(s
        .clone()
        .with_trusted_compact_sync(reject(), wrong)
        .is_err());
    let fail = Arc::new(AtomicBool::new(true));
    let s = s
        .with_trusted_compact_sync(
            Protocol {
                deployment: deployment.clone(),
                fail: fail.clone(),
            },
            deployment,
        )
        .unwrap()
        .with_compact_cache(Arc::new(CompactPageCache::default()));
    h.chain.offline.store(true, Ordering::SeqCst);
    let before = s.snapshot().unwrap().revision;
    let mut funding = sdk::empty_funding();
    funding.payer = s.wallet.owner_address();
    funding.amount = h.note.amount;
    let shield = sdk::ShieldPreparation {
        token: sdk::word_address(h.note.token_address).unwrap(),
        outputs: vec![
            sdk::NoteOutput::from_note(h.note.clone(), Some(s.wallet.receiving_keys())).unwrap(),
        ],
        funding,
        fee: sdk::Fee::default(),
        deadline: 2_000_000_100,
    };
    assert!(s
        .preview_shield_fee(shield.clone(), false)
        .err()
        .unwrap()
        .message
        .contains("trusted unavailable"));
    fail.store(false, Ordering::SeqCst);
    let estimate = s.preview_shield_fee(shield.clone(), false).unwrap();
    assert!(estimate.proof_capacity.is_none());
    assert!(!estimate.intent.data.is_empty());
    assert_eq!(s.snapshot().unwrap().revision, before);
    assert!(s
        .prepare_shield(shield)
        .unwrap_err()
        .message
        .contains("offline"));
    fail.store(true, Ordering::SeqCst);
    let scan = || {
        s.scan_compact_incremental(
            &AppDecryptor::default(),
            ScanOptions::default(),
            &CancellationToken::default(),
            |_| Ok(()),
        )
    };
    assert_eq!(s.plan_compact_height().unwrap(), Some(10));
    assert!(scan().unwrap_err().contains("trusted unavailable"));
    assert_eq!(s.snapshot().unwrap().revision, before);
    fail.store(false, Ordering::SeqCst);
    scan().unwrap();
    assert_eq!(s.snapshot().unwrap().discovery_through.unwrap().number, 10);
    assert!(s.invisi.chain.snapshot().is_err());
    h.chain.offline.store(false, Ordering::SeqCst);
    assert_eq!(
        s.invisi.chain.snapshot().unwrap(),
        h.chain.snapshot().unwrap()
    );
}

#[test]
fn trusted_compact_preview_is_local_and_never_authorizes_a_payment() {
    let h = harness();
    let (s, script) = session(&h, true, vec![first(&h)]);
    s.scan_compact_incremental(
        &AppDecryptor::default(),
        ScanOptions::default(),
        &CancellationToken::default(),
        |_| Ok(()),
    )
    .unwrap();
    let before = s.snapshot().unwrap();
    assert!(before.compact_inventory.is_some());
    assert!(before.preparation_snapshot.is_none());
    let deployment = rpc::ProtocolDeployment {
        chain_id: context().chain_id.to_string(),
        protocol: rpc::ContractDeployment {
            address: core(),
            runtime_code_hash: B256::with_last_byte(5),
            from_block: 0,
        },
        registry: None,
        broadcaster_registry: None,
    };
    // An empty transport panics on every network request.
    let s = s
        .with_trusted_compact_sync(Transport(script.clone()), deployment)
        .unwrap();
    let mut plan = transfer(&h);
    let input = before.notes[&h.commitment].input.clone();
    for _ in 0..2 {
        assert!(!s
            .preview_transfer_fee(plan.clone(), false)
            .unwrap()
            .intent
            .data
            .is_empty());
        plan.inputs = vec![input.clone()];
    }
    let after = s.snapshot().unwrap();
    assert_eq!(before.revision, after.revision);
    assert_eq!(before.observed_through, after.observed_through);
    assert!(after.operations.is_empty());
    assert!(after.notes[&h.commitment].reserved_by.is_none());
    let mut duplicate = plan.clone();
    duplicate.inputs.push(input);
    assert!(s.preview_transfer_fee(duplicate, false).is_err());
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(before.notes[&h.commitment].nullifier);
    assert!(s.prepare_transfer(plan).is_err());
    assert!(s.snapshot().unwrap().operations.is_empty());
}

#[test]
fn compact_spend_history_recovers_change_after_reinstall_reverse_pages_and_upgrade() {
    check_restored_spend(U256::ZERO, false);
}

#[test]
fn mixed_funding_recovers_principal_and_change_once() {
    check_restored_spend(U256::from(5), false);
}

#[test]
fn public_funding_with_hidden_amount_returns_private_change() {
    check_restored_spend(U256::from(70), true);
}

fn check_restored_spend(funding: U256, public_only: bool) {
    let h = harness();
    h.chain.height.store(11, Ordering::SeqCst);
    h.source.indexed_height.store(11, Ordering::SeqCst);
    let nf = sdk::field_word(h.note.nullifier().unwrap());
    if !public_only {
        h.chain.spent.lock().unwrap().insert(nf);
    }
    let token = sdk::word_address(h.note.token_address).unwrap();
    let mut change = h.note.clone();
    change.amount = U256::from(57);
    change.nonce = U256::from(456);
    let id = sdk::field_word(change.commitment().unwrap());
    let path = [U256::ZERO; 16];
    let word = U256::from_be_slice(id.as_slice());
    let root = sdk::merkle_root(word, 1, &path).unwrap();
    h.chain.roots.lock().unwrap().insert(sdk::field_word(root));
    h.source
        .proofs
        .lock()
        .unwrap()
        .insert(id, (1, 1, path, root));
    let keys = h.session.wallet.receiving_keys();
    let delivery = abi::Delivery {
        ciphertext: crate::delivery::encrypt_note(
            &keys.viewing_public_key,
            &change,
            &crate::delivery::DeliveryContext {
                context: context(),
                token_address: change.token_address,
                output_commitment: word,
            },
        )
        .unwrap()
        .into(),
        clue: crate::fmd::create_clue(&keys.clue_key).unwrap().into(),
    };
    let mut params = abi::CrossTreeTransactParams {
        token,
        sources: vec![abi::InputSource {
            treeId: U256::from(1),
            merkleRoot: sdk::field_word(root),
        }],
        nullifiers: vec![nf],
        noteCommitments: vec![id],
        withdrawalAddress: Address::ZERO,
        withdrawalAmount: U256::ZERO,
        deadline: U256::from(2_000_000_100u64),
        feeRecipient: Address::with_last_byte(32),
        feeAmount: U256::from(1),
    };
    if public_only {
        params.sources.clear();
        params.nullifiers.clear();
    }
    let payer = if funding.is_zero() {
        Address::ZERO
    } else {
        h.session.wallet.owner_address()
    };
    let op = crate::protocol::note_operation_id(
        context().chain_id,
        core(),
        1,
        &params,
        payer,
        funding,
        std::slice::from_ref(&delivery),
    )
    .unwrap();
    let mut packed = (delivery.ciphertext.len() as u16).to_be_bytes().to_vec();
    packed.extend_from_slice(&delivery.ciphertext);
    packed.extend_from_slice(&delivery.clue);
    let hash = B256::with_last_byte(71);
    let mut spend = CanonicalReceipt {
        transaction_hash: hash,
        block: block(11),
        success: true,
        logs: vec![
            log(
                &P::NoteOperation {
                    operationId: op,
                    token,
                    kind: 1,
                    outputCount: U256::from(1),
                    deadline: params.deadline,
                    feeRecipient: Address::with_last_byte(32),
                    feeAmount: U256::from(1),
                },
                0,
            ),
            log(
                &P::NoteStateTransition {
                    operationId: op,
                    sources: params.sources,
                    nullifiers: vec![nf],
                },
                1,
            ),
            log(
                &P::CommitmentsInserted {
                    treeId: U256::from(1),
                    startLeafIndex: 1,
                    commitments: vec![id],
                },
                2,
            ),
            log(
                &P::NoteOutputs {
                    operationId: op,
                    treeId: U256::from(1),
                    startLeafIndex: 1,
                    packedDeliveries: packed.into(),
                },
                3,
            ),
        ],
    };
    if public_only {
        spend.logs.remove(1);
    }
    if !funding.is_zero() {
        spend.logs.push(log(
            &P::PublicDeposit {
                operationId: op,
                token,
                payer,
                amount: funding,
            },
            4,
        ));
    }
    let original = project(&h.source.receipt.lock().unwrap());
    let (base, script) = session(
        &h,
        true,
        vec![
            (
                request(0, 11, "backward"),
                page(0, 11, "backward", vec![project(&spend), original.clone()]),
            ),
            (
                request(10, 11, "forward"),
                page(10, 11, "forward", vec![original, project(&spend)]),
            ),
            (
                request(11, 11, "forward"),
                page(11, 11, "forward", vec![project(&spend)]),
            ),
        ],
    );
    // Force spent notes into the encrypted archive on the very first commit.
    let records = Arc::new(MemoryAtomicRecords::default());
    let open = || {
        WalletSession::connect_with_public_history(
            base.invisi.clone(),
            base.wallet.clone(),
            Arc::new(RecordWalletStore::with_recent_records(records.clone(), [17; 32], 0).unwrap()),
            base.source.clone(),
            "compact-restore",
            base.public_history.clone().unwrap(),
        )
        .unwrap()
    };
    let s = open();
    s.scan_compact_incremental(
        &AppDecryptor::default(),
        ScanOptions {
            page_size: 1,
            ..Default::default()
        },
        &CancellationToken::default(),
        |_| Ok(()),
    )
    .unwrap();
    if public_only {
        let history = open().history(None).unwrap();
        assert_eq!(history.recovered_spends.len(), 2);
        let row = &history.recovered_spends[0];
        assert_eq!(row.owned_outputs, vec![id]);
        assert_eq!(row.returned, U256::from(57));
        assert_eq!(row.amounts.as_ref().unwrap().payment, U256::from(12));
        assert_eq!(s.balance(token).unwrap().known, U256::from(127));
        assert!(history.outgoing.is_empty());
        return;
    }
    let check = || {
        let s = open();
        let history = s.history(None).unwrap();
        assert!(history.outgoing.is_empty());
        assert_eq!(history.recovered_spends.len(), 2);
        let shield = &history.recovered_spends[1];
        assert_eq!(shield.debited, U256::ZERO);
        assert_eq!(shield.amounts.as_ref().unwrap().funding, U256::from(70));
        assert_eq!(shield.amounts.as_ref().unwrap().payment, U256::from(70));
        assert!(shield.owned_outputs.is_empty());
        let r = &history.recovered_spends[0];
        assert_eq!(
            (r.transaction_hash, r.debited, r.returned),
            (hash, U256::from(70), U256::from(57))
        );
        assert_eq!(r.owned_outputs, vec![id]);
        let terms = r.amounts.as_ref().unwrap();
        assert_eq!(terms.funding, funding);
        assert_eq!(terms.payment, U256::from(12) + funding);
        assert_eq!(terms.fee, U256::from(1));
        assert_eq!(terms.inputs, vec![(h.commitment, U256::from(70))]);
        assert!(terms.fee_recipients.contains(&Address::with_last_byte(32)));
        assert_eq!(history.missing_spends_from, None);
        assert_eq!(s.balance(token).unwrap().known, U256::from(57));
        assert!(s.snapshot().unwrap().operations.is_empty());
    };
    check();
    // A detected change delivery can remain unresolved after authentication
    // fails. Missing change must not be presented as a known external payment.
    let mut incomplete = s.store.full_snapshot(&s.scope.key()).unwrap();
    let resolved_change = incomplete.notes.remove(&id).unwrap();
    let unresolved_key = format!("{hash}:1:1:funds");
    incomplete.unresolved_deliveries.insert(
        unresolved_key.clone(),
        UnresolvedDelivery {
            receipt: spend.clone(),
            key: unresolved_key.clone(),
        },
    );
    let (rows, _) = incomplete.spend_index.project(&incomplete, None).unwrap();
    assert_eq!(rows[0].returned, U256::ZERO);
    assert!(rows[0].amounts.is_none());
    // An unresolved delivery at another position must not hide this payment.
    incomplete
        .unresolved_deliveries
        .get_mut(&unresolved_key)
        .unwrap()
        .key = format!("{hash}:1:2:funds");
    let (rows, _) = incomplete.spend_index.project(&incomplete, None).unwrap();
    assert!(rows[0].amounts.is_some());
    incomplete.unresolved_deliveries.clear();
    incomplete.notes.insert(id, resolved_change);
    let (rows, _) = incomplete.spend_index.project(&incomplete, None).unwrap();
    assert_eq!(rows[0].returned, U256::from(57));
    assert_eq!(
        rows[0].amounts.as_ref().unwrap().payment,
        U256::from(12) + funding
    );
    let mut old = s.snapshot().unwrap();
    old.spend_index = SpendIndex::default();
    s.commit(old).unwrap();
    assert_eq!(s.history(None).unwrap().missing_spends_from, Some(10));
    let cancel = CancellationToken::default();
    cancel.cancel();
    assert!(s.recover_spend_history(None, &cancel).is_err());
    for _ in 0..2 {
        assert_eq!(
            s.recover_spend_history(None, &CancellationToken::default())
                .unwrap(),
            None
        );
        check();
    }
    let mut legacy = s.snapshot().unwrap();
    let mut index = serde_json::to_value(&legacy.spend_index).unwrap();
    for entry in index["entries"].as_object_mut().unwrap().values_mut() {
        if !entry["inputs"].as_array().unwrap().is_empty() {
            entry.as_object_mut().unwrap().remove("terms");
        }
    }
    legacy.spend_index = serde_json::from_value(index).unwrap();
    s.commit(legacy).unwrap();
    let partial = s.history(None).unwrap();
    assert_eq!(partial.missing_spends_from, Some(11));
    assert!(partial.recovered_spends[0].amounts.is_none());
    s.recover_spend_history(None, &CancellationToken::default())
        .unwrap();
    check();
    assert!(script.lock().unwrap().is_empty());
    assert_eq!(h.source.receipt_reads.load(Ordering::SeqCst), 0);
    // An ordinary later refresh must not prune the old archived input.
    let mut newer = s.snapshot().unwrap();
    assert!(!newer.notes.contains_key(&h.commitment));
    newer
        .spend_index
        .finish(&newer.notes, Some(11), s.scope.owner_address);
    s.commit(newer).unwrap();
    check();
    let state = s.snapshot().unwrap();
    s.rewind_compact_wallet(
        state.revision,
        Some(block(10)),
        state.public_history_generation,
    )
    .unwrap();
    assert!(s.history(None).unwrap().recovered_spends.is_empty());
}

#[test]
fn public_funding_recovers_batch_by_payer_without_private_inputs_or_payment_state() {
    for (ours, sponsored) in [(true, false), (true, true), (false, true)] {
        let h = harness();
        let payer = if ours {
            h.session.wallet.owner_address()
        } else {
            Address::with_last_byte(99)
        };
        let recipient = wallet(2);
        let keys = recipient.receiving_keys();

        let initial = h.note.clone();
        let mut second = initial.clone();
        second.nonce += U256::from(1);
        let notes = [initial, second];
        let leaves = notes.each_ref().map(|note| note.commitment().unwrap());
        let commitments = leaves.map(sdk::field_word);
        let deliveries: Vec<abi::Delivery> = notes
            .iter()
            .zip(leaves)
            .map(|(note, leaf)| abi::Delivery {
                ciphertext: crate::delivery::encrypt_note(
                    &keys.viewing_public_key,
                    note,
                    &crate::delivery::DeliveryContext {
                        context: context(),
                        token_address: note.token_address,
                        output_commitment: leaf,
                    },
                )
                .unwrap()
                .into(),
                clue: crate::fmd::create_clue(&keys.clue_key).unwrap().into(),
            })
            .collect();

        let token = sdk::word_address(h.note.token_address).unwrap();
        let fee = U256::from(u64::from(sponsored));
        let amount = h.note.amount * U256::from(2) + fee;
        let params = abi::CrossTreeTransactParams {
            token,
            sources: vec![],
            nullifiers: vec![],
            noteCommitments: commitments.to_vec(),
            withdrawalAddress: Address::ZERO,
            withdrawalAmount: U256::ZERO,
            deadline: U256::from(2_000_000_100u64),
            feeRecipient: if sponsored {
                Address::with_last_byte(32)
            } else {
                Address::ZERO
            },
            feeAmount: fee,
        };
        let op = crate::protocol::note_operation_id(
            context().chain_id,
            core(),
            0,
            &params,
            payer,
            amount,
            &deliveries,
        )
        .unwrap();
        let mut logs = shield_receipt_logs(
            h.note.token_address,
            payer,
            amount,
            params.deadline,
            deliveries,
            P::CommitmentsInserted {
                treeId: U256::from(1),
                startLeafIndex: 0,
                commitments: commitments.to_vec(),
            },
        );
        logs[0] = log(
            &P::NoteOperation {
                operationId: op,
                token,
                kind: 0,
                outputCount: U256::from(2),
                deadline: params.deadline,
                feeRecipient: params.feeRecipient,
                feeAmount: fee,
            },
            0,
        );
        logs[1] = log(
            &P::PublicDeposit {
                operationId: op,
                token,
                payer,
                amount,
            },
            1,
        );
        let mut outputs = event::<P::NoteOutputs>(&logs[3]);
        outputs.operationId = op;
        logs[3] = log(&outputs, 3);
        h.source.receipt.lock().unwrap().logs = logs;
        let (s, _) = session(&h, true, vec![first(&h)]);
        s.scan_compact(
            &AppDecryptor {
                nonrecipient: true,
                ..Default::default()
            },
            ScanOptions::default(),
        )
        .unwrap();
        for _ in 0..2 {
            let history = s.history(None).unwrap();
            assert!(history.incoming.is_empty() && history.outgoing.is_empty());
            assert_eq!(history.recovered_spends.len(), usize::from(ours));
            if ours {
                let row = &history.recovered_spends[0];
                let amounts = row.amounts.as_ref().unwrap();
                assert_eq!(
                    (amounts.funding, amounts.payment, amounts.fee),
                    (amount, amount - fee, fee)
                );
                assert!(amounts.inputs.is_empty() && row.debited.is_zero());
            }
            assert!(s.snapshot().unwrap().operations.is_empty());
            assert_eq!(s.balance(token).unwrap().known, U256::ZERO);
        }
    }
}
