use super::*;
use crate::{
    protocol::{IInvisiCore as abi, InvisiCore as P},
    prover::{ProofBundle, ProofStatement, Prover, ProvingRequest},
    rpc::{CanonicalLog, CanonicalReceipt, CanonicalTransaction, Membership, MembershipInput},
    sdk::{ChainState, TransferPreparation, WalletResponse},
};
use alloy_sol_types::SolEvent;
use std::collections::BTreeSet;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
fn block(n: u64) -> CanonicalBlock {
    CanonicalBlock {
        number: n,
        hash: B256::with_last_byte(n as u8),
        parent_hash: B256::with_last_byte(n.saturating_sub(1) as u8),
        timestamp: 2_000_000_000 + n,
    }
}
fn context() -> ProtocolContext {
    ProtocolContext {
        chain_id: 31337,
        protocol_address: U256::from(4660),
    }
}
fn key(n: u8) -> [u8; 32] {
    let mut key = [0; 32];
    key[31] = n;
    key
}
fn wallet(n: u8) -> Wallet {
    let owner = if n == 1 {
        "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
    } else {
        "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf"
    };
    let q = sdk::prepare_wallet_request(
        owner.parse().unwrap(),
        "public",
        "wallet.public",
        serde_json::json!({}),
    )
    .unwrap();
    let r: WalletResponse =
        serde_json::from_value(crate::wallet::execute(&key(n), &q.as_value()).unwrap()).unwrap();
    Wallet::from_response(&q, &r).unwrap()
}
#[derive(Default)]
struct Chain {
    deployment: Option<ProtocolContext>,
    offline: AtomicBool,
    preparation_enabled: AtomicBool,
    nonce: std::sync::atomic::AtomicU64,
    grant_two_status: std::sync::atomic::AtomicU64,
    revoked: AtomicBool,
    insufficient_funds: AtomicBool,
    nonce_hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    nullifier_hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    changed_context: AtomicBool,
    network_read_hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    gas_forbidden: AtomicBool,
    height: std::sync::atomic::AtomicU64,
    reorg: AtomicBool,
    fork_from: std::sync::atomic::AtomicU64,
    source_anchors: AtomicBool,
    spent: Mutex<BTreeSet<B256>>,
    discovery_reads: Mutex<Vec<(Vec<u64>, bool)>>,
    nullifier_reads: std::sync::atomic::AtomicUsize,
    nonce_reads: std::sync::atomic::AtomicUsize,
    snapshot_reads: std::sync::atomic::AtomicUsize,
    balance_reads: std::sync::atomic::AtomicUsize,
    funding_blocks: Mutex<Vec<(&'static str, u64)>>,
    root_reads: std::sync::atomic::AtomicUsize,
    revocation_reads: std::sync::atomic::AtomicUsize,
    roots: Mutex<BTreeSet<B256>>,
}
impl Chain {
    fn current_block(&self, number: u64) -> CanonicalBlock {
        let mut value = block(number);
        let fork = self.fork_from.load(Ordering::SeqCst);
        if fork != 0 && number >= fork {
            value.hash = B256::with_last_byte((number as u8).wrapping_add(70));
            if number > fork {
                value.parent_hash = B256::with_last_byte((number as u8).wrapping_add(69));
            }
        }
        value
    }
    fn online(&self) -> Result<()> {
        if self.offline.load(Ordering::SeqCst) {
            Err("offline: live chain access forbidden".into())
        } else {
            Ok(())
        }
    }
}
impl ChainState for Chain {
    fn discovery_headers(
        &self,
        numbers: &[u64],
        check_code: bool,
    ) -> Result<Option<crate::rpc::DiscoveryHeaders>> {
        self.online()?;
        self.discovery_reads
            .lock()
            .unwrap()
            .push((numbers.to_vec(), check_code));
        Ok(Some(crate::rpc::DiscoveryHeaders {
            blocks: numbers.iter().map(|n| self.current_block(*n)).collect(),
            finalized: Some(self.current_block(self.height.load(Ordering::SeqCst))),
        }))
    }
    fn validate_submission_network(&self) -> Result<()> {
        self.online()?;
        if let Some(hook) = self.network_read_hook.lock().unwrap().take() {
            hook();
        }
        Ok(())
    }
    fn context(&self) -> ProtocolContext {
        assert!(
            !self.gas_forbidden.load(Ordering::SeqCst),
            "estimator read chain context"
        );
        self.online().expect("live context access forbidden");
        let mut value = self.deployment.unwrap_or_else(context);
        if self.changed_context.load(Ordering::SeqCst) {
            value.chain_id += 1
        }
        value
    }
    fn submission_timestamp(&self) -> Result<u64> {
        self.online()?;
        Ok(self
            .current_block(self.height.load(Ordering::SeqCst).max(10))
            .timestamp)
    }
    fn snapshot(&self) -> Result<CanonicalBlock> {
        self.snapshot_reads.fetch_add(1, Ordering::SeqCst);
        assert!(
            !self.gas_forbidden.load(Ordering::SeqCst),
            "estimator read chain"
        );
        self.online()?;
        Ok(self.current_block(self.height.load(Ordering::SeqCst).max(10)))
    }
    fn canonical(&self, b: &CanonicalBlock) -> Result<()> {
        self.online()?;
        let expected = self.current_block(b.number);
        if self.reorg.load(Ordering::SeqCst) || *b != expected {
            return Err("chain reorg".into());
        }
        Ok(())
    }
    fn canonical_anchor(&self, number: u64, hash: B256) -> Result<()> {
        self.online()?;
        let expected = block(number);
        if !self.source_anchors.load(Ordering::SeqCst) || expected.hash != hash {
            return Err("source anchor mismatch".into());
        }
        self.canonical(&expected)
    }
    fn known_root(&self, _: u64, root: B256, _: &CanonicalBlock) -> Result<bool> {
        self.root_reads.fetch_add(1, Ordering::SeqCst);
        self.online()?;
        Ok(self.roots.lock().unwrap().contains(&root))
    }
    fn nullifier_spent(&self, n: B256, _: &CanonicalBlock) -> Result<bool> {
        self.nullifier_reads.fetch_add(1, Ordering::SeqCst);
        if let Some(hook) = self.nullifier_hook.lock().unwrap().take() {
            hook();
        }
        self.online()?;
        Ok(self.spent.lock().unwrap().contains(&n))
    }
    fn credit_status(&self, _: Address, _: Address, id: u128, _: &CanonicalBlock) -> Result<u8> {
        self.revocation_reads.fetch_add(1, Ordering::SeqCst);
        self.online()?;
        Ok(if self.revoked.load(Ordering::SeqCst) {
            2
        } else if id == 1 {
            1
        } else {
            self.grant_two_status.load(Ordering::SeqCst) as u8
        })
    }
    fn token_balance_allowance(
        &self,
        _: Address,
        _: Address,
        block: &CanonicalBlock,
    ) -> Result<(U256, U256)> {
        self.funding_blocks
            .lock()
            .unwrap()
            .push(("balance", block.number));
        self.balance_reads.fetch_add(1, Ordering::SeqCst);
        self.online()?;
        Ok(if self.insufficient_funds.load(Ordering::SeqCst) {
            (U256::ZERO, U256::ZERO)
        } else {
            (U256::MAX, U256::MAX)
        })
    }
    fn funding_nonce(&self, _: Address, block: &CanonicalBlock) -> Result<U256> {
        self.funding_blocks
            .lock()
            .unwrap()
            .push(("nonce", block.number));
        self.nonce_reads.fetch_add(1, Ordering::SeqCst);
        self.online()?;
        if !self.preparation_enabled.load(Ordering::SeqCst) {
            return Err("funding nonce reader required".into());
        }
        if let Some(hook) = self.nonce_hook.lock().unwrap().take() {
            hook();
        }
        Ok(U256::from(self.nonce.load(Ordering::SeqCst)))
    }
}
struct Source {
    compact_finalized: std::sync::atomic::AtomicU64,
    membership_hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    fork: AtomicBool,
    runtime_hash: Mutex<Option<B256>>,
    extra_receipts: Mutex<Vec<CanonicalReceipt>>,
    indexed_height: std::sync::atomic::AtomicU64,
    indexed_reads: std::sync::atomic::AtomicUsize,
    block_reads: std::sync::atomic::AtomicUsize,
    compact_batches: Mutex<Vec<Vec<u64>>>,
    read_latency_ms: std::sync::atomic::AtomicU64,
    membership_reads: std::sync::atomic::AtomicUsize,
    membership_batches: std::sync::atomic::AtomicUsize,
    receipt_reads: std::sync::atomic::AtomicUsize,
    discovery_reads: std::sync::atomic::AtomicUsize,
    chain: Arc<Chain>,
    receipt: Mutex<CanonicalReceipt>,
    transaction: Mutex<Option<CanonicalTransaction>>,
    proofs: Mutex<BTreeMap<B256, (u64, u16, [U256; 16], U256)>>,
}
impl SessionSource for Source {
    fn is_offline(&self) -> bool {
        self.chain.offline.load(Ordering::SeqCst)
    }
    fn context(&self) -> ProtocolContext {
        self.chain.deployment.unwrap_or_else(context)
    }
    fn deployment_start(&self) -> u64 {
        0
    }
    fn runtime_code_hash(&self) -> Option<B256> {
        *self.runtime_hash.lock().unwrap()
    }
    fn indexed_head(&self) -> Result<CanonicalBlock> {
        self.indexed_reads.fetch_add(1, Ordering::SeqCst);
        self.block(self.indexed_height.load(Ordering::SeqCst))
    }
    fn block(&self, n: u64) -> Result<CanonicalBlock> {
        self.block_reads.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(
            self.read_latency_ms.load(Ordering::SeqCst),
        ));
        self.chain.online()?;
        if self.fork.load(Ordering::SeqCst) {
            let mut b = block(n);
            b.hash = B256::with_last_byte(n as u8 + 70);
            return Ok(b);
        }
        let b = block(n);
        self.chain.canonical(&b)?;
        Ok(b)
    }
    fn discover(&self, from: u64, to: u64) -> Result<Vec<B256>> {
        self.chain.online()?;
        self.discovery_reads.fetch_add(1, Ordering::SeqCst);
        let r = self.receipt.lock().unwrap();
        let mut hashes = if (from..=to).contains(&r.block.number) {
            vec![r.transaction_hash]
        } else {
            vec![]
        };
        hashes.extend(
            self.extra_receipts
                .lock()
                .unwrap()
                .iter()
                .filter(|r| (from..=to).contains(&r.block.number))
                .map(|r| r.transaction_hash),
        );
        Ok(hashes)
    }
    fn receipt(&self, hash: B256) -> Result<Option<CanonicalReceipt>> {
        self.chain.online()?;
        self.receipt_reads.fetch_add(1, Ordering::SeqCst);
        let r = self.receipt.lock().unwrap();
        Ok(if r.transaction_hash == hash {
            Some(r.clone())
        } else {
            self.extra_receipts
                .lock()
                .unwrap()
                .iter()
                .find(|r| r.transaction_hash == hash)
                .cloned()
        })
    }
    fn transaction(&self, _: B256) -> Result<Option<CanonicalTransaction>> {
        self.chain.online()?;
        Ok(self.transaction.lock().unwrap().clone())
    }
    fn known_root(&self, tree: u64, root: B256, block: &CanonicalBlock) -> Result<bool> {
        self.chain.known_root(tree, root, block)
    }
    fn memberships(
        &self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
    ) -> Result<Vec<Membership>> {
        self.membership_batches.fetch_add(1, Ordering::SeqCst);
        inputs
            .iter()
            .map(|input| self.membership(input, block))
            .collect()
    }
    fn membership(&self, i: &MembershipInput, b: &CanonicalBlock) -> Result<Membership> {
        self.chain.online()?;
        self.membership_reads.fetch_add(1, Ordering::SeqCst);
        if let Some(hook) = self.membership_hook.lock().unwrap().take() {
            hook();
        }
        let p = self.proofs.lock().unwrap();
        let (tree, index, path, root) = p.get(&i.commitment).ok_or("proof unavailable")?;
        Ok(Membership {
            tree_id: *tree,
            leaf_index: *index as u32,
            leaf: i.commitment,
            root: sdk::field_word(*root),
            path: path.iter().map(|n| sdk::field_word(*n)).collect(),
            block: b.clone(),
        })
    }
}
fn log<E: SolEvent>(event: &E, index: u32) -> CanonicalLog {
    let e = event.encode_log_data();
    CanonicalLog {
        address: sdk::word_address(context().protocol_address).unwrap(),
        topics: e.topics().to_vec(),
        data: e.data.to_vec(),
        log_index: index,
    }
}
#[derive(Default)]
struct GasGuardStore {
    fail_next_snapshot: AtomicBool,
    fail_writes: AtomicBool,
    inner: MemoryWalletStore,
    forbidden: AtomicBool,
    before_write: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}
impl WalletStore for GasGuardStore {
    fn snapshot(&self, scope: &str) -> Result<WalletState> {
        assert!(
            !self.forbidden.load(Ordering::SeqCst),
            "estimator accessed wallet store"
        );
        if self.fail_next_snapshot.swap(false, Ordering::SeqCst) {
            return Err("injected wallet fence read failure".into());
        }
        self.inner.snapshot(scope)
    }
    fn compare_and_swap(&self, scope: &str, revision: u64, next: WalletState) -> Result<()> {
        assert!(
            !self.forbidden.load(Ordering::SeqCst),
            "estimator wrote wallet store"
        );
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err("injected journal save failure".into());
        }
        if let Some(hook) = self.before_write.lock().unwrap().take() {
            hook();
        }
        self.inner.compare_and_swap(scope, revision, next)
    }
    fn persistent(&self) -> bool {
        false
    }
}
struct Harness {
    session: WalletSession,
    store: Arc<GasGuardStore>,
    chain: Arc<Chain>,
    source: Arc<Source>,
    note: crate::note::Note,
    commitment: B256,
}
fn harness() -> Harness {
    harness_in_context(context())
}
fn harness_in_context(deployment: ProtocolContext) -> Harness {
    harness_for_note_amount(deployment, 70)
}
fn harness_for_note_amount(deployment: ProtocolContext, amount: u64) -> Harness {
    let wallet = wallet(1);
    let note = crate::note::Note {
        context: deployment,
        owner_address: sdk::address_word(wallet.owner_address()),
        token_address: U256::from(22136),
        amount: U256::from(amount),
        nonce: U256::from(123),
        payload: vec![1, 2],
    };
    let commitment = sdk::field_word(note.commitment().unwrap());
    let delivery = crate::delivery::DeliveryContext {
        context: deployment,
        token_address: note.token_address,
        output_commitment: U256::from_be_slice(commitment.as_slice()),
    };
    let keys = wallet.receiving_keys();
    let ciphertext =
        crate::delivery::encrypt_note(&keys.viewing_public_key, &note, &delivery).unwrap();
    let clue = crate::fmd::create_clue(&keys.clue_key).unwrap();
    let path = [U256::ZERO; 16];
    let root = sdk::merkle_root(U256::from_be_slice(commitment.as_slice()), 0, &path).unwrap();
    let chain = Arc::new(Chain {
        deployment: Some(deployment),
        ..Default::default()
    });
    chain.roots.lock().unwrap().insert(sdk::field_word(root));
    let insert = P::CommitmentsInserted {
        treeId: U256::from(1),
        startLeafIndex: 0,
        commitments: vec![commitment],
    };
    let mut shield_logs = shield_receipt_logs(
        note.token_address,
        wallet.owner_address(),
        note.amount,
        U256::from(2_000_000_100u64),
        vec![abi::Delivery {
            ciphertext: ciphertext.into(),
            clue: clue.into(),
        }],
        insert.clone(),
    );
    for log in &mut shield_logs {
        log.address = sdk::word_address(deployment.protocol_address).unwrap();
    }
    let receipt = CanonicalReceipt {
        transaction_hash: B256::with_last_byte(9),
        block: block(10),
        success: true,
        logs: shield_logs,
    };
    let mut proofs = BTreeMap::new();
    proofs.insert(commitment, (1, 0, path, root));
    let source = Arc::new(Source {
        compact_finalized: Default::default(),
        membership_hook: Mutex::new(None),
        fork: Default::default(),
        runtime_hash: Default::default(),
        extra_receipts: Default::default(),
        indexed_height: std::sync::atomic::AtomicU64::new(10),
        indexed_reads: Default::default(),
        block_reads: Default::default(),
        compact_batches: Default::default(),
        read_latency_ms: Default::default(),
        membership_batches: std::sync::atomic::AtomicUsize::new(0),
        membership_reads: Default::default(),
        receipt_reads: Default::default(),
        discovery_reads: Default::default(),
        chain: chain.clone(),
        receipt: Mutex::new(receipt),
        transaction: Mutex::new(None),
        proofs: Mutex::new(proofs),
    });
    let store = Arc::new(GasGuardStore::default());
    let session = WalletSession::connect(
        Invisi::new(chain.clone()),
        wallet,
        store.clone(),
        source.clone(),
        "test",
    )
    .unwrap();
    Harness {
        session,
        store,
        chain,
        source,
        note,
        commitment,
    }
}
#[derive(Default)]
struct AppDecryptor {
    fail: bool,
    forge: bool,
    nonrecipient: bool,
}
impl crate::delivery::DeliveryDecryptor for AppDecryptor {
    fn decrypt_note(
        &self,
        envelope: &[u8],
        context: &crate::delivery::DeliveryContext,
        owner: U256,
    ) -> Result<Option<Vec<u8>>> {
        if self.fail {
            return Err("App wallet locked".into());
        }
        if self.nonrecipient {
            return Ok(None);
        }
        let viewing = crate::wallet::viewing_key(&key(1))?;
        let Ok(note) = crate::delivery::decrypt_note(&*viewing, envelope, context, owner) else {
            return Ok(None);
        };
        let mut plain = crate::delivery::encode_note(&note).map_err(|e| e.to_string())?;
        if self.forge {
            plain[47] ^= 1;
        }
        Ok(Some(plain.to_vec()))
    }
    fn decrypt_credit(
        &self,
        envelope: &[u8],
        context: &crate::delivery::DeliveryContext,
        role: CreditRole,
        owner: U256,
    ) -> Result<Option<Vec<u8>>> {
        if self.fail {
            return Err("App wallet locked".into());
        }
        if self.nonrecipient {
            return Ok(None);
        }
        let viewing = crate::wallet::viewing_key(&key(1))?;
        let Ok(credit) = crate::delivery::decrypt_credit(&*viewing, envelope, context, role, owner)
        else {
            return Ok(None);
        };
        Ok(Some(
            crate::delivery::encode_credit(&credit)
                .map_err(|e| e.to_string())?
                .to_vec(),
        ))
    }
}
#[test]
fn app_errors_do_not_commit_and_retries_succeed() {
    let h = harness();
    let pending = h.session.refresh(RefreshOptions::from_block(0)).unwrap();
    assert!(pending
        .decrypt(&AppDecryptor {
            fail: true,
            ..Default::default()
        })
        .is_err());
    assert_eq!(h.session.snapshot().unwrap().revision, 0);
    assert!(h.session.snapshot().unwrap().notes.is_empty());
    pending.decrypt(&AppDecryptor::default()).unwrap();
    assert_eq!(h.session.snapshot().unwrap().notes.len(), 1);
}

fn synced() -> Harness {
    let h = harness();
    let pending = h.session.refresh(RefreshOptions::from_block(0)).unwrap();
    pending.decrypt(&AppDecryptor::default()).unwrap();
    h
}
fn transfer(h: &Harness) -> TransferPreparation {
    TransferPreparation {
        token: sdk::word_address(h.note.token_address).unwrap(),
        inputs: Vec::new(),
        outputs: Vec::new(),
        withdrawal: Some((h.session.wallet.owner_address(), h.note.amount)),
        funding: sdk::empty_funding(),
        fee: sdk::Fee::default(),
        deadline: 2_000_000_100,
        automatic_change: false,
    }
}
#[test]
fn stages_without_state_writes_and_retries_app_failures() {
    let h = harness();
    let pending = h.session.refresh(RefreshOptions::from_block(0)).unwrap();
    assert_eq!(h.session.snapshot().unwrap().revision, 0);
    assert!(pending
        .decrypt(&AppDecryptor {
            fail: true,
            ..Default::default()
        })
        .is_err());
    assert_eq!(h.session.snapshot().unwrap().revision, 0);
    pending.decrypt(&AppDecryptor::default()).unwrap();
    assert_eq!(
        h.session
            .balance(sdk::word_address(h.note.token_address).unwrap())
            .unwrap()
            .available,
        Some(U256::from(70))
    );
    assert!(pending.decrypt(&AppDecryptor::default()).is_err());
}

#[test]
fn refresh_rejects_forged_plaintext_wrong_membership_reorg_and_stale_revision() {
    let h = harness();
    let pending = h.session.refresh(RefreshOptions::from_block(0)).unwrap();
    assert!(pending
        .decrypt(&AppDecryptor {
            forge: true,
            ..Default::default()
        })
        .is_err());
    assert_eq!(h.session.snapshot().unwrap().revision, 0);
    h.chain.reorg.store(true, Ordering::SeqCst);
    assert!(pending.decrypt(&AppDecryptor::default()).is_err());
    h.chain.reorg.store(false, Ordering::SeqCst);
    let mut state = h.session.snapshot().unwrap();
    state.scope = Some(h.session.scope.clone());
    h.store
        .compare_and_swap(&h.session.scope.key(), 0, state)
        .unwrap();
    assert!(pending.decrypt(&AppDecryptor::default()).is_err());
}
#[test]
fn reservations_are_atomic_and_resume_invalidates_prior_handles() {
    let h = synced();
    let first = h.session.prepare_transfer(transfer(&h)).unwrap();
    let id = first.id().to_owned();
    assert!(h.session.prepare_transfer(transfer(&h)).is_err());
    let resumed = h.session.resume(&id, None).unwrap();
    assert!(first.abandon().is_err());
    resumed.abandon().unwrap();
    assert!(h.session.snapshot().unwrap().notes[&h.commitment]
        .reserved_by
        .is_none());
    assert!(h.session.prepare_transfer(transfer(&h)).is_ok());
}
#[test]
fn storage_encrypts_and_binds_scope_revision_and_ciphertext() {
    let records = Arc::new(MemoryAtomicRecords::default());
    let store = EncryptedWalletStore::new(records.clone(), [7; 32]).unwrap();
    store
        .compare_and_swap("scope-a", 0, WalletState::default())
        .unwrap();
    let record = records.read("scope-a").unwrap().unwrap();
    assert!(!String::from_utf8_lossy(&record.data).contains("notes"));
    assert_eq!(store.snapshot("scope-a").unwrap().revision, 1);
    records.compare_and_swap("scope-b", 0, &record).unwrap();
    assert!(store.snapshot("scope-b").is_err());
    let mut corrupt = record.clone();
    corrupt.revision = 2;
    corrupt.data[13] ^= 1;
    records.compare_and_swap("scope-a", 1, &corrupt).unwrap();
    assert!(store.snapshot("scope-a").is_err());
    assert!(!store.persistent());
}
#[test]
fn explicit_not_recipient_is_a_no_match_and_scope_isolation_is_enforced() {
    let h = harness();
    let pending = h.session.refresh(RefreshOptions::from_block(0)).unwrap();
    pending
        .decrypt(&AppDecryptor {
            nonrecipient: true,
            ..Default::default()
        })
        .unwrap();
    assert!(h.session.snapshot().unwrap().notes.is_empty());
    let other = WalletSession::connect(
        h.session.invisi.clone(),
        wallet(2),
        h.store.clone(),
        h.source.clone(),
        "test",
    )
    .unwrap();
    assert!(other.snapshot().unwrap().notes.is_empty());
    assert_eq!(other.snapshot().unwrap().revision, 0);
}

struct Backend;
impl Prover for Backend {
    fn load_verification_key(&self, name: &str, target: &str) -> Result<Vec<u8>> {
        if name != "transact_user_slots1" || target != "noir-recursive" {
            return Err("unsupported test verification key".into());
        }
        Ok(include_bytes!("../../testdata/transact_user_slots1.noir-recursive.vk").to_vec())
    }
    fn prove(&self, r: &ProvingRequest) -> Result<ProofBundle> {
        let s = &r.statement;
        let proof = vec![
            0;
            if r.statement.target == "noir-recursive" {
                458 * 32
            } else {
                32
            }
        ];
        Ok(ProofBundle {
            format_version: 1,
            circuit_name: s.circuit_name.clone(),
            target: s.target.clone(),
            bb_version: "6.0.0".into(),
            artifact_sha256: s.artifact_sha256.clone(),
            vk_sha256: s.vk_sha256.clone(),
            proof_sha256: crate::prover::sha256(&proof),
            proof,
            public_inputs: s.expected_public_inputs.clone(),
        })
    }
    fn verify(&self, _: &ProofBundle, _: &ProofStatement) -> Result<bool> {
        Ok(true)
    }
}
#[test]
fn durable_journal_omits_wallet_authorization_and_requires_reverification_on_resume() {
    let h = synced();
    let bob = wallet(2);
    let mut options = transfer(&h);
    options.withdrawal = None;
    options.outputs = vec![sdk::NoteOutput::for_recipient(
        context(),
        options.token,
        &bob,
        U256::from(30),
        vec![],
    )
    .unwrap()];
    options.automatic_change = true;
    let mut operation = h.session.prepare_transfer(options).unwrap();
    let request = operation.export_wallet_request("authorize-1").unwrap();
    let response: WalletResponse =
        serde_json::from_value(crate::wallet::execute(&key(1), &request.as_value()).unwrap())
            .unwrap();
    let signature = response.result().unwrap()["signature"]
        .as_str()
        .unwrap()
        .to_owned();
    let operation = operation.with_wallet_response(&response).unwrap();
    assert_eq!(operation.phase(), sdk::Phase::Authorized);
    let encoded = serde_json::to_string(&h.session.snapshot().unwrap()).unwrap();
    assert!(!encoded.contains(&signature));
    assert!(!encoded.contains("public_key_x"));
    assert!(!encoded.contains("spending_public_key"));
    let operation = operation.prove(&Backend, false).unwrap();
    let id = operation.id().to_owned();
    assert_eq!(operation.phase(), sdk::Phase::Proved);
    let resumed = h.session.resume(&id, Some(&Backend)).unwrap();
    assert_eq!(resumed.phase(), sdk::Phase::Proved);
    assert!(operation.abandon().is_err());
    let reset = h.session.resume(&id, None).unwrap();
    assert_eq!(reset.phase(), sdk::Phase::Prepared);
    assert!(resumed.abandon().is_err());
    reset.abandon().unwrap();
}
fn tracked_sweep(h: &Harness) -> Operation {
    let operation = h
        .session
        .prepare_transfer(transfer(h))
        .unwrap()
        .prove(&Backend, false)
        .unwrap();
    let mut operation = operation;
    let call = operation
        .calldata(h.session.wallet.owner_address())
        .unwrap();
    operation
        .track_transaction(B256::with_last_byte(8))
        .unwrap();
    *h.source.transaction.lock().unwrap() = Some(CanonicalTransaction {
        hash: B256::with_last_byte(8),
        to: Some(call.to),
        input: call.data,
        value: call.value,
        chain_id: context().chain_id,
        block: Some(block(10)),
    });
    operation
}
#[test]
fn exported_operations_cannot_cancel_and_reconciliation_checks_exact_transaction() {
    let h = synced();
    let operation = tracked_sweep(&h);
    let id = operation.id().to_owned();
    assert!(operation.abandon().is_err());
    assert!(h.session.snapshot().unwrap().notes[&h.commitment]
        .reserved_by
        .is_some());
    {
        let mut receipt = h.source.receipt.lock().unwrap();
        receipt.transaction_hash = B256::with_last_byte(8);
        receipt.success = false;
        receipt.logs.clear();
    }
    h.source
        .transaction
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .input
        .push(1);
    assert!(h.session.reconcile(&id).is_err());
    h.source
        .transaction
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .input
        .pop();
    let pending = match h.session.reconcile(&id).unwrap() {
        Reconciliation::Ready(v) => v,
        _ => panic!("expected canonical reconciliation"),
    };
    pending.decrypt(&AppDecryptor::default()).unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.operations[&id].status, OperationStatus::Reverted);
    assert!(state.notes[&h.commitment].reserved_by.is_none());
    assert!(state.discovery_through.is_some());
}
#[test]
fn successful_canonical_shield_reconciliation_commits_only_after_injected_app_decryption() {
    use alloy_sol_types::SolCall;
    let h = harness();
    let output =
        sdk::NoteOutput::from_note(h.note.clone(), Some(h.session.wallet.receiving_keys()))
            .unwrap();
    let mut funding = sdk::empty_funding();
    funding.payer = h.session.wallet.owner_address();
    funding.amount = h.note.amount;
    let options = sdk::ShieldPreparation {
        token: sdk::word_address(h.note.token_address).unwrap(),
        outputs: vec![output],
        funding,
        fee: sdk::Fee::default(),
        deadline: 2_000_000_100,
    };
    let mut operation = h.session.prepare_shield(options).unwrap().ready().unwrap();
    let call = operation
        .calldata(h.session.wallet.owner_address())
        .unwrap();
    operation
        .track_transaction(B256::with_last_byte(9))
        .unwrap();
    *h.source.transaction.lock().unwrap() = Some(CanonicalTransaction {
        hash: B256::with_last_byte(9),
        to: Some(call.to),
        input: call.data.clone(),
        value: call.value,
        chain_id: context().chain_id,
        block: Some(block(10)),
    });
    let parsed = P::shieldCall::abi_decode_validate(&call.data).unwrap();
    h.source.receipt.lock().unwrap().logs = shield_receipt_logs(
        sdk::address_word(parsed.p.token),
        h.session.wallet.owner_address(),
        h.note.amount,
        parsed.p.deadline,
        parsed._2,
        P::CommitmentsInserted {
            treeId: U256::from(1),
            startLeafIndex: 0,
            commitments: parsed.p.noteCommitments,
        },
    );
    let pending = match h.session.reconcile(operation.id()).unwrap() {
        Reconciliation::Ready(v) => v,
        _ => panic!("expected reconciliation"),
    };
    assert!(h.session.snapshot().unwrap().notes.is_empty());
    assert!(pending
        .decrypt(&AppDecryptor {
            fail: true,
            ..Default::default()
        })
        .is_err());
    assert!(h.session.snapshot().unwrap().notes.is_empty());
    pending.decrypt(&AppDecryptor::default()).unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(
        state.operations[operation.id()].status,
        OperationStatus::Confirmed
    );
    assert_eq!(state.notes.len(), 1);
    assert!(state.discovery_through.is_none());
}

#[test]
fn durable_snapshot_rejects_corrupted_capacity_sources_and_authorization_flags() {
    let h = synced();
    let operation = h.session.prepare_transfer(transfer(&h)).unwrap();
    let snapshot = h.session.snapshot().unwrap().operations[operation.id()]
        .snapshot
        .clone();
    let value = serde_json::to_value(snapshot).unwrap();
    for (field, patch) in [
        ("capacity", serde_json::json!(0)),
        ("needsAuthorization", serde_json::json!(true)),
        ("token", serde_json::json!(Address::repeat_byte(9))),
    ] {
        let mut bad = value.clone();
        bad[field] = patch;
        let snapshot: PreparedSnapshot = serde_json::from_value(bad).unwrap();
        assert!(
            snapshot.restore(h.session.wallet(), None).is_err(),
            "{field}"
        );
    }
}
fn credit_delivery(state: &CreditDeliveryState, role: CreditRole) -> abi::Delivery {
    let keys = if role == CreditRole::Owner {
        &state.owner_receiving_keys
    } else {
        &state.spender_receiving_keys
    };
    let context = crate::delivery::DeliveryContext {
        context: state.note.context,
        token_address: state.note.token_address,
        output_commitment: state.note.commitment().unwrap(),
    };
    abi::Delivery {
        ciphertext: crate::delivery::encrypt_credit(
            &keys.viewing_public_key,
            state,
            &context,
            role,
        )
        .unwrap()
        .into(),
        clue: crate::fmd::create_clue(&keys.clue_key).unwrap().into(),
    }
}

fn synced_credit(same_wallet: bool, encrypted: bool) -> (Harness, CreditDeliveryState, B256) {
    use crate::credit::{CreditPolicy, CreditState, CreditUsage};
    let mut h = harness();
    if encrypted {
        h.session = WalletSession::connect(
            h.session.invisi.clone(),
            h.session.wallet.clone(),
            Arc::new(
                EncryptedWalletStore::new(Arc::new(MemoryAtomicRecords::default()), [19; 32])
                    .unwrap(),
            ),
            h.source.clone(),
            "test",
        )
        .unwrap();
    }
    let alice = wallet(1);
    let bob = if same_wallet {
        alice.clone()
    } else {
        wallet(2)
    };
    let state = CreditDeliveryState {
        note: CreditState {
            context: context(),
            token_address: h.note.token_address,
            spender_wallet_identity: sdk::address_word(bob.owner_address()),
            owner_wallet_identity: sdk::address_word(alice.owner_address()),
            grant_id: 1,
            nonce: U256::from(74),
            expiry: 2_100_000_000,
            credit_shared_key: U256::from(75),
            policy: CreditPolicy::default(),
            usage: CreditUsage::default(),
            available_credit: U256::from(400),
            unlimited: false,
            payload: Vec::new(),
        },
        owner_receiving_keys: alice.receiving_keys().clone(),
        spender_receiving_keys: bob.receiving_keys().clone(),
    };
    let commitment = sdk::field_word(state.note.commitment().unwrap());
    let path = [U256::ZERO; 16];
    let root = sdk::merkle_root(U256::from_be_slice(commitment.as_slice()), 0, &path).unwrap();
    h.chain.roots.lock().unwrap().insert(sdk::field_word(root));
    h.source
        .proofs
        .lock()
        .unwrap()
        .insert(commitment, (2, 0, path, root));
    let created = P::CreditCreated {
        token: sdk::word_address(h.note.token_address).unwrap(),
        owner: alice.owner_address(),
        outputTreeId: U256::from(2),
        grantId: 1,
        creditCommitment: commitment,
        leafIndex: 0,
        deliveries: vec![
            credit_delivery(&state, CreditRole::Owner),
            credit_delivery(&state, CreditRole::Spender),
        ],
        deadline: U256::from(2_000_000_100u64),
        feeRecipient: Address::ZERO,
        feeAmount: U256::ZERO,
    };
    let insertion = P::CommitmentsInserted {
        treeId: U256::from(2),
        startLeafIndex: 0,
        commitments: vec![commitment],
    };
    h.source.receipt.lock().unwrap().logs = vec![log(&insertion, 0), log(&created, 1)];
    let pending = h.session.refresh(RefreshOptions::from_block(0)).unwrap();
    pending.decrypt(&AppDecryptor::default()).unwrap();
    (h, state, commitment)
}

fn credit_operation(
    h: &Harness,
    state: &CreditDeliveryState,
    commitment: B256,
    kind: &str,
) -> Operation {
    match kind {
        "create" => {
            let mut state = state.clone();
            state.note.grant_id = 2;
            h.session
                .prepare_create_credit_explicit(state, 2_000_000_100, sdk::Fee::default())
                .unwrap()
        }
        "update" => h
            .session
            .prepare_update_credit_explicit(
                &credit_key(commitment, CreditRole::Owner),
                crate::credit::CreditUpdateChanges::default(),
                2_000_000_100,
                sdk::Fee::default(),
            )
            .unwrap(),
        "draw" => h
            .session
            .prepare_draw_credit_explicit(
                &[(credit_key(commitment, CreditRole::Spender), U256::from(30))],
                &wallet(2),
                2_000_000_100,
                sdk::Fee::default(),
                vec![],
            )
            .unwrap(),
        "revoke" => h
            .session
            .prepare_revoke_credit_explicit(
                sdk::word_address(state.note.token_address).unwrap(),
                1,
                2_000_000_100,
                sdk::Fee::default(),
            )
            .unwrap(),
        _ => panic!("unknown Credit operation"),
    }
}

#[test]
fn credit_resume_cannot_take_over_another_wallet_chain_or_core_in_shared_stores() {
    let mut other_chain = context();
    other_chain.chain_id += 1;
    let mut other_core = context();
    other_core.protocol_address += U256::from(1);
    let foreign = [
        (wallet(2), harness_in_context(context())),
        (wallet(1), harness_in_context(other_chain)),
        (wallet(1), harness_in_context(other_core)),
    ];
    for encrypted in [false, true] {
        let (h, state, commitment) = synced_credit(true, encrypted);
        for kind in ["create", "update", "draw", "revoke"] {
            let original = credit_operation(&h, &state, commitment, kind);
            let before = serde_json::to_value(h.session.snapshot().unwrap()).unwrap();
            for (owner, other) in &foreign {
                let session = WalletSession::connect(
                    other.session.invisi.clone(),
                    owner.clone(),
                    h.session.store.clone(),
                    other.source.clone(),
                    "test",
                )
                .unwrap();
                let foreign_before = serde_json::to_value(session.snapshot().unwrap()).unwrap();
                assert!(
                    session.resume(original.id(), Some(&Backend)).is_err(),
                    "{kind}, encrypted={encrypted}"
                );
                assert_eq!(
                    serde_json::to_value(session.snapshot().unwrap()).unwrap(),
                    foreign_before
                );
                assert_eq!(
                    serde_json::to_value(h.session.snapshot().unwrap()).unwrap(),
                    before
                );
            }
            // A rejected foreign resume must leave the original handle usable.
            original.abandon().unwrap();
            assert!(h
                .session
                .snapshot()
                .unwrap()
                .credits
                .values()
                .all(|credit| credit.reserved_by.is_none() && !credit.consumed));
        }
    }
}

#[test]
fn credit_resume_preserves_both_role_reservations_until_current_handle_abandons() {
    for encrypted in [false, true] {
        let (h, state, commitment) = synced_credit(true, encrypted);
        for kind in ["create", "update", "draw", "revoke"] {
            let original = credit_operation(&h, &state, commitment, kind);
            let id = original.id().to_owned();
            let before = h.session.snapshot().unwrap();
            assert_eq!(before.credits.len(), 2);
            let reserves_input = matches!(kind, "update" | "draw");
            assert_eq!(
                before.operations[&id].inputs,
                if reserves_input {
                    vec![format!("credit:{commitment}")]
                } else {
                    vec![]
                }
            );
            for role in [CreditRole::Owner, CreditRole::Spender] {
                assert_eq!(
                    before.credits[&credit_key(commitment, role)]
                        .reserved_by
                        .as_deref(),
                    reserves_input.then_some(id.as_str())
                );
            }
            let restarted = WalletSession::connect(
                h.session.invisi.clone(),
                h.session.wallet.clone(),
                h.session.store.clone(),
                h.source.clone(),
                "test",
            )
            .unwrap();
            let resumed = restarted.resume(&id, None).unwrap();
            let after = restarted.snapshot().unwrap();
            assert_eq!(after.revision, before.revision + 1);
            assert_eq!(
                after.operations[&id].generation,
                before.operations[&id].generation + 1
            );
            assert_eq!(after.operations[&id].inputs, before.operations[&id].inputs);
            assert_eq!(
                serde_json::to_value(&after.credits).unwrap(),
                serde_json::to_value(&before.credits).unwrap()
            );
            assert!(original.abandon().is_err());
            assert_eq!(
                serde_json::to_value(restarted.snapshot().unwrap()).unwrap(),
                serde_json::to_value(&after).unwrap()
            );
            resumed.abandon().unwrap();
            let released = restarted.snapshot().unwrap();
            assert!(released
                .credits
                .values()
                .all(|credit| credit.reserved_by.is_none() && !credit.consumed && !credit.revoked));
            assert_eq!(released.operations[&id].status, OperationStatus::Failed);
            // The operation can be prepared again without consuming the Credit.
            credit_operation(&h, &state, commitment, kind)
                .abandon()
                .unwrap();
        }
    }
}

#[test]
fn credit_inventory_is_separate_and_canonical_draw_recovers_owned_successor_without_decrypting_new_envelopes(
) {
    let (h, state, commitment) = synced_credit(false, false);
    let alice = wallet(1);
    let bob = wallet(2);
    let initial = h.session.snapshot().unwrap();
    let root = initial.credits[&credit_key(commitment, CreditRole::Owner)].root;
    assert_eq!(initial.credits.len(), 1);
    assert!(initial.notes.is_empty());
    assert_eq!(
        initial.credits.values().next().unwrap().role,
        CreditRole::Owner
    );
    let transition =
        crate::credit::derive_credit_state(&state.note, U256::from(30), block(10).timestamp)
            .unwrap();
    let successor = CreditDeliveryState {
        note: transition.state.clone(),
        owner_receiving_keys: state.owner_receiving_keys.clone(),
        spender_receiving_keys: state.spender_receiving_keys.clone(),
    };
    let output = sdk::NoteOutput::for_recipient(
        context(),
        sdk::word_address(h.note.token_address).unwrap(),
        &bob,
        U256::from(30),
        Vec::new(),
    )
    .unwrap();
    let credit_commitment = sdk::field_word(transition.state_commitment);
    let note_commitment = output.commitment();
    let mut credit_path = [U256::ZERO; 16];
    credit_path[0] = U256::from_be_slice(note_commitment.as_slice());
    let mut note_path = [U256::ZERO; 16];
    note_path[0] = U256::from_be_slice(credit_commitment.as_slice());
    let next_root = sdk::merkle_root(transition.state_commitment, 0, &credit_path).unwrap();
    assert_eq!(
        sdk::merkle_root(
            U256::from_be_slice(note_commitment.as_slice()),
            1,
            &note_path
        )
        .unwrap(),
        next_root
    );
    h.chain
        .roots
        .lock()
        .unwrap()
        .insert(sdk::field_word(next_root));
    h.source
        .proofs
        .lock()
        .unwrap()
        .insert(credit_commitment, (3, 0, credit_path, next_root));
    h.source
        .proofs
        .lock()
        .unwrap()
        .insert(note_commitment, (3, 1, note_path, next_root));
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(sdk::field_word(transition.nullifier));
    let params = abi::CreditDrawParams {
        token: sdk::word_address(h.note.token_address).unwrap(),
        sources: vec![abi::InputSource {
            treeId: U256::from(2),
            merkleRoot: sdk::field_word(root),
        }],
        payers: vec![abi::CreditPayer {
            payer: alice.owner_address(),
            amount: U256::from(30),
        }],
        grantRefs: vec![abi::CreditGrantRef {
            payerIndex: U256::ZERO,
            grantId: 1,
        }],
        nullifiers: vec![sdk::field_word(transition.nullifier)],
        creditCommitments: vec![credit_commitment],
        recoveryAmounts: vec![sdk::field_word(transition.recovery_amount)],
        noteCommitment: note_commitment,
        totalAmount: U256::from(30),
        deadline: U256::from(2_000_000_100u64),
        feeRecipient: Address::ZERO,
        feeAmount: U256::ZERO,
    };
    let draw = P::CreditDraw {
        token: params.token,
        outputTreeId: U256::from(3),
        noteCommitment: params.noteCommitment,
        noteLeafIndex: 1,
        totalAmount: params.totalAmount,
        deadline: params.deadline,
        feeRecipient: params.feeRecipient,
        feeAmount: params.feeAmount,
        delivery: output.delivery().clone(),
    };
    let transition_event = P::CreditStateTransition {
        outputTreeId: U256::from(3),
        noteCommitment: params.noteCommitment,
        state: abi::CreditDrawState {
            sources: params.sources,
            payers: params.payers,
            grantRefs: params.grantRefs,
            nullifiers: params.nullifiers,
            creditCommitments: params.creditCommitments,
            recoveryAmounts: params.recoveryAmounts,
        },
        creditLeafIndices: vec![0],
        creditDeliveries: vec![
            credit_delivery(&successor, CreditRole::Owner),
            credit_delivery(&successor, CreditRole::Spender),
        ],
    };
    let insertion = P::CommitmentsInserted {
        treeId: U256::from(3),
        startLeafIndex: 0,
        commitments: vec![credit_commitment, note_commitment],
    };
    {
        let mut receipt = h.source.receipt.lock().unwrap();
        receipt.transaction_hash = B256::with_last_byte(8);
        receipt.logs = vec![log(&insertion, 2), log(&transition_event, 3), log(&draw, 4)];
    }
    let pending = h.session.refresh(RefreshOptions::from_block(0)).unwrap();
    pending
        .decrypt(&AppDecryptor {
            nonrecipient: true,
            ..Default::default()
        })
        .unwrap();
    let after = h.session.snapshot().unwrap();
    assert_eq!(after.credits.len(), 2);
    assert!(after.credits[&credit_key(commitment, CreditRole::Owner)].consumed);
    assert_eq!(
        after.credits[&credit_key(credit_commitment, CreditRole::Owner)]
            .delivery
            .note
            .available_credit,
        U256::from(370)
    );
    assert!(after.notes.is_empty());
    assert_eq!(
        h.session
            .balance(sdk::word_address(h.note.token_address).unwrap())
            .unwrap()
            .known,
        U256::ZERO
    );
    let id = credit_key(credit_commitment, CreditRole::Owner);
    let operation = h
        .session
        .prepare_update_credit_explicit(
            &id,
            crate::credit::CreditUpdateChanges::default(),
            2_000_000_100,
            sdk::Fee::default(),
        )
        .unwrap();
    assert!(h
        .session
        .prepare_update_credit_explicit(
            &id,
            crate::credit::CreditUpdateChanges::default(),
            2_000_000_100,
            sdk::Fee::default()
        )
        .is_err());
    let resumed = h.session.resume(operation.id(), None).unwrap();
    assert!(operation.abandon().is_err());
    resumed.abandon().unwrap();
}

#[test]
fn concurrent_apply_has_one_winner_and_expiry_requires_canonical_unspent_inputs() {
    let h = harness();
    let pending = h.session.refresh(RefreshOptions::from_block(0)).unwrap();
    let barrier = std::sync::Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let a = scope.spawn(|| {
            barrier.wait();
            pending.decrypt(&AppDecryptor::default())
        });
        let b = scope.spawn(|| {
            barrier.wait();
            pending.decrypt(&AppDecryptor::default())
        });
        [a.join().unwrap().is_ok(), b.join().unwrap().is_ok()]
    });
    assert_eq!(results.iter().filter(|success| **success).count(), 1);
    assert_eq!(h.session.snapshot().unwrap().revision, 1);
    let mut options = transfer(&h);
    options.deadline = 2_000_000_015;
    let mut operation = h
        .session
        .prepare_transfer(options)
        .unwrap()
        .prove(&Backend, false)
        .unwrap();
    let id = operation.id().to_owned();
    operation
        .calldata(h.session.wallet.owner_address())
        .unwrap();
    h.chain.height.store(20, Ordering::SeqCst);
    assert!(h.session.expire_operation(&id).is_err());
    operation
        .track_transaction(B256::with_last_byte(8))
        .unwrap();
    h.session.expire_operation(&id).unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.operations[&id].status, OperationStatus::Expired);
    assert!(state.notes[&h.commitment].reserved_by.is_none());
}
#[test]
fn same_wallet_aggregate_externalizes_tracks_and_reconciles_member_journals_atomically() {
    let h = synced();
    let mut state = h.session.snapshot().unwrap();
    let mut extra = state.notes[&h.commitment].clone();
    extra.input.note.nonce += U256::from(1);
    extra.commitment = sdk::field_word(extra.input.note.commitment().unwrap());
    extra.nullifier = sdk::field_word(extra.input.note.nullifier().unwrap());
    extra.input.root = sdk::merkle_root(
        U256::from_be_slice(extra.commitment.as_slice()),
        extra.input.leaf_index,
        &extra.input.path,
    )
    .unwrap();
    h.chain
        .roots
        .lock()
        .unwrap()
        .insert(sdk::field_word(extra.input.root));
    state.notes.insert(extra.commitment, extra);
    h.session.commit(state).unwrap();
    let first = h
        .session
        .prepare_transfer(transfer(&h))
        .unwrap()
        .prove(&Backend, true)
        .unwrap();
    let second = h
        .session
        .prepare_transfer(transfer(&h))
        .unwrap()
        .prove(&Backend, true)
        .unwrap();
    let mut operations = vec![first, second];
    let call = h
        .session
        .aggregate(&Backend, &mut operations, h.session.wallet.owner_address())
        .unwrap();
    let snapshot = h.session.snapshot().unwrap();
    assert!(operations
        .iter()
        .all(|operation| snapshot.operations[operation.id()].externalized));
    let hash = B256::with_last_byte(8);
    h.session.track_aggregate(&mut operations, hash).unwrap();
    let state = h.session.snapshot().unwrap();
    assert!(operations
        .iter()
        .all(|operation| state.operations[operation.id()].transaction_hash == Some(hash)));
    *h.source.transaction.lock().unwrap() = Some(CanonicalTransaction {
        hash,
        to: Some(call.to),
        input: call.data,
        value: call.value,
        chain_id: context().chain_id,
        block: Some(block(10)),
    });
    {
        let mut receipt = h.source.receipt.lock().unwrap();
        receipt.transaction_hash = hash;
        receipt.success = false;
        receipt.logs.clear();
    }
    let pending = match h.session.reconcile(operations[0].id()).unwrap() {
        Reconciliation::Ready(v) => v,
        _ => panic!("expected group reconciliation"),
    };
    pending.decrypt(&AppDecryptor::default()).unwrap();
    let state = h.session.snapshot().unwrap();
    assert!(operations
        .iter()
        .all(|operation| state.operations[operation.id()].status == OperationStatus::Reverted));
    assert!(state.notes.values().all(|note| note.reserved_by.is_none()));
}
#[test]
fn canonical_reset_keeps_uncertain_operation_inputs_reserved() {
    let h = synced();
    let operation = h.session.prepare_transfer(transfer(&h)).unwrap();
    h.session.invalidate_reorg().unwrap();
    assert!(h.session.prepare_transfer(transfer(&h)).is_err());
    let mut options = RefreshOptions::from_block(0);
    options.reset = true;
    let pending = h.session.refresh(options).unwrap();
    pending.decrypt(&AppDecryptor::default()).unwrap();
    let state = h.session.snapshot().unwrap();
    assert!(!state.invalidated);
    assert_eq!(
        state.operations[operation.id()].status,
        OperationStatus::Reorged
    );
    assert_eq!(
        state.notes[&h.commitment].reserved_by.as_deref(),
        Some(operation.id())
    );
}

#[test]
fn healthy_reset_preserves_canonical_terminal_history_and_does_not_resurrect_reservations() {
    let h = synced();
    let original = h.source.receipt.lock().unwrap().clone();
    let operation = tracked_sweep(&h);
    let id = operation.id().to_owned();
    {
        let mut receipt = h.source.receipt.lock().unwrap();
        receipt.transaction_hash = B256::with_last_byte(8);
        receipt.success = false;
        receipt.logs.clear();
    }
    let pending = match h.session.reconcile(&id).unwrap() {
        Reconciliation::Ready(v) => v,
        _ => panic!("expected mined outcome"),
    };
    pending.decrypt(&AppDecryptor::default()).unwrap();
    *h.source.receipt.lock().unwrap() = original;
    let mut options = RefreshOptions::from_block(0);
    options.reset = true;
    let pending = h.session.refresh(options).unwrap();
    pending.decrypt(&AppDecryptor::default()).unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.operations[&id].status, OperationStatus::Reverted);
    assert!(state.operations[&id].resolved_at.is_some());
    assert!(state.notes[&h.commitment].reserved_by.is_none());
    assert_eq!(
        h.session
            .balance(sdk::word_address(h.note.token_address).unwrap())
            .unwrap()
            .available,
        Some(h.note.amount)
    );
}

#[test]
fn credit_relay_context_survives_encrypted_restart_and_fences_uncertain_submission() {
    let h = harness();
    let alice = wallet(1);
    let bob = wallet(2);
    let records = Arc::new(MemoryAtomicRecords::default());
    let store = Arc::new(EncryptedWalletStore::new(records.clone(), [9; 32]).unwrap());
    let connect = || {
        WalletSession::connect(
            h.session.invisi.clone(),
            alice.clone(),
            store.clone(),
            h.source.clone(),
            "relay-credit",
        )
        .unwrap()
    };
    let session = connect();
    let state = CreditDeliveryState {
        note: crate::credit::CreditState {
            context: context(),
            token_address: h.note.token_address,
            spender_wallet_identity: sdk::address_word(bob.owner_address()),
            owner_wallet_identity: sdk::address_word(alice.owner_address()),
            grant_id: 2,
            nonce: U256::from(74),
            expiry: 2100000000,
            credit_shared_key: U256::from(75),
            policy: crate::credit::CreditPolicy::default(),
            usage: crate::credit::CreditUsage::default(),
            available_credit: U256::from(400),
            unlimited: false,
            payload: Vec::new(),
        },
        owner_receiving_keys: alice.receiving_keys().clone(),
        spender_receiving_keys: bob.receiving_keys().clone(),
    };
    let operation = session
        .prepare_create_credit_explicit(state, 2000000100, sdk::Fee::default())
        .unwrap()
        .with_broadcaster_fee_budget(U256::from(100))
        .unwrap();
    let id = operation.id().to_string();
    drop(operation);
    let restarted = connect();
    let mut operation = restarted.resume(&id, None).unwrap();
    let relay = Arc::new(SessionCreditRelay {
        requests: Mutex::new(Vec::new()),
        lookup_mode: std::sync::atomic::AtomicUsize::new(0),
        attempts: std::sync::atomic::AtomicUsize::new(0),
    });
    quote_client(relay.clone(), h.chain.clone())
        .quote(
            &mut operation,
            h.chain.clone(),
            &sdk::BroadcasterOptions {
                max_fee_amount: Some(U256::from(100)),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(operation.broadcaster_state().is_some());
    let encrypted = records.read(&restarted.scope.key()).unwrap().unwrap();
    assert!(!encrypted
        .data
        .windows(b"broadcaster".len())
        .any(|v| v == b"broadcaster"));
    let request = operation.export_wallet_request("credit-consent").unwrap();
    let response: sdk::WalletResponse =
        serde_json::from_value(crate::wallet::execute(&key(1), &request.as_value()).unwrap())
            .unwrap();
    // This backend intentionally exercises journal/state transitions with synthetic main proof bytes.
    let operation = operation
        .with_wallet_response(&response)
        .unwrap()
        .prove(&Backend, false)
        .unwrap();
    drop(operation);
    let restarted = connect();
    let mut operation = restarted.resume(&id, Some(&Backend)).unwrap();
    assert!(operation.broadcaster_state().is_some());
    assert!(operation
        .cancel_for_broadcaster(relay.as_ref())
        .unwrap_err()
        .contains("recover"));
    assert_eq!(relay.attempts.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(quote_client(relay.clone(), h.chain.clone())
        .submit(&mut operation, h.chain.as_ref())
        .unwrap_err()
        .contains("uncertain"));
    assert_eq!(relay.attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(restarted.snapshot().unwrap().operations[&id].externalized);
    assert!(restarted.abandon_operation(&id, None).is_err());
    assert_eq!(
        restarted.snapshot().unwrap().operations[&id]
            .broadcaster_id
            .as_deref(),
        Some(id.as_str())
    );
    assert!(restarted.snapshot().unwrap().operations[&id]
        .broadcaster_submission_id
        .is_none());
    drop(operation);
    let restarted = connect();
    let mut operation = restarted.resume(&id, Some(&Backend)).unwrap();
    h.chain
        .height
        .store(200, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        quote_client(relay.clone(), h.chain.clone())
            .submit(&mut operation, h.chain.as_ref())
            .unwrap()
            .id,
        "server-owned"
    );
    assert_eq!(
        restarted.snapshot().unwrap().operations[&id]
            .broadcaster_submission_id
            .as_deref(),
        Some("server-owned")
    );
    assert_eq!(relay.requests.lock().unwrap().len(), 2);
    drop(operation);
    let restarted = connect();
    let mut operation = restarted.resume(&id, Some(&Backend)).unwrap();
    assert_eq!(
        operation
            .broadcaster_state()
            .unwrap()
            .submission_id
            .as_deref(),
        Some("server-owned")
    );
    relay
        .lookup_mode
        .store(1, std::sync::atomic::Ordering::SeqCst);
    assert!(quote_client(relay.clone(), h.chain.clone())
        .submit(&mut operation, h.chain.as_ref())
        .unwrap_err()
        .contains("offline"));
    relay
        .lookup_mode
        .store(2, std::sync::atomic::Ordering::SeqCst);
    assert!(quote_client(relay.clone(), h.chain.clone())
        .submit(&mut operation, h.chain.as_ref())
        .unwrap_err()
        .contains("not found"));
    assert_eq!(relay.attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
}
struct ClientQuoteTransport {
    relay: Arc<dyn sdk::PreparedBroadcaster>,
    chain: Arc<dyn sdk::ChainState>,
}
impl crate::rpc::RpcTransport for ClientQuoteTransport {
    fn send(&self, request: &serde_json::Value) -> crate::rpc::Result<serde_json::Value> {
        let method = request["method"].as_str().unwrap();
        let data = request["params"][0]["data"]
            .as_str()
            .map(|v| hex::decode(v.trim_start_matches("0x")).unwrap())
            .unwrap_or_default();
        let config = self.relay.configuration();
        let result: Result<serde_json::Value> = match method {
            "broadcaster_estimateQuote" => self
                .relay
                .fee(Address::ZERO, Some(&data))
                .map(|v| serde_json::to_value(v).unwrap()),
            "broadcaster_getQuote" => self
                .relay
                .quote(
                    &data,
                    self.chain.context().chain_id,
                    sdk::word_address(self.chain.context().protocol_address).unwrap(),
                    self.chain.snapshot().unwrap().timestamp,
                    &[],
                )
                .map(|v| serde_json::to_value(v.signed()).unwrap()),
            "broadcaster_getStatus" => Ok(
                serde_json::json!({"apiVersion":"v1","protocolVersion":"1","chainId":self.chain.context().chain_id.to_string(),"protocol":sdk::word_address(self.chain.context().protocol_address).unwrap(),"sender":config.quote_signer,"feeRecipient":config.fee_recipient,"submissionHalted":false,"provenance":{"enabled":false}}),
            ),
            "broadcaster_getTransactionStatus" => self
                .relay
                .lookup_status(request["params"][0]["id"].as_str().unwrap())
                .and_then(|v| v.ok_or("not found".into()))
                .map(|v| serde_json::to_value(v).unwrap()),
            "broadcaster_submitTransaction" => {
                let signed = crate::broadcaster::SignedQuote {
                    quote: serde_json::from_value(request["params"][0]["quote"].clone()).unwrap(),
                    signature: request["params"][0]["signature"].as_str().unwrap().into(),
                    request_hash_format: None,
                    provenance_required: None,
                };
                let quote = crate::broadcaster::VerifiedQuote::authenticate(
                    signed,
                    crate::broadcaster::Trust {
                        chain_id: self.chain.context().chain_id,
                        protocol: sdk::word_address(self.chain.context().protocol_address).unwrap(),
                        signer: config.quote_signer,
                    },
                    &data,
                    0,
                    None,
                )
                .unwrap();
                self.relay
                    .submit(&data, &quote, &[])
                    .map(|v| serde_json::to_value(v).unwrap())
            }
            method => panic!("unexpected client RPC: {method}"),
        };
        let value = result.map_err(crate::rpc::Error::Transport)?;
        Ok(serde_json::json!({"jsonrpc":"2.0","id":request["id"],"result":value}))
    }
}

fn quote_client(
    relay: Arc<dyn sdk::PreparedBroadcaster>,
    chain: Arc<dyn sdk::ChainState>,
) -> crate::broadcaster::BroadcasterClient<ClientQuoteTransport> {
    crate::broadcaster::BroadcasterClient::new(
        relay.configuration(),
        ClientQuoteTransport { relay, chain },
    )
    .unwrap()
}
struct SessionCreditRelay {
    requests: Mutex<Vec<serde_json::Value>>,
    lookup_mode: std::sync::atomic::AtomicUsize,
    attempts: std::sync::atomic::AtomicUsize,
}
impl sdk::PreparedBroadcaster for SessionCreditRelay {
    fn lookup_status(&self, id: &str) -> Result<Option<crate::broadcaster::Status>> {
        match self.lookup_mode.load(std::sync::atomic::Ordering::SeqCst) {
            0 => Ok(Some(crate::broadcaster::Status {
                confirmation: None,
                reason_code: None,
                publish_after: None,
                execute_before: None,
                id: id.into(),
                state: crate::broadcaster::StatusState::Pending,
                transaction_hash: None,
            })),
            1 => Err("provider offline".into()),
            _ => Ok(None),
        }
    }
    fn configuration(&self) -> crate::broadcaster::Configuration {
        let signing = k256::ecdsa::SigningKey::from_slice(&key(1)).unwrap();
        let public = signing.verifying_key().to_encoded_point(false);
        crate::broadcaster::Configuration {
            endpoint: "https://relay.example".into(),
            quote_signer: Address::from_slice(
                &alloy_primitives::keccak256(&public.as_bytes()[1..])[12..],
            ),
            fee_recipient: Address::repeat_byte(4),
        }
    }
    fn submission_requirements(
        &self,
        q: &invisi_sdk_rpc::broadcaster::VerifiedQuote,
    ) -> Result<bool> {
        Ok(q.signed().provenance_required == Some(true))
    }
    fn provenance_mode(&self) -> Option<()> {
        None
    }
    fn fee(&self, _: Address, _: Option<&[u8]>) -> Result<crate::broadcaster::Fee> {
        Ok(crate::broadcaster::Fee {
            fee_recipient: self.configuration().fee_recipient,
            fee_amount: "1".into(),
            max_gas: "100000".into(),
        })
    }
    fn quote(
        &self,
        data: &[u8],
        chain_id: u64,
        protocol: Address,
        now: u64,
        sidecars: &[crate::provenance::ProofSidecar],
    ) -> Result<crate::broadcaster::VerifiedQuote> {
        use crate::broadcaster::*;
        assert!(sidecars.is_empty());
        let intent = decode_intent(data).unwrap();
        let trust = Trust {
            chain_id,
            protocol,
            signer: self.configuration().quote_signer,
        };
        let quote = Quote {
            schedule: None,
            execution: invisi_sdk_rpc::broadcaster::Execution::Direct,
            token: intent.token,
            fee_recipient: intent.fee_recipient,
            fee_amount: intent.fee_amount.to_string(),
            deadline: intent.deadline.to_string(),
            max_gas: "100000".into(),
            request_hash: request_hash(data).unwrap(),
        };
        let (signature, recovery) = k256::ecdsa::SigningKey::from_slice(&key(1))
            .unwrap()
            .sign_prehash_recoverable(quote_digest(&quote, &trust).unwrap().as_slice())
            .unwrap();
        let mut bytes = signature.to_bytes().to_vec();
        bytes.push(recovery.to_byte());
        VerifiedQuote::authenticate(
            SignedQuote {
                quote,
                signature: format!("0x{}", hex::encode(bytes)),

                request_hash_format: None,
                provenance_required: None,
            },
            trust,
            data,
            now,
            None,
        )
        .map_err(|e| e.to_string())
    }
    fn submit(
        &self,
        data: &[u8],
        quote: &crate::broadcaster::VerifiedQuote,
        sidecars: &[crate::provenance::ProofSidecar],
    ) -> Result<crate::broadcaster::Status> {
        assert!(sidecars.is_empty());
        crate::broadcaster::verify_quote(quote.signed(), quote.trust(), data, 0)
            .map_err(|e| e.to_string())?;
        let frozen = serde_json::json!({"data":hex::encode(data),"signed":quote.signed(),"sidecars":sidecars});
        let mut requests = self.requests.lock().unwrap();
        if let Some(first) = requests.first() {
            assert_eq!(
                first, &frozen,
                "lost-response recovery must replay exact evidence"
            );
        }
        requests.push(frozen);
        let attempt = self
            .attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if attempt == 0 {
            return Err("uncertain relay response".into());
        }
        Ok(crate::broadcaster::Status {
            confirmation: None,
            reason_code: None,
            publish_after: None,
            execute_before: None,
            id: "server-owned".into(),
            state: crate::broadcaster::StatusState::Pending,
            transaction_hash: None,
        })
    }
}

#[test]
fn funds_relay_retry_reads_known_journal_even_when_inputs_are_spent() {
    let h = synced();
    let token = sdk::word_address(h.note.token_address).unwrap();
    let output =
        sdk::NoteOutput::for_recipient(context(), token, &wallet(2), U256::from(30), Vec::new())
            .unwrap();
    let mut op = h
        .session
        .prepare_transfer(sdk::TransferPreparation {
            token,
            inputs: Vec::new(),
            outputs: vec![output],
            withdrawal: None,
            funding: sdk::empty_funding(),
            fee: sdk::Fee::default(),
            deadline: 2000000100,
            automatic_change: true,
        })
        .unwrap();
    let relay = Arc::new(SessionCreditRelay {
        requests: Mutex::new(Vec::new()),
        lookup_mode: std::sync::atomic::AtomicUsize::new(0),
        attempts: std::sync::atomic::AtomicUsize::new(0),
    });
    quote_client(relay.clone(), h.chain.clone())
        .quote(
            &mut op,
            h.chain.clone(),
            &sdk::BroadcasterOptions {
                max_fee_amount: Some(U256::from(100)),
                ..Default::default()
            },
        )
        .unwrap();
    let request = op.export_wallet_request("funds-relay").unwrap();
    let response: sdk::WalletResponse =
        serde_json::from_value(crate::wallet::execute(&key(1), &request.as_value()).unwrap())
            .unwrap();
    let mut op = op
        .with_wallet_response(&response)
        .unwrap()
        .prove(&Backend, false)
        .unwrap();
    let id = op.id().to_string();
    assert!(quote_client(relay.clone(), h.chain.clone())
        .submit(&mut op, h.chain.as_ref())
        .is_err());
    drop(op);
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(sdk::field_word(h.note.nullifier().unwrap()));
    h.chain
        .height
        .store(200, std::sync::atomic::Ordering::SeqCst);
    let mut op = h.session.resume(&id, Some(&Backend)).unwrap();
    assert_eq!(
        quote_client(relay.clone(), h.chain.clone())
            .submit(&mut op, h.chain.as_ref())
            .unwrap()
            .id,
        "server-owned"
    );
    relay
        .lookup_mode
        .store(1, std::sync::atomic::Ordering::SeqCst);
    assert!(quote_client(relay.clone(), h.chain.clone())
        .submit(&mut op, h.chain.as_ref())
        .unwrap_err()
        .contains("offline"));
    relay
        .lookup_mode
        .store(2, std::sync::atomic::Ordering::SeqCst);
    assert!(quote_client(relay.clone(), h.chain.clone())
        .submit(&mut op, h.chain.as_ref())
        .unwrap_err()
        .contains("not found"));
    assert_eq!(relay.attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[test]
fn managed_note_and_credit_estimate_without_externalizing() {
    for credit in [false, true] {
        let h = synced();
        let caller = h.session.wallet.owner_address();
        let mut operation = if credit {
            let state = CreditDeliveryState {
                note: crate::credit::CreditState {
                    context: context(),
                    token_address: h.note.token_address,
                    spender_wallet_identity: sdk::address_word(wallet(2).owner_address()),
                    owner_wallet_identity: sdk::address_word(caller),
                    grant_id: 2,
                    nonce: U256::from(74),
                    expiry: 2100000000,
                    credit_shared_key: U256::from(75),
                    policy: Default::default(),
                    usage: Default::default(),
                    available_credit: U256::from(400),
                    unlimited: false,
                    payload: Vec::new(),
                },
                owner_receiving_keys: h.session.wallet.receiving_keys().clone(),
                spender_receiving_keys: wallet(2).receiving_keys().clone(),
            };
            h.session
                .prepare_create_credit_explicit(state, 2000000100, sdk::Fee::default())
                .unwrap()
        } else {
            h.session.prepare_transfer(transfer(&h)).unwrap()
        };
        let before = serde_json::to_value(h.session.snapshot().unwrap()).unwrap();
        h.store.forbidden.store(true, Ordering::SeqCst);
        h.chain.gas_forbidden.store(true, Ordering::SeqCst);
        let estimate = operation.estimate_gas().unwrap();
        h.store.forbidden.store(false, Ordering::SeqCst);
        h.chain.gas_forbidden.store(false, Ordering::SeqCst);
        assert_eq!(
            serde_json::to_value(&estimate).unwrap()["source"],
            "benchmark"
        );
        assert_eq!(
            before,
            serde_json::to_value(h.session.snapshot().unwrap()).unwrap()
        );
        assert_eq!(estimate, operation.estimate_gas().unwrap());
        assert!(!h.session.snapshot().unwrap().operations[operation.id()].externalized);
        if credit {
            let request = operation.export_wallet_request("gas-consent").unwrap();
            let response: WalletResponse = serde_json::from_value(
                crate::wallet::execute(&key(1), &request.as_value()).unwrap(),
            )
            .unwrap();
            operation = operation.with_wallet_response(&response).unwrap();
        }
        let operation = operation.prove(&Backend, false).unwrap();
        h.store.forbidden.store(true, Ordering::SeqCst);
        assert_eq!(estimate, operation.estimate_gas().unwrap());
        h.store.forbidden.store(false, Ordering::SeqCst);
        assert!(!h.session.snapshot().unwrap().operations[operation.id()].externalized);
    }
}

#[path = "source_reproof_tests.rs"]
mod source_reproof_tests;

#[test]
fn private_reverse_ranges_preserve_maximum_and_fill_actual_gaps() {
    let h = harness();
    h.session
        .refresh(RefreshOptions {
            from_block: 8,
            to_block: Some(10),
            page_size: 3,
            reset: false,
        })
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    let state = h.session.snapshot().unwrap();
    assert!(state.discovery_through.is_none());
    assert_eq!(state.discovery_ranges[0].from_block, 8);
    h.session
        .refresh(RefreshOptions {
            from_block: 0,
            to_block: Some(7),
            page_size: 8,
            reset: false,
        })
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.discovery_through.unwrap().number, 10);
    assert_eq!(state.observed_through.unwrap().number, 10);
}

#[test]
fn ambiguous_authentication_persists_unresolved_and_operational_failure_aborts() {
    struct Ambiguous;
    impl crate::delivery::DeliveryDecryptor for Ambiguous {
        fn decrypt_note(
            &self,
            _: &[u8],
            _: &crate::delivery::DeliveryContext,
            _: U256,
        ) -> Result<Option<Vec<u8>>> {
            panic!("outcome override must be used")
        }
        fn decrypt_credit(
            &self,
            _: &[u8],
            _: &crate::delivery::DeliveryContext,
            _: CreditRole,
            _: U256,
        ) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn decrypt_note_outcome(
            &self,
            _: &[u8],
            _: &crate::delivery::DeliveryContext,
            _: U256,
        ) -> Result<crate::delivery::DecryptionOutcome> {
            Ok(crate::delivery::DecryptionOutcome::AuthenticationFailed)
        }
    }
    let h = harness();
    h.session
        .refresh(RefreshOptions::from_block(0))
        .unwrap()
        .decrypt(&Ambiguous)
        .unwrap();
    assert_eq!(h.session.snapshot().unwrap().unresolved_deliveries.len(), 1);
    h.session
        .retry_unresolved(&AppDecryptor::default())
        .unwrap();
    assert!(h
        .session
        .snapshot()
        .unwrap()
        .unresolved_deliveries
        .is_empty());
    assert!(h
        .session
        .snapshot()
        .unwrap()
        .notes
        .contains_key(&h.commitment));
}

#[test]
fn priority_scan_commits_new_assets_before_descending_old_gaps_and_resumes() {
    let h = harness();
    let options = ScanOptions {
        page_size: 3,
        ..Default::default()
    };
    let cancel = crate::public_history::CancellationToken::default();
    let mut ranges = vec![];
    h.session
        .scan_with_progress(
            &AppDecryptor::default(),
            options.clone(),
            &cancel,
            |result| {
                ranges.push(result.block.number);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(ranges, vec![10, 7, 4, 1]);
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.discovery_through.unwrap().number, 10);
    assert!(state.notes.contains_key(&h.commitment));
    let mut called = false;
    h.session
        .scan_with_progress(&AppDecryptor::default(), options, &cancel, |_| {
            called = true;
            Ok(())
        })
        .unwrap();
    assert!(!called);
}

#[test]
fn shared_public_history_second_account_reuses_receipts_and_private_coverage_is_independent() {
    use crate::public_history::*;
    let h = harness();
    let history = Arc::new(
        PublicHistory::new(
            Arc::new(
                PublicHistoryStore::new(
                    Arc::new(MemoryAtomicRecords::default()),
                    Retention::default(),
                )
                .unwrap(),
            ),
            PublicHistoryScope {
                chain_id: context().chain_id,
                protocol_address: sdk::word_address(context().protocol_address).unwrap(),
                runtime_code_hash: B256::with_last_byte(42),
                deployment_block: 0,
            },
            h.source.clone(),
        )
        .unwrap(),
    );
    let a = h
        .session
        .clone()
        .with_public_history(history.clone())
        .unwrap();
    a.scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert_eq!(h.source.receipt_reads.load(Ordering::SeqCst), 1);
    let updates = h.source.discovery_reads.load(Ordering::SeqCst);
    let b = WalletSession::connect_with_public_history(
        Invisi::new(h.chain.clone()),
        wallet(2),
        Arc::new(MemoryWalletStore::default()),
        h.source.clone(),
        "b",
        history,
    )
    .unwrap();
    assert!(b.snapshot().unwrap().discovery_ranges.is_empty());
    b.scan(
        &AppDecryptor {
            nonrecipient: true,
            ..Default::default()
        },
        ScanOptions::default(),
    )
    .unwrap();
    assert_eq!(h.source.receipt_reads.load(Ordering::SeqCst), 1);
    assert_eq!(h.source.discovery_reads.load(Ordering::SeqCst), updates);
    assert!(b.snapshot().unwrap().notes.is_empty());
    assert_eq!(b.scan_status().unwrap().fully_scanned_height, Some(10));
    assert!(a.snapshot().unwrap().notes.contains_key(&h.commitment));
}
#[test]
fn native_detection_receives_complete_context_and_false_skips_decrypt() {
    struct Detect;
    impl crate::delivery::DeliveryDecryptor for Detect {
        fn decrypt_note(
            &self,
            _: &[u8],
            _: &crate::delivery::DeliveryContext,
            _: U256,
        ) -> Result<Option<Vec<u8>>> {
            panic!("false detection must skip decrypt")
        }
        fn decrypt_credit(
            &self,
            _: &[u8],
            _: &crate::delivery::DeliveryContext,
            _: CreditRole,
            _: U256,
        ) -> Result<Option<Vec<u8>>> {
            panic!("no Credit candidate")
        }
        fn detect(&self, c: &[crate::delivery::DetectionCandidate]) -> Result<Vec<bool>> {
            assert_eq!(c.len(), 1);
            assert_eq!(c[0].clue.len(), 68);
            assert_eq!(c[0].context.context, context());
            assert_eq!(c[0].context.token_address, U256::from(22136));
            assert_ne!(c[0].context.output_commitment, U256::ZERO);
            assert_eq!(c[0].owner, sdk::address_word(wallet(1).owner_address()));
            assert_eq!(c[0].role, crate::delivery::DeliveryRole::Funds);
            Ok(vec![false])
        }
    }
    let h = harness();
    h.session.scan(&Detect, ScanOptions::default()).unwrap();
    assert!(h.session.snapshot().unwrap().notes.is_empty());
    assert_eq!(
        h.session
            .snapshot()
            .unwrap()
            .discovery_through
            .unwrap()
            .number,
        10
    );
}
#[test]
fn cancelled_priority_scan_resumes_only_actual_gaps() {
    let h = harness();
    let token = crate::public_history::CancellationToken::default();
    let result = h.session.scan_with_progress(
        &AppDecryptor::default(),
        ScanOptions {
            page_size: 3,
            ..Default::default()
        },
        &token,
        |_| {
            token.cancel();
            Ok(())
        },
    );
    assert!(result.is_err());
    assert_eq!(
        h.session.snapshot().unwrap().discovery_ranges[0].from_block,
        8
    );
    assert!(h
        .session
        .snapshot()
        .unwrap()
        .notes
        .contains_key(&h.commitment));
    let mut ranges = vec![];
    h.session
        .scan_with_progress(
            &AppDecryptor::default(),
            ScanOptions {
                page_size: 3,
                ..Default::default()
            },
            &crate::public_history::CancellationToken::default(),
            |r| {
                ranges.push(r.block.number);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(ranges, vec![7, 4, 1]);
}

#[test]
fn reverse_discovery_replays_credit_successor_after_late_parent() {
    for same_wallet in [false, true] {
        reverse_credit_discovery_case(same_wallet, false);
    }
}
fn reverse_credit_discovery_case(same_wallet: bool, benchmark: bool) {
    reverse_credit_discovery_fixture(same_wallet, benchmark, false);
}
fn reverse_credit_discovery_fixture(same_wallet: bool, benchmark: bool, compact: bool) {
    use crate::credit::{CreditPolicy, CreditState, CreditUsage};
    let h = harness();
    if benchmark {
        h.source.indexed_height.store(127, Ordering::SeqCst);
        h.chain.height.store(127, Ordering::SeqCst);
    }
    let alice = wallet(1);
    let bob = wallet(if same_wallet { 1 } else { 2 });
    let state = CreditDeliveryState {
        note: CreditState {
            context: context(),
            token_address: h.note.token_address,
            spender_wallet_identity: sdk::address_word(bob.owner_address()),
            owner_wallet_identity: sdk::address_word(alice.owner_address()),
            grant_id: 1,
            nonce: U256::from(74),
            expiry: 2_100_000_000,
            credit_shared_key: U256::from(75),
            policy: CreditPolicy::default(),
            usage: CreditUsage::default(),
            available_credit: U256::from(400),
            unlimited: false,
            payload: Vec::new(),
        },
        owner_receiving_keys: alice.receiving_keys().clone(),
        spender_receiving_keys: bob.receiving_keys().clone(),
    };
    let delivery_for = |state: &CreditDeliveryState, role: CreditRole| {
        let keys = if role == CreditRole::Owner {
            &state.owner_receiving_keys
        } else {
            &state.spender_receiving_keys
        };
        let context = crate::delivery::DeliveryContext {
            context: context(),
            token_address: state.note.token_address,
            output_commitment: state.note.commitment().unwrap(),
        };
        abi::Delivery {
            ciphertext: crate::delivery::encrypt_credit(
                &keys.viewing_public_key,
                state,
                &context,
                role,
            )
            .unwrap()
            .into(),
            clue: crate::fmd::create_clue(&keys.clue_key).unwrap().into(),
        }
    };
    let commitment = sdk::field_word(state.note.commitment().unwrap());
    let path = [U256::ZERO; 16];
    let root = sdk::merkle_root(U256::from_be_slice(commitment.as_slice()), 0, &path).unwrap();
    h.chain.roots.lock().unwrap().insert(sdk::field_word(root));
    h.source
        .proofs
        .lock()
        .unwrap()
        .insert(commitment, (2, 0, path, root));
    let created = P::CreditCreated {
        token: sdk::word_address(h.note.token_address).unwrap(),
        owner: alice.owner_address(),
        outputTreeId: U256::from(2),
        grantId: 1,
        creditCommitment: commitment,
        leafIndex: 0,
        deliveries: vec![
            delivery_for(&state, CreditRole::Owner),
            delivery_for(&state, CreditRole::Spender),
        ],
        deadline: U256::from(2_000_000_100u64),
        feeRecipient: Address::ZERO,
        feeAmount: U256::ZERO,
    };
    let insertion = P::CommitmentsInserted {
        treeId: U256::from(2),
        startLeafIndex: 0,
        commitments: vec![commitment],
    };
    h.source.receipt.lock().unwrap().logs = vec![log(&insertion, 0), log(&created, 1)];
    let mut parent_receipt = h.source.receipt.lock().unwrap().clone();
    parent_receipt.block = block(4);
    h.source.extra_receipts.lock().unwrap().push(parent_receipt);
    let parent_ciphers = created
        .deliveries
        .iter()
        .map(|d| d.ciphertext.to_vec())
        .collect::<Vec<_>>();
    let transition =
        crate::credit::derive_credit_state(&state.note, U256::from(30), block(10).timestamp)
            .unwrap();
    let successor = CreditDeliveryState {
        note: transition.state.clone(),
        owner_receiving_keys: state.owner_receiving_keys.clone(),
        spender_receiving_keys: state.spender_receiving_keys.clone(),
    };
    let output = sdk::NoteOutput::for_recipient(
        context(),
        sdk::word_address(h.note.token_address).unwrap(),
        &bob,
        U256::from(30),
        Vec::new(),
    )
    .unwrap();
    let credit_commitment = sdk::field_word(transition.state_commitment);
    let note_commitment = output.commitment();
    let mut credit_path = [U256::ZERO; 16];
    credit_path[0] = U256::from_be_slice(note_commitment.as_slice());
    let mut note_path = [U256::ZERO; 16];
    note_path[0] = U256::from_be_slice(credit_commitment.as_slice());
    let next_root = sdk::merkle_root(transition.state_commitment, 0, &credit_path).unwrap();
    assert_eq!(
        sdk::merkle_root(
            U256::from_be_slice(note_commitment.as_slice()),
            1,
            &note_path
        )
        .unwrap(),
        next_root
    );
    h.chain
        .roots
        .lock()
        .unwrap()
        .insert(sdk::field_word(next_root));
    h.source
        .proofs
        .lock()
        .unwrap()
        .insert(credit_commitment, (3, 0, credit_path, next_root));
    h.source
        .proofs
        .lock()
        .unwrap()
        .insert(note_commitment, (3, 1, note_path, next_root));
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(sdk::field_word(transition.nullifier));
    let params = abi::CreditDrawParams {
        token: sdk::word_address(h.note.token_address).unwrap(),
        sources: vec![abi::InputSource {
            treeId: U256::from(2),
            merkleRoot: sdk::field_word(root),
        }],
        payers: vec![abi::CreditPayer {
            payer: alice.owner_address(),
            amount: U256::from(30),
        }],
        grantRefs: vec![abi::CreditGrantRef {
            payerIndex: U256::ZERO,
            grantId: 1,
        }],
        nullifiers: vec![sdk::field_word(transition.nullifier)],
        creditCommitments: vec![credit_commitment],
        recoveryAmounts: vec![sdk::field_word(transition.recovery_amount)],
        noteCommitment: note_commitment,
        totalAmount: U256::from(30),
        deadline: U256::from(2_000_000_100u64),
        feeRecipient: Address::ZERO,
        feeAmount: U256::ZERO,
    };
    let draw = P::CreditDraw {
        token: params.token,
        outputTreeId: U256::from(3),
        noteCommitment: params.noteCommitment,
        noteLeafIndex: 1,
        totalAmount: params.totalAmount,
        deadline: params.deadline,
        feeRecipient: params.feeRecipient,
        feeAmount: params.feeAmount,
        delivery: output.delivery().clone(),
    };
    let transition_event = P::CreditStateTransition {
        outputTreeId: U256::from(3),
        noteCommitment: params.noteCommitment,
        state: abi::CreditDrawState {
            sources: params.sources,
            payers: params.payers,
            grantRefs: params.grantRefs,
            nullifiers: params.nullifiers,
            creditCommitments: params.creditCommitments,
            recoveryAmounts: params.recoveryAmounts,
        },
        creditLeafIndices: vec![0],
        creditDeliveries: vec![
            delivery_for(&successor, CreditRole::Owner),
            delivery_for(&successor, CreditRole::Spender),
        ],
    };
    let insertion = P::CommitmentsInserted {
        treeId: U256::from(3),
        startLeafIndex: 0,
        commitments: vec![credit_commitment, note_commitment],
    };
    {
        let mut receipt = h.source.receipt.lock().unwrap();
        receipt.transaction_hash = B256::with_last_byte(8);
        receipt.logs = vec![log(&insertion, 2), log(&transition_event, 3), log(&draw, 4)];
    }
    struct ParentOnly(Vec<Vec<u8>>);
    impl crate::delivery::DeliveryDecryptor for ParentOnly {
        fn decrypt_note(
            &self,
            _: &[u8],
            _: &crate::delivery::DeliveryContext,
            _: U256,
        ) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn decrypt_credit(
            &self,
            e: &[u8],
            c: &crate::delivery::DeliveryContext,
            r: CreditRole,
            o: U256,
        ) -> Result<Option<Vec<u8>>> {
            if self.0.iter().any(|cipher| e == cipher) {
                AppDecryptor::default().decrypt_credit(e, c, r, o)
            } else {
                Ok(None)
            }
        }
    }
    let decryptor = ParentOnly(parent_ciphers);
    if compact {
        return compact::check_credit_replay(&h, &decryptor, commitment, credit_commitment);
    }
    if !benchmark {
        let unmatched = WalletSession::connect(
            Invisi::new(h.chain.clone()),
            h.session.wallet.clone(),
            h.store.clone(),
            h.source.clone(),
            "unmatched",
        )
        .unwrap();
        unmatched
            .scan(
                &AppDecryptor {
                    nonrecipient: true,
                    ..Default::default()
                },
                ScanOptions {
                    page_size: 3,
                    ..Default::default()
                },
            )
            .unwrap();
        let state = unmatched.snapshot().unwrap();
        assert!(state.credits.is_empty());
        assert!(state.credit_replay_from.is_none());
        assert_eq!(
            state.credit_replay_revision, 0,
            "nonrecipient Credit events cannot schedule replay"
        );
    }
    let result = h
        .session
        .scan_with_progress(
            &decryptor,
            ScanOptions {
                page_size: 3,
                ..Default::default()
            },
            &crate::public_history::CancellationToken::default(),
            |_| {
                if benchmark {
                    return Ok(());
                }
                if let Some(from) = h.session.snapshot()?.credit_replay_from {
                    assert_eq!(
                        from, 4,
                        "replay starts at actual newly owned parent, not page boundary"
                    );
                }
                Ok(())
            },
        )
        .unwrap();
    let after = h.session.snapshot().unwrap();
    assert!(after
        .credits
        .contains_key(&credit_key(commitment, CreditRole::Owner)));
    assert!(after
        .credits
        .contains_key(&credit_key(credit_commitment, CreditRole::Owner)));
    if same_wallet {
        assert!(after
            .credits
            .contains_key(&credit_key(credit_commitment, CreditRole::Spender)));
    }
    assert!(result.credits >= 2);
    assert!(after.credits[&credit_key(commitment, CreditRole::Owner)].consumed);
    assert!(!after.credits[&credit_key(credit_commitment, CreditRole::Owner)].consumed);
    assert!(after.credit_replay_from.is_none());
    if benchmark {
        // Re-present a formerly unresolved delivery after its state is already
        // authenticated (for example another restore path supplied the opening).
        let receipt = h.source.extra_receipts.lock().unwrap()[0].clone();
        let candidate = format!("{}:2:0:Owner", receipt.transaction_hash);
        let mut state = h.session.snapshot().unwrap();
        state.unresolved_deliveries.insert(
            candidate.clone(),
            UnresolvedDelivery {
                receipt,
                key: candidate,
            },
        );
        h.session.commit(state).unwrap();
        let before = h.session.snapshot().unwrap();
        let headers = h.source.block_reads.load(Ordering::SeqCst);
        let indexed = h.source.indexed_reads.load(Ordering::SeqCst);
        let discovery = h.source.discovery_reads.load(Ordering::SeqCst);
        let start = std::time::Instant::now();
        h.session.retry_unresolved(&decryptor).unwrap();
        h.session
            .replay_credits(
                &decryptor,
                127,
                3,
                &crate::public_history::CancellationToken::default(),
            )
            .unwrap();
        let state = h.session.snapshot().unwrap();
        assert!(state.credit_replay_from.is_none());
        assert!(state.unresolved_deliveries.is_empty());
        assert!(state.credits[&credit_key(commitment, CreditRole::Owner)].consumed);
        assert!(!state.credits[&credit_key(credit_commitment, CreditRole::Owner)].consumed);
        println!("credit_replay duplicate_owned elapsed_us={} indexed_reads={} block_reads={} discovery_pages={} private_commits={}", start.elapsed().as_micros(),h.source.indexed_reads.load(Ordering::SeqCst)-indexed,h.source.block_reads.load(Ordering::SeqCst)-headers,h.source.discovery_reads.load(Ordering::SeqCst)-discovery,state.revision-before.revision);
        return;
    }
    h.chain.revoked.store(true, Ordering::SeqCst);
    h.session.scan(&decryptor, ScanOptions::default()).unwrap();
    assert!(h
        .session
        .snapshot()
        .unwrap()
        .credits
        .values()
        .all(|c| c.revoked));
    // Re-importing an already authenticated owned delivery must not force old
    // discovery coverage to be replayed again.
    let mut again = h.session.snapshot().unwrap();
    again.discovery_ranges.clear();
    again.discovery_through = None;
    h.session.commit(again).unwrap();
    h.session
        .scan_with_progress(
            &decryptor,
            ScanOptions {
                from_block: Some(4),
                to_block: Some(4),
                page_size: 1,
                ..Default::default()
            },
            &crate::public_history::CancellationToken::default(),
            |_| {
                assert!(
                    h.session.snapshot()?.credit_replay_from.is_none(),
                    "existing delivery scheduled replay"
                );
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn history_generation_change_invalidates_before_status_or_funds_can_reuse_inventory() {
    use crate::public_history::*;
    let h = synced();
    let history = Arc::new(
        PublicHistory::new(
            Arc::new(
                PublicHistoryStore::new(
                    Arc::new(MemoryAtomicRecords::default()),
                    Retention::default(),
                )
                .unwrap(),
            ),
            PublicHistoryScope {
                chain_id: context().chain_id,
                protocol_address: sdk::word_address(context().protocol_address).unwrap(),
                runtime_code_hash: B256::with_last_byte(42),
                deployment_block: 0,
            },
            h.source.clone(),
        )
        .unwrap(),
    );
    let session = h
        .session
        .clone()
        .with_public_history(history.clone())
        .unwrap();
    history.store.rewind(&history.scope, None).unwrap();
    assert!(session.scan_status().unwrap().invalidated);
    assert!(
        !session
            .funds_status(sdk::word_address(h.note.token_address).unwrap())
            .unwrap()
            .are_funds_spendable
    );
    assert!(session
        .scan(&AppDecryptor::default(), ScanOptions::default())
        .is_err());
}
#[test]
fn paginated_history_includes_active_records_and_rejects_revision_changes() {
    let h = synced();
    let page = h.session.record_page(None, 1).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert!(matches!(page.entries[0].record, WalletRecord::Note(_)));
    let mut state = h.session.snapshot().unwrap();
    state.recovery_boundary = Some(10);
    h.session.commit(state).unwrap();
    if let Some(cursor) = page.next_cursor {
        assert!(h.session.record_page(Some(&cursor), 1).is_err())
    }
}
#[test]
fn archived_externalized_journal_restores_its_input_lock_before_rebuild() {
    let h = synced();
    let operation = tracked_sweep(&h);
    let id = operation.id().to_owned();
    let mut state = h.session.snapshot().unwrap();
    let op = state.operations.get_mut(&id).unwrap();
    op.status = OperationStatus::Confirmed;
    op.resolved_at = Some(block(10));
    let note = state.notes.get_mut(&h.commitment).unwrap();
    note.block = block(4);
    note.spent = true;
    note.reserved_by = None;
    let records = Arc::new(MemoryAtomicRecords::default());
    let store = Arc::new(RecordWalletStore::with_recent_records(records, [8; 32], 0).unwrap());
    state.revision = 0;
    store
        .compare_and_swap(&h.session.scope.key(), 0, state)
        .unwrap();
    let session = WalletSession::connect(
        Invisi::new(h.chain.clone()),
        wallet(1),
        store.clone(),
        h.source.clone(),
        "test",
    )
    .unwrap();
    assert!(session.snapshot().unwrap().operations.is_empty());
    assert!(session.snapshot().unwrap().notes.is_empty());
    session.invalidate_reorg_from(8).unwrap();
    let state = session.snapshot().unwrap();
    assert!(state.invalidated);
    assert_eq!(state.operations[&id].status, OperationStatus::Reorged);
    assert_eq!(
        state.notes[&h.commitment].reserved_by.as_deref(),
        Some(id.as_str())
    );
    assert!(session.prepare_transfer(transfer(&h)).is_err());
    let mut options = RefreshOptions::from_block(0);
    options.reset = true;
    session
        .refresh(options)
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    let after = session.snapshot().unwrap();
    assert_eq!(
        after.notes[&h.commitment].reserved_by.as_deref(),
        Some(id.as_str())
    );
}
#[test]
fn replaying_earlier_snapshot_cannot_clear_later_credit_obligation() {
    let h = synced();
    h.source.indexed_height.store(16, Ordering::SeqCst);
    h.chain.height.store(16, Ordering::SeqCst);
    let mut state = h.session.snapshot().unwrap();
    state.credit_replay_from = Some(0);
    state.credit_replay_target = Some(16);
    state.credit_replay_revision = 1;
    h.session.commit(state).unwrap();
    h.session
        .replay_credits(
            &AppDecryptor::default(),
            14,
            7,
            &crate::public_history::CancellationToken::default(),
        )
        .unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.credit_replay_target, Some(16));
    assert_eq!(state.credit_replay_from, Some(0));
    assert_eq!(state.credit_replay_through, Some(14));
    h.session
        .replay_credits(
            &AppDecryptor::default(),
            16,
            7,
            &crate::public_history::CancellationToken::default(),
        )
        .unwrap();
    assert!(h.session.snapshot().unwrap().credit_replay_from.is_none());
}
#[test]
fn empty_pages_do_not_decrypt_and_refresh_known_funds_at_primary_head_despite_indexer_lag() {
    struct Empty;
    impl crate::delivery::DeliveryDecryptor for Empty {
        fn detect(&self, _: &[crate::delivery::DetectionCandidate]) -> Result<Vec<bool>> {
            panic!("empty batch must not invoke detect")
        }
        fn decrypt_note(
            &self,
            _: &[u8],
            _: &crate::delivery::DeliveryContext,
            _: U256,
        ) -> Result<Option<Vec<u8>>> {
            panic!("empty batch must not decrypt")
        }
        fn decrypt_credit(
            &self,
            _: &[u8],
            _: &crate::delivery::DeliveryContext,
            _: CreditRole,
            _: U256,
        ) -> Result<Option<Vec<u8>>> {
            panic!("empty batch must not decrypt")
        }
    }
    let h = synced();
    h.chain.height.store(16, Ordering::SeqCst);
    let nullifier = h.session.snapshot().unwrap().notes[&h.commitment].nullifier;
    h.chain.spent.lock().unwrap().insert(nullifier);
    h.session
        .scan(
            &Empty,
            ScanOptions {
                to_block: Some(7),
                ..Default::default()
            },
        )
        .unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.observed_through.unwrap().number, 16);
    assert!(state.notes[&h.commitment].spent);
    assert!(
        !h.session
            .funds_status(sdk::word_address(h.note.token_address).unwrap())
            .unwrap()
            .are_funds_spendable
    );
}
#[test]
fn cancelled_shared_download_does_not_cancel_another_subscriber_or_duplicate_receipts() {
    use crate::public_history::*;
    struct Slow {
        source: Arc<Source>,
        started: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        resume: Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl SessionSource for Slow {
        fn context(&self) -> ProtocolContext {
            self.source.context()
        }
        fn deployment_start(&self) -> u64 {
            0
        }
        fn indexed_head(&self) -> Result<CanonicalBlock> {
            self.source.indexed_head()
        }
        fn block(&self, n: u64) -> Result<CanonicalBlock> {
            self.source.block(n)
        }
        fn discover(&self, f: u64, t: u64) -> Result<Vec<B256>> {
            self.source.discover(f, t)
        }
        fn receipt(&self, h: B256) -> Result<Option<CanonicalReceipt>> {
            if let Some(s) = self.started.lock().unwrap().take() {
                s.send(()).unwrap();
                self.resume.lock().unwrap().recv().unwrap();
            }
            self.source.receipt(h)
        }
        fn transaction(&self, h: B256) -> Result<Option<CanonicalTransaction>> {
            self.source.transaction(h)
        }
        fn known_root(&self, tree: u64, root: B256, block: &CanonicalBlock) -> Result<bool> {
            self.source.known_root(tree, root, block)
        }
        fn membership(&self, i: &MembershipInput, b: &CanonicalBlock) -> Result<Membership> {
            self.source.membership(i, b)
        }
    }
    let h = harness();
    let (tx, rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let source = Arc::new(Slow {
        source: h.source.clone(),
        started: Mutex::new(Some(tx)),
        resume: Mutex::new(resume_rx),
    });
    let history = Arc::new(
        PublicHistory::new(
            Arc::new(
                PublicHistoryStore::new(
                    Arc::new(MemoryAtomicRecords::default()),
                    Retention::default(),
                )
                .unwrap(),
            ),
            PublicHistoryScope {
                chain_id: context().chain_id,
                protocol_address: sdk::word_address(context().protocol_address).unwrap(),
                runtime_code_hash: B256::with_last_byte(42),
                deployment_block: 0,
            },
            source,
        )
        .unwrap(),
    );
    let token = CancellationToken::default();
    let worker = {
        let history = history.clone();
        let token = token.clone();
        std::thread::spawn(move || history.acquire(0, 10, &token))
    };
    rx.recv().unwrap();
    token.cancel();
    let other = {
        let history = history.clone();
        std::thread::spawn(move || history.acquire(0, 10, &CancellationToken::default()))
    };
    resume_tx.send(()).unwrap();
    assert!(worker.join().unwrap().is_err());
    assert_eq!(other.join().unwrap().unwrap().0.receipts.len(), 1);
    assert_eq!(h.source.receipt_reads.load(Ordering::SeqCst), 1);
}
#[test]
fn offline_account_recovers_from_retained_public_proofs_without_rpc_or_spendable_claim() {
    use crate::public_history::*;
    let h = harness();
    let store = Arc::new(
        PublicHistoryStore::new(
            Arc::new(MemoryAtomicRecords::default()),
            Retention::default(),
        )
        .unwrap(),
    );
    let history = Arc::new(
        PublicHistory::new(
            store,
            PublicHistoryScope {
                chain_id: context().chain_id,
                protocol_address: sdk::word_address(context().protocol_address).unwrap(),
                runtime_code_hash: B256::with_last_byte(42),
                deployment_block: 0,
            },
            h.source.clone(),
        )
        .unwrap(),
    );
    history
        .sync(PublicSyncOptions::default(), &CancellationToken::default())
        .unwrap();
    let session = h.session.clone().with_public_history(history).unwrap();
    h.chain.reorg.store(true, Ordering::SeqCst);
    session
        .scan(
            &AppDecryptor::default(),
            ScanOptions {
                offline: true,
                ..Default::default()
            },
        )
        .unwrap();
    let state = session.snapshot().unwrap();
    assert!(state.notes.contains_key(&h.commitment));
    assert!(state.observed_through.is_none());
    assert_eq!(state.discovery_through.unwrap().number, 10);
    assert!(session
        .balance(sdk::word_address(h.note.token_address).unwrap())
        .unwrap()
        .available
        .is_none());
    assert!(
        !session
            .funds_status(sdk::word_address(h.note.token_address).unwrap())
            .unwrap()
            .are_funds_spendable
    );
}
#[test]
fn empty_scan_reconciles_reverted_inflight_at_primary_head_ahead_of_indexer() {
    let h = synced();
    let operation = tracked_sweep(&h);
    let id = operation.id().to_owned();
    h.chain.height.store(16, Ordering::SeqCst);
    {
        let mut r = h.source.receipt.lock().unwrap();
        r.transaction_hash = B256::with_last_byte(8);
        r.block = block(16);
        r.success = false;
        r.logs.clear();
    }
    h.source.transaction.lock().unwrap().as_mut().unwrap().block = Some(block(16));
    h.session
        .scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.operations[&id].status, OperationStatus::Reverted);
    assert!(state.notes[&h.commitment].reserved_by.is_none());
    assert_eq!(state.observed_through.unwrap().number, 16);
}
#[test]
fn reorg_reset_discards_orphan_unresolved_deliveries_when_new_chain_has_no_output() {
    let h = harness();
    let mut state = h.session.snapshot().unwrap();
    state.unresolved_deliveries.insert(
        "orphan".into(),
        UnresolvedDelivery {
            receipt: h.source.receipt.lock().unwrap().clone(),
            key: "orphan".into(),
        },
    );
    h.session.commit(state).unwrap();
    h.session.invalidate_reorg_from(8).unwrap();
    h.source.receipt.lock().unwrap().logs.clear();
    let mut options = RefreshOptions::from_block(0);
    options.reset = true;
    h.session
        .refresh(options)
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    assert!(h
        .session
        .snapshot()
        .unwrap()
        .unresolved_deliveries
        .is_empty());
    assert_eq!(
        h.session.snapshot().unwrap().unresolved_delivery_count,
        Some(0)
    );
}

#[test]
fn complete_same_height_fork_invalidates_before_empty_scan_and_sync_can_reuse_old_assets() {
    use crate::public_history::*;
    let h = harness();
    let scope = PublicHistoryScope {
        chain_id: context().chain_id,
        protocol_address: sdk::word_address(context().protocol_address).unwrap(),
        runtime_code_hash: B256::with_last_byte(42),
        deployment_block: 0,
    };
    let history = Arc::new(
        PublicHistory::new(
            Arc::new(
                PublicHistoryStore::new(
                    Arc::new(MemoryAtomicRecords::default()),
                    Retention::default(),
                )
                .unwrap(),
            ),
            scope,
            h.source.clone(),
        )
        .unwrap(),
    );
    let session = h
        .session
        .clone()
        .with_public_history(history.clone())
        .unwrap();
    session
        .scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert!(
        session
            .funds_status(sdk::word_address(h.note.token_address).unwrap())
            .unwrap()
            .are_funds_spendable
    );
    h.source.fork.store(true, Ordering::SeqCst);
    assert!(session
        .scan(&AppDecryptor::default(), ScanOptions::default())
        .is_err());
    assert_eq!(history.snapshot().unwrap().generation, 2);
    assert!(session.snapshot().unwrap().invalidated);
    assert!(
        !session
            .funds_status(sdk::word_address(h.note.token_address).unwrap())
            .unwrap()
            .are_funds_spendable
    );
}
#[test]
fn runtime_code_hash_is_bound_when_source_exposes_it() {
    use crate::public_history::*;
    let h = harness();
    let scope = PublicHistoryScope {
        chain_id: context().chain_id,
        protocol_address: sdk::word_address(context().protocol_address).unwrap(),
        runtime_code_hash: B256::with_last_byte(42),
        deployment_block: 0,
    };
    let store = Arc::new(
        PublicHistoryStore::new(
            Arc::new(MemoryAtomicRecords::default()),
            Retention::default(),
        )
        .unwrap(),
    );
    let history =
        Arc::new(PublicHistory::new(store.clone(), scope.clone(), h.source.clone()).unwrap());
    *h.source.runtime_hash.lock().unwrap() = Some(B256::with_last_byte(43));
    assert!(PublicHistory::new(store, scope, h.source.clone()).is_err());
    assert!(h.session.with_public_history(history).is_err());
}
#[cfg(feature = "sqlite")]
#[test]
fn sqlite_public_cache_reopen_reuses_receipts_across_accounts() {
    use crate::public_history::*;
    let h = harness();
    let path = std::env::temp_dir().join(format!(
        "invisi-public-history-{}.sqlite",
        uuid::Uuid::new_v4()
    ));
    let scope = PublicHistoryScope {
        chain_id: context().chain_id,
        protocol_address: sdk::word_address(context().protocol_address).unwrap(),
        runtime_code_hash: B256::with_last_byte(42),
        deployment_block: 0,
    };
    {
        let history = Arc::new(
            PublicHistory::new(
                Arc::new(
                    PublicHistoryStore::new(
                        Arc::new(sqlite::SQLiteRecords::open_public(&path).unwrap()),
                        Retention::default(),
                    )
                    .unwrap(),
                ),
                scope.clone(),
                h.source.clone(),
            )
            .unwrap(),
        );
        let a = h.session.clone().with_public_history(history).unwrap();
        a.scan(&AppDecryptor::default(), ScanOptions::default())
            .unwrap();
    }
    let reads = h.source.receipt_reads.load(Ordering::SeqCst);
    {
        let history = Arc::new(
            PublicHistory::new(
                Arc::new(
                    PublicHistoryStore::new(
                        Arc::new(sqlite::SQLiteRecords::open_public(&path).unwrap()),
                        Retention::default(),
                    )
                    .unwrap(),
                ),
                scope,
                h.source.clone(),
            )
            .unwrap(),
        );
        let b = WalletSession::connect(
            Invisi::new(h.chain.clone()),
            wallet(2),
            Arc::new(MemoryWalletStore::default()),
            h.source.clone(),
            "persisted-b",
        )
        .unwrap()
        .with_public_history(history)
        .unwrap();
        b.scan(
            &AppDecryptor {
                nonrecipient: true,
                ..Default::default()
            },
            ScanOptions::default(),
        )
        .unwrap();
        assert_eq!(h.source.receipt_reads.load(Ordering::SeqCst), reads);
        assert_eq!(b.scan_status().unwrap().fully_scanned_height, Some(10));
    }
    let _ = std::fs::remove_file(path);
}
#[test]
fn public_sync_validates_canonical_coverage_even_when_fully_downloaded() {
    use crate::public_history::*;
    let h = harness();
    let history = PublicHistory::new(
        Arc::new(
            PublicHistoryStore::new(
                Arc::new(MemoryAtomicRecords::default()),
                Retention::default(),
            )
            .unwrap(),
        ),
        PublicHistoryScope {
            chain_id: context().chain_id,
            protocol_address: sdk::word_address(context().protocol_address).unwrap(),
            runtime_code_hash: B256::with_last_byte(42),
            deployment_block: 0,
        },
        h.source.clone(),
    )
    .unwrap();
    history
        .sync(PublicSyncOptions::default(), &CancellationToken::default())
        .unwrap();
    assert_eq!(h.source.membership_batches.load(Ordering::SeqCst), 1);
    h.source.fork.store(true, Ordering::SeqCst);
    assert!(history
        .sync(PublicSyncOptions::default(), &CancellationToken::default())
        .is_err());
    assert_eq!(history.snapshot().unwrap().generation, 2);
    assert!(history.snapshot().unwrap().coverage.is_empty());
}

#[test]
fn public_sync_rejects_a_bad_second_membership_without_committing_the_page() {
    use crate::public_history::*;
    let h = harness();
    let wallet = wallet(1);
    let owner = wallet.owner_address();
    let keys = wallet.receiving_keys();
    let first = h.note.clone();
    let mut second = first.clone();
    second.nonce += U256::from(1);
    let notes = [first, second];
    let leaves = notes.each_ref().map(|note| note.commitment().unwrap());
    let commitments = leaves.map(sdk::field_word);
    let deliveries = notes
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
    h.source.receipt.lock().unwrap().logs = shield_receipt_logs(
        notes[0].token_address,
        owner,
        notes[0].amount + notes[1].amount,
        U256::from(2_000_000_100u64),
        deliveries,
        P::CommitmentsInserted {
            treeId: U256::from(1),
            startLeafIndex: 0,
            commitments: commitments.to_vec(),
        },
    );

    let mut first_path = [U256::ZERO; 16];
    first_path[0] = leaves[1];
    let root = sdk::merkle_root(leaves[0], 0, &first_path).unwrap();
    h.chain.roots.lock().unwrap().insert(sdk::field_word(root));
    *h.source.proofs.lock().unwrap() = BTreeMap::from([
        (commitments[0], (1, 0, first_path, root)),
        (commitments[1], (1, 1, [U256::ZERO; 16], root)),
    ]);

    let history = PublicHistory::new(
        Arc::new(
            PublicHistoryStore::new(
                Arc::new(MemoryAtomicRecords::default()),
                Retention::default(),
            )
            .unwrap(),
        ),
        PublicHistoryScope {
            chain_id: context().chain_id,
            protocol_address: sdk::word_address(context().protocol_address).unwrap(),
            runtime_code_hash: B256::with_last_byte(42),
            deployment_block: 0,
        },
        h.source.clone(),
    )
    .unwrap();
    let cancel = CancellationToken::default();
    assert!(history
        .acquire(10, 10, &cancel)
        .unwrap_err()
        .contains("public membership proof mismatch"));
    let state = history.snapshot().unwrap();
    assert!(state.pages.is_empty() && state.coverage.is_empty());
    assert_eq!(h.source.membership_batches.load(Ordering::SeqCst), 1);
    assert_eq!(h.source.membership_reads.load(Ordering::SeqCst), 2);

    h.source
        .proofs
        .lock()
        .unwrap()
        .get_mut(&commitments[1])
        .unwrap()
        .2[0] = leaves[0];
    let (page, _) = history.acquire(10, 10, &cancel).unwrap();
    assert_eq!(
        page.memberships
            .iter()
            .map(|proof| proof.commitment)
            .collect::<Vec<_>>(),
        commitments
    );
    assert_eq!(h.source.membership_batches.load(Ordering::SeqCst), 2);
}

#[test]
fn public_cache_rejects_self_consistent_merkle_path_with_unknown_canonical_root() {
    use crate::public_history::*;
    let h = harness();
    h.chain.roots.lock().unwrap().clear();
    let history = PublicHistory::new(
        Arc::new(
            PublicHistoryStore::new(
                Arc::new(MemoryAtomicRecords::default()),
                Retention::default(),
            )
            .unwrap(),
        ),
        PublicHistoryScope {
            chain_id: context().chain_id,
            protocol_address: sdk::word_address(context().protocol_address).unwrap(),
            runtime_code_hash: B256::with_last_byte(42),
            deployment_block: 0,
        },
        h.source.clone(),
    )
    .unwrap();
    assert!(history
        .sync(PublicSyncOptions::default(), &CancellationToken::default())
        .unwrap_err()
        .contains("not canonical"));
    assert!(history.snapshot().unwrap().coverage.is_empty());
    assert!(history.snapshot().unwrap().pages.is_empty());
}
#[test]
fn offline_partial_page_rejects_membership_from_later_snapshot() {
    use crate::public_history::*;
    let h = harness();
    h.source.receipt.lock().unwrap().block = block(4);
    let history = Arc::new(
        PublicHistory::new(
            Arc::new(
                PublicHistoryStore::new(
                    Arc::new(MemoryAtomicRecords::default()),
                    Retention::default(),
                )
                .unwrap(),
            ),
            PublicHistoryScope {
                chain_id: context().chain_id,
                protocol_address: sdk::word_address(context().protocol_address).unwrap(),
                runtime_code_hash: B256::with_last_byte(42),
                deployment_block: 0,
            },
            h.source.clone(),
        )
        .unwrap(),
    );
    history
        .sync(PublicSyncOptions::default(), &CancellationToken::default())
        .unwrap();
    let session = h.session.with_public_history(history).unwrap();
    let error = session
        .scan(
            &AppDecryptor::default(),
            ScanOptions {
                offline: true,
                to_block: Some(7),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(error.contains("proof snapshot"));
    assert!(session.snapshot().unwrap().notes.is_empty());
    assert!(session.snapshot().unwrap().discovery_ranges.is_empty());
}
#[test]
fn acquired_page_generation_cannot_be_relabelled_after_rewind_during_handoff() {
    use crate::public_history::*;
    let h = harness();
    let history = Arc::new(
        PublicHistory::new(
            Arc::new(
                PublicHistoryStore::new(
                    Arc::new(MemoryAtomicRecords::default()),
                    Retention::default(),
                )
                .unwrap(),
            ),
            PublicHistoryScope {
                chain_id: context().chain_id,
                protocol_address: sdk::word_address(context().protocol_address).unwrap(),
                runtime_code_hash: B256::with_last_byte(42),
                deployment_block: 0,
            },
            h.source.clone(),
        )
        .unwrap(),
    );
    let session = h.session.with_public_history(history.clone()).unwrap();
    let (page, generation) = history
        .acquire(0, 10, &CancellationToken::default())
        .unwrap();
    history.store.rewind(&history.scope, None).unwrap();
    for offline in [false, true] {
        let mut pending = session
            .stage_refresh(
                session.snapshot().unwrap(),
                page.block.clone(),
                page.receipts.clone(),
                RefreshOptions::from_block(0),
                None,
            )
            .unwrap();
        pending.offline = offline;
        assert!(pending.bind_acquired_generation(generation).is_err());
        assert_eq!(pending.public_generation, Some(generation));
        assert!(pending.decrypt(&AppDecryptor::default()).is_err());
    }
    assert!(session.snapshot().unwrap().notes.is_empty());
}

#[test]
fn signed_direct_quote_rejects_manual_recursive_proving() {
    let h = synced();
    let mut preparation = transfer(&h);
    preparation.withdrawal.as_mut().unwrap().1 -= U256::from(10);
    preparation.automatic_change = true;
    let mut operation = h.session.prepare_transfer(preparation).unwrap();
    let relay = Arc::new(SessionCreditRelay {
        requests: Mutex::new(Vec::new()),
        lookup_mode: std::sync::atomic::AtomicUsize::new(0),
        attempts: std::sync::atomic::AtomicUsize::new(0),
    });
    operation
        .quote_for_broadcaster(
            relay,
            &sdk::BroadcasterOptions {
                max_fee_amount: Some(U256::from(100)),
                ..Default::default()
            },
        )
        .unwrap();
    let request = operation.export_wallet_request("quoted-direct").unwrap();
    let response: sdk::WalletResponse =
        serde_json::from_value(crate::wallet::execute(&key(1), &request.as_value()).unwrap())
            .unwrap();
    assert!(operation
        .with_wallet_response(&response)
        .unwrap()
        .prove(&Backend, true)
        .is_err());
}

struct SessionAggregateRelay {
    base: SessionCreditRelay,
    request: std::sync::Mutex<Option<serde_json::Value>>,
}
impl sdk::PreparedBroadcaster for SessionAggregateRelay {
    fn configuration(&self) -> crate::broadcaster::Configuration {
        self.base.configuration()
    }
    fn provenance_mode(&self) -> Option<()> {
        None
    }
    fn fee(&self, token: Address, data: Option<&[u8]>) -> Result<crate::broadcaster::Fee> {
        self.base.fee(token, data)
    }
    fn submission_requirements(&self, _: &crate::broadcaster::VerifiedQuote) -> Result<bool> {
        Ok(false)
    }
    fn quote(
        &self,
        data: &[u8],
        chain: u64,
        protocol: Address,
        now: u64,
        sidecars: &[crate::provenance::ProofSidecar],
    ) -> Result<crate::broadcaster::VerifiedQuote> {
        use crate::broadcaster::*;
        let base = self.base.quote(data, chain, protocol, now, sidecars)?;
        let mut signed = base.signed().clone();
        signed.quote.execution = Execution::Aggregate;
        let (signature, recovery) = k256::ecdsa::SigningKey::from_slice(&key(1))
            .unwrap()
            .sign_prehash_recoverable(
                quote_digest(&signed.quote, base.trust())
                    .unwrap()
                    .as_slice(),
            )
            .unwrap();
        let mut bytes = signature.to_bytes().to_vec();
        bytes.push(recovery.to_byte());
        signed.signature = format!("0x{}", hex::encode(bytes));
        VerifiedQuote::authenticate(signed, base.trust().clone(), data, now, None)
            .map_err(|e| e.to_string())
    }
    fn submit(
        &self,
        _: &[u8],
        _: &crate::broadcaster::VerifiedQuote,
        _: &[crate::provenance::ProofSidecar],
    ) -> Result<crate::broadcaster::Status> {
        panic!("recursive submission must carry memberProof")
    }
    fn submit_member(
        &self,
        data: &[u8],
        quote: &crate::broadcaster::VerifiedQuote,
        sidecars: &[crate::provenance::ProofSidecar],
        member: Option<&crate::broadcaster::MemberProof>,
    ) -> Result<crate::broadcaster::Status> {
        let member = member.ok_or("member required")?;
        crate::broadcaster::validate_member_proof(data, member).map_err(|e| e.to_string())?;
        let request = serde_json::json!({"data":hex::encode(data),"quote":quote.signed(),"proofSidecars":sidecars,"memberProof":member});
        let mut saved = self.request.lock().unwrap();
        if let Some(previous) = &*saved {
            assert_eq!(previous, &request);
        } else {
            *saved = Some(request);
        }
        let attempt = self
            .base
            .attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if attempt == 0 {
            return Err("response lost".into());
        }
        self.lookup_status("aggregate-owned")?
            .ok_or("status missing".into())
    }
    fn lookup_status(&self, id: &str) -> Result<Option<crate::broadcaster::Status>> {
        use crate::broadcaster::StatusState::*;
        let state = match self
            .base
            .lookup_mode
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            0 => Queued,
            1 => Proving,
            2 => Rejected,
            3 => Expired,
            _ => return Ok(None),
        };
        Ok(Some(crate::broadcaster::Status {
            confirmation: None,
            reason_code: None,
            publish_after: None,
            execute_before: None,
            id: id.into(),
            state,
            transaction_hash: None,
        }))
    }
}

#[test]
fn signed_aggregate_defaults_recursive_and_restores_exact_request_without_reproving() {
    let h = synced();
    let mut preparation = transfer(&h);
    preparation.withdrawal.as_mut().unwrap().1 -= U256::from(10);
    preparation.automatic_change = true;
    let mut operation = h.session.prepare_transfer(preparation).unwrap();
    let relay = Arc::new(SessionAggregateRelay {
        base: SessionCreditRelay {
            requests: Mutex::new(Vec::new()),
            lookup_mode: std::sync::atomic::AtomicUsize::new(0),
            attempts: std::sync::atomic::AtomicUsize::new(0),
        },
        request: std::sync::Mutex::new(None),
    });
    operation
        .quote_for_broadcaster(
            relay.clone(),
            &sdk::BroadcasterOptions {
                max_fee_amount: Some(U256::from(100)),
                ..Default::default()
            },
        )
        .unwrap();
    let request = operation
        .export_wallet_request("aggregate-consent")
        .unwrap();
    let response: sdk::WalletResponse =
        serde_json::from_value(crate::wallet::execute(&key(1), &request.as_value()).unwrap())
            .unwrap();
    let mut operation = operation
        .with_wallet_response(&response)
        .unwrap()
        .prove(&Backend, None)
        .unwrap();
    assert!(operation.calldata(Address::ZERO).is_err());
    let id = operation.id().to_string();
    assert!(operation
        .submit_for_broadcaster(relay.as_ref())
        .unwrap_err()
        .contains("response lost"));
    let snapshot = h.session.snapshot().unwrap();
    let saved = serde_json::to_value(&snapshot.operations[&id].snapshot).unwrap();
    assert_eq!(
        saved["broadcaster"]["memberProof"]["target"],
        "noir-recursive"
    );
    let mut forged = saved.clone();
    forged["proof"]["publicInputs"][6] = serde_json::json!(format!("0x{}", "00".repeat(32)));
    forged["broadcaster"]["memberProof"]["publicInputs"][6] =
        forged["proof"]["publicInputs"][6].clone();
    let forged: sdk::journal::PreparedSnapshot = serde_json::from_value(forged).unwrap();
    assert!(forged.export_broadcaster_submission().is_err());
    drop(operation);
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(sdk::field_word(h.note.nullifier().unwrap()));
    h.chain
        .height
        .store(200, std::sync::atomic::Ordering::SeqCst);
    let mut operation = h.session.resume(&id, None).unwrap();
    assert_eq!(
        operation.submit_for_broadcaster(relay.as_ref()).unwrap().id,
        "aggregate-owned"
    );
    for mode in 0..4 {
        relay
            .base
            .lookup_mode
            .store(mode, std::sync::atomic::Ordering::SeqCst);
        operation.submit_for_broadcaster(relay.as_ref()).unwrap();
        let state = h.session.snapshot().unwrap();
        assert!(!state.operations[&id].status.terminal());
        assert!(state
            .notes
            .values()
            .any(|n| n.reserved_by.as_deref() == Some(&id)));
    }
    relay
        .base
        .lookup_mode
        .store(4, std::sync::atomic::Ordering::SeqCst);
    assert!(operation
        .submit_for_broadcaster(relay.as_ref())
        .unwrap_err()
        .contains("not found"));
    assert_eq!(
        relay
            .base
            .attempts
            .load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    use alloy_sol_types::SolCall;
    let state = h.session.snapshot().unwrap();
    let call = state.operations[&id].call.as_ref().unwrap();
    let member = P::transact_0Call::abi_decode_validate(&call.data).unwrap();
    let mut outer = P::transact_1Call {
        _0: vec![1; 32].into(),
        requests: vec![member.r.clone(), member.r.clone()],
    };
    let hash = B256::with_last_byte(8);
    operation.track_transaction(hash).unwrap();
    *h.source.transaction.lock().unwrap() = Some(CanonicalTransaction {
        hash,
        to: Some(call.to),
        input: outer.abi_encode(),
        value: U256::ZERO,
        chain_id: context().chain_id,
        block: Some(block(10)),
    });
    {
        let mut receipt = h.source.receipt.lock().unwrap();
        receipt.transaction_hash = hash;
        receipt.success = true;
        receipt.logs.clear();
    }
    assert!(h.session.reconcile(&id).is_err());
    assert!(h
        .session
        .snapshot()
        .unwrap()
        .notes
        .values()
        .any(|n| n.reserved_by.as_deref() == Some(&id)));
    outer.requests.pop();
    h.source.transaction.lock().unwrap().as_mut().unwrap().input = outer.abi_encode();
    let pending = match h.session.reconcile(&id).unwrap() {
        Reconciliation::Ready(v) => v,
        _ => panic!("canonical aggregate reconciliation expected"),
    };
    pending.decrypt(&AppDecryptor::default()).unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.operations[&id].status, OperationStatus::Confirmed);
    assert!(state
        .notes
        .values()
        .all(|n| n.reserved_by.as_deref() != Some(&id)));
}

#[test]
fn confirmation_observation_does_not_change_operation_or_reservations() {
    let h = synced();
    let operation = h.session.prepare_transfer(transfer(&h)).unwrap();
    let before = serde_json::to_value(h.session.snapshot().unwrap()).unwrap();
    let confirmation = operation.confirmation().unwrap();
    assert_eq!(confirmation.level, crate::rpc::ConfirmationLevel::Pending);
    assert_eq!(confirmation.status, crate::rpc::FinalityStatus::Available);
    let mut state = h.session.snapshot().unwrap();
    state
        .operations
        .get_mut(operation.id())
        .unwrap()
        .transaction_hash = Some(B256::repeat_byte(1));
    h.session.commit(state).unwrap();
    let submitted = serde_json::to_value(h.session.snapshot().unwrap()).unwrap();
    assert_eq!(
        operation.confirmation().unwrap().status,
        crate::rpc::FinalityStatus::Unsupported
    );
    assert_eq!(
        serde_json::to_value(h.session.snapshot().unwrap()).unwrap(),
        submitted
    );
    assert_ne!(before, submitted);
    h.chain.changed_context.store(true, Ordering::SeqCst);
    assert!(operation.confirmation().is_err());
    assert_eq!(
        serde_json::to_value(h.session.snapshot().unwrap()).unwrap(),
        submitted
    );
    h.chain.changed_context.store(false, Ordering::SeqCst);
    assert!(h.session.prepare_transfer(transfer(&h)).is_err());
}

#[test]
fn repeated_snapshot_validation_is_bound_to_the_entire_detached_state() {
    let h = synced();
    let mut first = h.session.snapshot().unwrap();
    let fingerprint = *h.session.validated_snapshot.lock().unwrap();
    assert!(fingerprint.is_some());
    first
        .notes
        .get_mut(&h.commitment)
        .unwrap()
        .input
        .note
        .amount = U256::ZERO;
    assert_eq!(
        h.session.snapshot().unwrap().notes[&h.commitment]
            .input
            .note
            .amount,
        h.note.amount
    );
    assert_eq!(*h.session.validated_snapshot.lock().unwrap(), fingerprint);
    let mut changed = h.session.snapshot().unwrap();
    changed
        .notes
        .get_mut(&h.commitment)
        .unwrap()
        .input
        .note
        .amount = U256::ZERO;
    let revision = changed.revision;
    h.store
        .compare_and_swap(&h.session.scope.key(), revision, changed)
        .unwrap();
    assert!(h.session.snapshot().is_err());
}

fn offline_session(h: &Harness, records: Arc<MemoryAtomicRecords>) -> WalletSession {
    WalletSession::connect(
        Invisi::new(h.chain.clone()),
        h.session.wallet.clone(),
        Arc::new(EncryptedWalletStore::new(records, [39; 32]).unwrap()),
        h.source.clone(),
        "offline",
    )
    .unwrap()
}
fn public_signature(digest: B256) -> Vec<u8> {
    let (sig, id) = k256::ecdsa::SigningKey::from_slice(&key(1))
        .unwrap()
        .sign_prehash_recoverable(digest.as_slice())
        .unwrap();
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(id.to_byte());
    bytes
}
fn authorize_offline(mut operation: Operation) -> Operation {
    let request = operation.export_wallet_request("offline-sign").unwrap();
    let response: WalletResponse =
        serde_json::from_value(crate::wallet::execute(&key(1), &request.as_value()).unwrap())
            .unwrap();
    operation = operation.with_wallet_response(&response).unwrap();
    operation.prove(&Backend, false).unwrap()
}
#[test]
fn encrypted_reopen_constructs_signs_proves_and_exports_note_and_shield_without_live_reads() {
    let h = harness();
    h.chain.preparation_enabled.store(true, Ordering::SeqCst);
    let records = Arc::new(MemoryAtomicRecords::default());
    let session = offline_session(&h, records.clone());
    session
        .refresh(RefreshOptions::from_block(0))
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    assert!(session.snapshot().unwrap().preparation_snapshot.is_some());
    drop(session);
    h.chain.offline.store(true, Ordering::SeqCst);
    let session = offline_session(&h, records.clone());
    let token = sdk::word_address(h.note.token_address).unwrap();
    let mut plan = transfer(&h);
    plan.withdrawal = None;
    plan.outputs =
        vec![
            sdk::NoteOutput::for_recipient(context(), token, &wallet(2), h.note.amount, vec![])
                .unwrap(),
        ];
    let operation = authorize_offline(session.prepare_transfer(plan).unwrap());
    let id = operation.id().to_owned();
    drop(operation);
    drop(session);
    let session = offline_session(&h, records.clone());
    let mut operation = session.resume(&id, Some(&Backend)).unwrap();
    assert_eq!(operation.phase(), sdk::Phase::Proved);
    assert!(operation.submission_validation_pending());
    assert!(!operation
        .calldata(session.wallet.owner_address())
        .unwrap()
        .data
        .is_empty());
    assert!(operation
        .validate_submission(session.wallet.owner_address())
        .unwrap_err()
        .contains("offline"));
    h.chain.offline.store(false, Ordering::SeqCst);
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(sdk::field_word(h.note.nullifier().unwrap()));
    assert!(operation
        .validate_submission(session.wallet.owner_address())
        .unwrap_err()
        .contains("spendable"));
    h.chain.spent.lock().unwrap().clear();
    operation
        .validate_submission(session.wallet.owner_address())
        .unwrap();
    h.chain.offline.store(true, Ordering::SeqCst);
    let mut funding = sdk::empty_funding();
    funding.payer = session.wallet.owner_address();
    funding.amount = U256::from(5);
    let shield = sdk::ShieldPreparation {
        token,
        outputs: vec![sdk::NoteOutput::for_recipient(
            context(),
            token,
            &wallet(2),
            U256::from(5),
            vec![],
        )
        .unwrap()],
        funding,
        fee: sdk::Fee::default(),
        deadline: 2_000_000_100,
    };
    let operation = session
        .prepare_shield(shield)
        .unwrap()
        .with_funding_terms(2_000_000_100)
        .unwrap();
    let request = operation.export_funding_authorization().unwrap();
    let mut operation = operation
        .with_funding_signature(public_signature(request.digest))
        .unwrap()
        .ready()
        .unwrap();
    let id = operation.id().to_owned();
    assert!(!operation
        .calldata(session.wallet.owner_address())
        .unwrap()
        .data
        .is_empty());
    drop(operation);
    drop(session);
    let session = offline_session(&h, records);
    let operation = session.resume(&id, None).unwrap();
    assert_eq!(operation.phase(), sdk::Phase::Ready);
    h.chain.offline.store(false, Ordering::SeqCst);
    h.chain.nonce.store(1, Ordering::SeqCst);
    assert!(operation
        .validate_submission(session.wallet.owner_address())
        .unwrap_err()
        .contains("nonce"));
    h.chain.nonce.store(0, Ordering::SeqCst);
    h.chain.insufficient_funds.store(true, Ordering::SeqCst);
    assert!(operation
        .validate_submission(session.wallet.owner_address())
        .unwrap_err()
        .contains("insufficient"));
}

#[test]
fn preparation_snapshot_misses_forks_generations_and_capture_revision_races_fail_closed() {
    let h = harness();
    h.chain.preparation_enabled.store(true, Ordering::SeqCst);
    let records = Arc::new(MemoryAtomicRecords::default());
    let session = offline_session(&h, records.clone());
    session
        .refresh(RefreshOptions::from_block(0))
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    let mut state = session.snapshot().unwrap();
    state
        .preparation_snapshot
        .as_mut()
        .unwrap()
        .facts
        .roots
        .clear();
    session.commit(state).unwrap();
    // Incomplete snapshots fall back online, while a disconnected reader cannot manufacture facts.
    let op = session.prepare_transfer(transfer(&h)).unwrap();
    op.abandon().unwrap();
    h.chain.offline.store(true, Ordering::SeqCst);
    assert!(session
        .prepare_transfer(transfer(&h))
        .unwrap_err()
        .message
        .contains("offline"));
    h.chain.offline.store(false, Ordering::SeqCst);
    session
        .refresh(RefreshOptions::from_block(0))
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    let mut state = session.snapshot().unwrap();
    state.public_history_generation = Some(900);
    session.commit(state).unwrap();
    h.chain.offline.store(true, Ordering::SeqCst);
    assert!(session
        .prepare_transfer(transfer(&h))
        .unwrap_err()
        .message
        .contains("offline"));
    h.chain.offline.store(false, Ordering::SeqCst);
    let mut state = session.snapshot().unwrap();
    state.preparation_snapshot = None;
    session.commit(state).unwrap();
    let store = session.store.clone();
    let scope = session.scope.key();
    *h.chain.nonce_hook.lock().unwrap() = Some(Box::new(move || {
        let state = store.snapshot(&scope).unwrap();
        store
            .compare_and_swap(&scope, state.revision, state)
            .unwrap();
    }));
    let pending = session.refresh(RefreshOptions::from_block(0)).unwrap();
    assert!(pending
        .decrypt(&AppDecryptor::default())
        .unwrap_err()
        .contains("revision"));
    assert!(session.snapshot().unwrap().preparation_snapshot.is_none());
    h.chain.reorg.store(true, Ordering::SeqCst);
    assert!(session.refresh(RefreshOptions::from_block(0)).is_err());
}

#[test]
fn encrypted_reopen_prepares_all_credit_operations_offline_and_live_gate_rejects_stale_facts() {
    for kind in ["create", "update", "draw", "revoke"] {
        let h = harness();
        h.chain.preparation_enabled.store(true, Ordering::SeqCst);
        h.chain.grant_two_status.store(0, Ordering::SeqCst);
        let records = Arc::new(MemoryAtomicRecords::default());
        let session = offline_session(&h, records.clone());
        let token = sdk::word_address(h.note.token_address).unwrap();
        let identity = sdk::address_word(session.wallet.owner_address());
        let delivery = CreditDeliveryState {
            note: crate::credit::CreditState {
                context: context(),
                token_address: h.note.token_address,
                owner_wallet_identity: identity,
                spender_wallet_identity: identity,
                grant_id: 1,
                nonce: U256::from(74),
                expiry: 2_100_000_000,
                credit_shared_key: U256::from(75),
                policy: Default::default(),
                usage: Default::default(),
                available_credit: U256::from(400),
                unlimited: false,
                payload: vec![],
            },
            owner_receiving_keys: session.wallet.receiving_keys().clone(),
            spender_receiving_keys: session.wallet.receiving_keys().clone(),
        };
        let commitment = sdk::field_word(delivery.note.commitment().unwrap());
        let path = [U256::ZERO; 16];
        let root = sdk::merkle_root(delivery.note.commitment().unwrap(), 0, &path).unwrap();
        h.chain.roots.lock().unwrap().insert(sdk::field_word(root));
        let mut state = session.snapshot().unwrap();
        for role in [CreditRole::Owner, CreditRole::Spender] {
            state.credits.insert(
                credit_key(commitment, role),
                StoredCredit {
                    delivery: delivery.clone(),
                    commitment,
                    nullifier: sdk::field_word(delivery.note.nullifier().unwrap()),
                    tree_id: 2,
                    leaf_index: 0,
                    path,
                    root,
                    block: block(10),
                    transaction_hash: B256::repeat_byte(9),
                    role,
                    consumed: false,
                    status: 1,
                    revoked: false,
                    reserved_by: None,
                },
            );
        }
        session.commit(state).unwrap();
        session
            .refresh(RefreshOptions::from_block(0))
            .unwrap()
            .decrypt(&AppDecryptor::default())
            .unwrap();
        if kind == "create" {
            let mut state = session.snapshot().unwrap();
            state
                .preparation_snapshot
                .as_mut()
                .unwrap()
                .facts
                .credit_statuses
                .push((session.wallet.owner_address(), token, 2, 0));
            session.commit(state).unwrap();
        }
        drop(session);
        h.chain.offline.store(true, Ordering::SeqCst);
        let session = offline_session(&h, records.clone());
        let operation = match kind {
            "create" => {
                let mut created = delivery.clone();
                created.note.grant_id = 2;
                created.note.nonce += U256::from(1);
                session
                    .prepare_create_credit_explicit(created, 2_000_000_100, sdk::Fee::default())
                    .unwrap()
            }
            "update" => session
                .prepare_update_credit_explicit(
                    &credit_key(commitment, CreditRole::Owner),
                    crate::credit::CreditUpdateChanges {
                        increase_available_credit: U256::from(1),
                        ..Default::default()
                    },
                    2_000_000_100,
                    sdk::Fee::default(),
                )
                .unwrap(),
            "draw" => session
                .prepare_draw_credit_explicit(
                    &[(credit_key(commitment, CreditRole::Spender), U256::from(5))],
                    &wallet(2),
                    2_000_000_100,
                    sdk::Fee::default(),
                    vec![],
                )
                .unwrap(),
            _ => session
                .prepare_revoke_credit_explicit(token, 1, 2_000_000_100, sdk::Fee::default())
                .unwrap(),
        };
        let operation = if kind == "revoke" {
            let request = operation.export_revocation_signing_request().unwrap();
            operation
                .with_revocation_signature(public_signature(request.digest))
                .unwrap()
        } else {
            authorize_offline(operation)
        };
        let id = operation.id().to_owned();
        drop(operation);
        drop(session);
        let session = offline_session(&h, records.clone());
        let mut operation = session.resume(&id, Some(&Backend)).unwrap();
        assert!(
            !operation
                .calldata(session.wallet.owner_address())
                .unwrap()
                .data
                .is_empty(),
            "{kind}"
        );
        assert!(operation
            .validate_submission(session.wallet.owner_address())
            .unwrap_err()
            .contains("offline"));
        h.chain.offline.store(false, Ordering::SeqCst);
        operation
            .validate_submission(session.wallet.owner_address())
            .unwrap();
        h.chain.reorg.store(true, Ordering::SeqCst);
        assert!(operation
            .validate_submission(session.wallet.owner_address())
            .unwrap_err()
            .contains("reorg"));
        h.chain.reorg.store(false, Ordering::SeqCst);
        if kind == "create" {
            h.chain.grant_two_status.store(2, Ordering::SeqCst);
            assert!(operation
                .validate_submission(session.wallet.owner_address())
                .unwrap_err()
                .contains("grant ID"));
            h.chain.grant_two_status.store(0, Ordering::SeqCst);
        } else {
            h.chain.revoked.store(true, Ordering::SeqCst);
            let error = operation
                .validate_submission(session.wallet.owner_address())
                .unwrap_err();
            assert!(
                error.contains("revocation") || error.contains("revoked"),
                "{kind}: {error}"
            );
            h.chain.revoked.store(false, Ordering::SeqCst);
        }
        if kind == "revoke" {
            // A revocation may target an unknown ID: pre-revocation permanently disables it.
            h.chain.grant_two_status.store(0, Ordering::SeqCst);
        }
        if kind == "draw" || kind == "update" {
            h.chain
                .spent
                .lock()
                .unwrap()
                .insert(sdk::field_word(delivery.note.nullifier().unwrap()));
            assert!(operation
                .validate_submission(session.wallet.owner_address())
                .is_err());
            h.chain.spent.lock().unwrap().clear();
            h.chain.roots.lock().unwrap().remove(&sdk::field_word(root));
            assert!(operation
                .validate_submission(session.wallet.owner_address())
                .is_err());
            h.chain.roots.lock().unwrap().insert(sdk::field_word(root));
        }
        h.chain.height.store(100_000, Ordering::SeqCst);
        assert!(operation
            .validate_submission(session.wallet.owner_address())
            .is_err());
    }
}

#[test]
fn snapshot_capture_reuses_normal_sync_paths_and_same_block_nonce() {
    let h = harness();
    h.chain.preparation_enabled.store(true, Ordering::SeqCst);
    h.session
        .refresh(RefreshOptions::from_block(0))
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    assert_eq!(h.source.membership_reads.load(Ordering::SeqCst), 1);
    h.chain.height.store(11, Ordering::SeqCst);
    h.source.indexed_height.store(11, Ordering::SeqCst);
    h.session
        .refresh(RefreshOptions::from_block(11))
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    *h.chain.nonce_hook.lock().unwrap() =
        Some(Box::new(|| panic!("same-block nonce was fetched again")));
    h.session
        .refresh(RefreshOptions::from_block(11))
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    assert_eq!(h.source.membership_reads.load(Ordering::SeqCst), 1);
}
#[test]
fn cached_broadcaster_repricing_preserves_offline_preparation_but_new_submission_checks_live_inputs(
) {
    let h = harness();
    h.chain.preparation_enabled.store(true, Ordering::SeqCst);
    let records = Arc::new(MemoryAtomicRecords::default());
    let session = offline_session(&h, records.clone());
    session
        .refresh(RefreshOptions::from_block(0))
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    let mut plan = transfer(&h);
    plan.withdrawal = None;
    plan.automatic_change = true;
    plan.outputs = vec![sdk::NoteOutput::for_recipient(
        context(),
        plan.token,
        &wallet(2),
        U256::from(30),
        vec![],
    )
    .unwrap()];
    h.chain.offline.store(true, Ordering::SeqCst);
    let mut operation = session.prepare_transfer(plan).unwrap();
    let relay = Arc::new(SessionCreditRelay {
        requests: Mutex::new(Vec::new()),
        lookup_mode: 0.into(),
        attempts: 0.into(),
    });
    operation
        .quote_for_broadcaster(
            relay.clone(),
            &sdk::BroadcasterOptions {
                max_fee_amount: Some(U256::from(10)),
                ..Default::default()
            },
        )
        .unwrap();
    let operation = authorize_offline(operation);
    let id = operation.id().to_owned();
    drop(operation);
    drop(session);
    let session = offline_session(&h, records);
    let mut operation = session.resume(&id, Some(&Backend)).unwrap();
    assert!(operation.submission_validation_pending());
    h.chain.offline.store(false, Ordering::SeqCst);
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(sdk::field_word(h.note.nullifier().unwrap()));
    assert!(operation.submit_for_broadcaster(relay.as_ref()).is_err());
    assert_eq!(relay.attempts.load(Ordering::SeqCst), 0);
}

#[test]
fn record_store_reopen_uses_incrementally_aligned_paths_and_rejects_corrupt_replacements() {
    let h = harness();
    h.chain.preparation_enabled.store(true, Ordering::SeqCst);
    let records = Arc::new(MemoryAtomicRecords::default());
    let connect = || {
        WalletSession::connect(
            Invisi::new(h.chain.clone()),
            h.session.wallet.clone(),
            Arc::new(RecordWalletStore::new(records.clone(), [49; 32]).unwrap()),
            h.source.clone(),
            "aligned",
        )
        .unwrap()
    };
    let session = connect();
    session
        .refresh(RefreshOptions::from_block(0))
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    assert_eq!(h.source.membership_reads.load(Ordering::SeqCst), 1);
    let mut note = h.note.clone();
    note.nonce += U256::from(1);
    note.amount = U256::from(30);
    let commitment = sdk::field_word(note.commitment().unwrap());
    let mut old_path = [U256::ZERO; 16];
    old_path[0] = note.commitment().unwrap();
    let mut new_path = [U256::ZERO; 16];
    new_path[0] = h.note.commitment().unwrap();
    let root = sdk::merkle_root(note.commitment().unwrap(), 1, &new_path).unwrap();
    assert_eq!(
        root,
        sdk::merkle_root(h.note.commitment().unwrap(), 0, &old_path).unwrap()
    );
    let mut state = session.snapshot().unwrap();
    state.notes.insert(
        commitment,
        StoredNote {
            input: NoteInput {
                note: note.clone(),
                tree_id: 1,
                leaf_index: 1,
                path: new_path,
                root,
            },
            commitment,
            nullifier: sdk::field_word(note.nullifier().unwrap()),
            block: block(11),
            transaction_hash: B256::repeat_byte(11),
            spent: false,
            reserved_by: None,
        },
    );
    session.commit(state).unwrap();
    h.chain.roots.lock().unwrap().clear();
    h.chain.roots.lock().unwrap().insert(sdk::field_word(root));
    h.chain.height.store(11, Ordering::SeqCst);
    h.source.indexed_height.store(11, Ordering::SeqCst);
    let mut corrupt = old_path;
    corrupt[0] += U256::from(1);
    h.source
        .proofs
        .lock()
        .unwrap()
        .insert(h.commitment, (1, 0, corrupt, root));
    let pending = session.refresh(RefreshOptions::from_block(11)).unwrap();
    let revision = session.snapshot().unwrap().revision;
    assert!(pending
        .decrypt(&AppDecryptor::default())
        .unwrap_err()
        .contains("membership"));
    assert_eq!(session.snapshot().unwrap().revision, revision);
    h.source
        .proofs
        .lock()
        .unwrap()
        .insert(h.commitment, (1, 0, old_path, root));
    pending.decrypt(&AppDecryptor::default()).unwrap();
    assert_eq!(h.source.membership_reads.load(Ordering::SeqCst), 3);
    assert_eq!(h.source.membership_batches.load(Ordering::SeqCst), 2);
    assert_eq!(
        session.snapshot().unwrap().notes[&h.commitment].input.root,
        root
    );
    drop(session);
    h.chain.offline.store(true, Ordering::SeqCst);
    let session = connect();
    let mut plan = transfer(&h);
    plan.withdrawal.as_mut().unwrap().1 += note.amount;
    let mut operation = session
        .prepare_transfer(plan)
        .unwrap()
        .prove(&Backend, false)
        .unwrap();
    assert!(!operation
        .calldata(session.wallet.owner_address())
        .unwrap()
        .data
        .is_empty());
}

#[test]
fn full_history_observes_public_generation_fence() {
    use crate::public_history::*;
    let h = synced();
    let history = Arc::new(
        PublicHistory::new(
            Arc::new(
                PublicHistoryStore::new(
                    Arc::new(MemoryAtomicRecords::default()),
                    Retention::default(),
                )
                .unwrap(),
            ),
            PublicHistoryScope {
                chain_id: context().chain_id,
                protocol_address: sdk::word_address(context().protocol_address).unwrap(),
                runtime_code_hash: B256::with_last_byte(42),
                deployment_block: 0,
            },
            h.source.clone(),
        )
        .unwrap(),
    );
    let session = h
        .session
        .clone()
        .with_public_history(history.clone())
        .unwrap();
    history.store.rewind(&history.scope, None).unwrap();
    assert!(session.history(None).unwrap().invalidated);
}

#[test]
fn business_history_page_projects_metadata_and_abandon_is_failed() {
    let h = synced();
    let operation = h.session.prepare_transfer(transfer(&h)).unwrap();
    let id = operation.id().to_owned();
    operation.abandon().unwrap();
    let page = h
        .session
        .history_page(HistoryDirection::Outgoing, None, 10, None)
        .unwrap();
    assert!(!page.invalidated);
    assert_eq!(
        page.checked_through,
        h.session.snapshot().unwrap().discovery_through
    );
    assert_eq!(page.revision, h.session.snapshot().unwrap().revision);
    assert_eq!(page.items.len(), 1);
    assert!(!page.items[0].archived);
    assert_eq!(page.items[0].canonical, "current");
    let BusinessHistoryEntry::Outgoing(entry) = &page.items[0].entry else {
        panic!("outgoing business entry required")
    };
    assert_eq!(entry.id, id);
    assert_eq!(entry.status, OperationStatus::Failed);
    assert!(h.session.snapshot().unwrap().notes[&h.commitment]
        .reserved_by
        .is_none());
    let incoming = h
        .session
        .history_page(HistoryDirection::Incoming, None, 10, None)
        .unwrap();
    assert!(matches!(
        incoming.items[0].entry,
        BusinessHistoryEntry::Incoming(_)
    ));
}

#[test]
fn archived_history_keeps_its_captured_public_generation() {
    let h = synced();
    let mut state = h.session.snapshot().unwrap();
    state.revision = 0;
    state.public_history_generation = Some(1);
    state.notes.get_mut(&h.commitment).unwrap().spent = true;
    let store = Arc::new(
        RecordWalletStore::with_recent_records(
            Arc::new(MemoryAtomicRecords::default()),
            [8; 32],
            0,
        )
        .unwrap(),
    );
    store
        .compare_and_swap(&h.session.scope.key(), 0, state)
        .unwrap();
    let mut session = h.session.clone();
    session.store = store.clone();
    let page = session
        .history_page(HistoryDirection::Incoming, None, 10, None)
        .unwrap();
    assert!(page.items[0].archived);
    assert_eq!(page.items[0].canonical, "current");
    let mut next = store.snapshot(&session.scope.key()).unwrap();
    next.public_history_generation = Some(2);
    next.invalidated = false;
    let revision = next.revision;
    store
        .compare_and_swap(&session.scope.key(), revision, next)
        .unwrap();
    let page = session
        .history_page(HistoryDirection::Incoming, None, 10, None)
        .unwrap();
    assert!(!page.invalidated);
    assert_eq!(page.items[0].canonical, "unknown");
}

#[test]
fn session_preparation_preserves_structured_recipient_and_selection_errors() {
    let h = synced();
    let request = sdk::CreateCreditRequest {
        grant_id: None,
        credit_shared_key: None,
        initial_payment: None,
        token: sdk::word_address(h.note.token_address).unwrap(),
        spender: "invalid".into(),
        policy: crate::credit::CreditPolicy::default(),
        available_credit: U256::from(1),
        unlimited: false,
        expiry: 3000000000,
        payload: vec![],
        deadline: 2000000100,
        fee: sdk::Fee::default(),
    };
    let error = h
        .session
        .prepare_create_credit(request.clone(), None)
        .err()
        .unwrap();
    assert_eq!(error.code, sdk::InvisiErrorCode::InvalidRecipient);
    assert_eq!(error.details["operation"], "prepare_create_credit");
    let mut missing = request;
    missing.spender = format!("{}", Address::with_last_byte(9));
    let error = h
        .session
        .prepare_create_credit(missing.clone(), None)
        .err()
        .unwrap();
    assert_eq!(error.code, sdk::InvisiErrorCode::MissingCapability);
    assert_eq!(error.details["capability"], "receiving key resolver");
    struct Unregistered;
    impl sdk::ReceivingKeyResolver for Unregistered {
        fn resolve(
            &self,
            owner: Address,
            _: ProtocolContext,
            _: crate::payment_request::AddressLookup,
        ) -> sdk::PreparationResult<crate::address::ReceivingKeys> {
            Err(sdk::InvisiError::new(
                sdk::InvisiErrorCode::EvmAddressNotRegistered,
                "unregistered",
                serde_json::json!({"address":owner}),
            ))
        }
    }
    let error = h
        .session
        .prepare_create_credit(missing, Some(&Unregistered))
        .err()
        .unwrap();
    assert_eq!(error.code, sdk::InvisiErrorCode::EvmAddressNotRegistered);
    assert_eq!(error.details["operation"], "prepare_create_credit");
    let mut options = transfer(&h);
    options.inputs.clear();
    options.withdrawal = Some((h.session.wallet.owner_address(), U256::from(1000000)));
    let error = h.session.prepare_transfer(options).err().unwrap();
    assert_eq!(error.code, sdk::InvisiErrorCode::PreparationFailed);
    assert_eq!(error.details["operation"], "prepare_transfer");
}

#[test]
fn confirmed_cancellation_releases_only_after_canonical_unspent_reconciliation() {
    let h = synced();
    let mut operation = h
        .session
        .prepare_transfer(transfer(&h))
        .unwrap()
        .prove(&Backend, false)
        .unwrap();
    let id = operation.id().to_owned();
    operation
        .calldata(h.session.wallet.owner_address())
        .unwrap();
    assert!(h.session.reconcile_cancelled_operation(&id).is_err());
    let mut state = h.session.snapshot().unwrap();
    let nullifier = state.notes[&h.commitment].nullifier;
    state.operations.get_mut(&id).unwrap().broadcaster_cancelled = true;
    h.session.commit(state).unwrap();
    // The persisted acknowledgement survives reconstruction without releasing reservations.
    let encoded = serde_json::to_vec(&h.session.snapshot().unwrap()).unwrap();
    let restored: WalletState = serde_json::from_slice(&encoded).unwrap();
    assert!(restored.operations[&id].broadcaster_cancelled);
    assert!(restored.notes[&h.commitment].reserved_by.is_some());
    h.chain.spent.lock().unwrap().insert(nullifier);
    assert!(h.session.reconcile_cancelled_operation(&id).is_err());
    h.chain.spent.lock().unwrap().clear();
    h.chain.reorg.store(true, Ordering::SeqCst);
    assert!(h.session.reconcile_cancelled_operation(&id).is_err());
    h.chain.reorg.store(false, Ordering::SeqCst);
    h.session.reconcile_cancelled_operation(&id).unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.operations[&id].status, OperationStatus::Failed);
    assert!(state.notes[&h.commitment].reserved_by.is_none());
}

struct HostSender {
    caller: Address,
    chain_id: u64,
    calls: Mutex<Vec<(crate::protocol::TransactionCall, u64)>>,
    fail: bool,
    known_error_hash: Option<B256>,
    fail_store: Option<Arc<GasGuardStore>>,
}
impl TransactionSender for HostSender {
    fn address(&self) -> Result<Address> {
        Ok(self.caller)
    }
    fn chain_id(&self) -> Result<u64> {
        Ok(self.chain_id)
    }
    fn send_transaction(
        &self,
        call: &crate::protocol::TransactionCall,
        gas: u64,
    ) -> std::result::Result<B256, TransactionSendError> {
        self.calls.lock().unwrap().push((call.clone(), gas));
        if let Some(store) = &self.fail_store {
            store.fail_writes.store(true, Ordering::SeqCst);
        }
        if self.fail {
            return Err(TransactionSendError {
                message: "host send uncertain".into(),
                transaction_hash: self.known_error_hash,
            });
        }
        Ok(B256::repeat_byte(0x71))
    }
}
fn host_sender(h: &Harness) -> HostSender {
    HostSender {
        caller: h.session.wallet.owner_address(),
        chain_id: context().chain_id,
        calls: Mutex::new(vec![]),
        fail: false,
        known_error_hash: None,
        fail_store: None,
    }
}
fn send_options(h: &Harness) -> SessionTransactionOptions {
    SessionTransactionOptions {
        caller: h.session.wallet.owner_address(),
        gas_limit: 1_234_567,
    }
}
#[test]
fn host_transaction_send_validates_chain_caller_gas_and_preserves_exact_raw_call() {
    let h = synced();
    let mut call = crate::protocol::TransactionCall {
        to: Address::repeat_byte(3),
        data: vec![1, 2, 3],
        value: U256::from(7),
    };
    let mut sender = host_sender(&h);
    sender.chain_id += 1;
    assert!(h
        .session
        .send_transaction(&mut call, &sender, send_options(&h))
        .unwrap_err()
        .message
        .contains("chain"));
    sender.chain_id -= 1;
    sender.caller = Address::repeat_byte(9);
    assert!(h
        .session
        .send_transaction(&mut call, &sender, send_options(&h))
        .unwrap_err()
        .message
        .contains("caller"));
    sender.caller = h.session.wallet.owner_address();
    let mut options = send_options(&h);
    options.gas_limit = 0;
    assert!(h
        .session
        .send_transaction(&mut call, &sender, options)
        .is_err());
    assert!(sender.calls.lock().unwrap().is_empty());
    assert_eq!(
        h.session
            .send_transaction(&mut call, &sender, send_options(&h))
            .unwrap(),
        B256::repeat_byte(0x71)
    );
    let calls = sender.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0.to, call.to);
    assert_eq!(calls[0].0.value, call.value);
    assert_eq!(calls[0].0.data, call.data);
    assert_eq!(calls[0].1, 1_234_567);
}
#[test]
fn managed_host_send_tracks_hash_once_and_retains_reservations_on_uncertainty() {
    for fail in [false, true] {
        let h = synced();
        let mut operation = h
            .session
            .prepare_transfer(transfer(&h))
            .unwrap()
            .prove(&Backend, false)
            .unwrap();
        let id = operation.id().to_owned();
        let mut sender = host_sender(&h);
        sender.fail = fail;
        let result = h
            .session
            .send_transaction(&mut operation, &sender, send_options(&h));
        assert_eq!(result.is_err(), fail);
        assert!(h
            .session
            .send_transaction(&mut operation, &sender, send_options(&h))
            .is_err());
        assert_eq!(sender.calls.lock().unwrap().len(), 1);
        let state = h.session.snapshot().unwrap();
        assert_eq!(
            state.operations[&id].transaction_hash,
            (!fail).then_some(B256::repeat_byte(0x71))
        );
        assert!(state.operations[&id].externalized);
        assert!(state.notes[&h.commitment].reserved_by.is_some());
    }
}
#[test]
fn managed_host_send_reports_sent_hash_when_journal_save_fails_and_never_retries() {
    let h = synced();
    let mut operation = h
        .session
        .prepare_transfer(transfer(&h))
        .unwrap()
        .prove(&Backend, false)
        .unwrap();
    let id = operation.id().to_owned();
    let mut sender = host_sender(&h);
    sender.fail_store = Some(h.store.clone());
    let error = h
        .session
        .send_transaction(&mut operation, &sender, send_options(&h))
        .unwrap_err();
    assert_eq!(error.transaction_hash, Some(B256::repeat_byte(0x71)));
    assert!(error.to_string().contains("do not resend"));
    h.store.fail_writes.store(false, Ordering::SeqCst);
    let state = h.session.snapshot().unwrap();
    assert!(state.operations[&id].transaction_hash.is_none());
    assert!(state.notes[&h.commitment].reserved_by.is_some());
    assert!(h
        .session
        .send_transaction(&mut operation, &sender, send_options(&h))
        .is_err());
    assert_eq!(sender.calls.lock().unwrap().len(), 1);
    let mut recovered = h.session.resume(&id, Some(&Backend)).unwrap();
    recovered
        .track_transaction(error.transaction_hash.unwrap())
        .unwrap();
}
#[test]
fn managed_host_send_rejects_other_session_before_externalizing() {
    let h = synced();
    let other = synced();
    let mut operation = h
        .session
        .prepare_transfer(transfer(&h))
        .unwrap()
        .prove(&Backend, false)
        .unwrap();
    let sender = host_sender(&h);
    assert!(other
        .session
        .send_transaction(&mut operation, &sender, send_options(&h))
        .unwrap_err()
        .message
        .contains("another session"));
    assert!(sender.calls.lock().unwrap().is_empty());
    assert!(!h.session.snapshot().unwrap().operations[operation.id()].externalized);
}

struct CancellationTransport {
    calls: Arc<std::sync::atomic::AtomicUsize>,
    offline: Arc<AtomicBool>,
}
impl crate::rpc::RpcTransport for CancellationTransport {
    fn send(&self, request: &serde_json::Value) -> crate::rpc::Result<serde_json::Value> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.offline.load(Ordering::SeqCst) {
            return Err(crate::rpc::Error::Transport("relay unavailable".into()));
        }
        assert_eq!(request["method"], "broadcaster_cancelTransaction");
        Ok(
            serde_json::json!({"jsonrpc":"2.0","id":request["id"],"result":{"id":request["params"][0]["id"],"state":"cancelled"}}),
        )
    }
}
#[test]
fn client_cancel_persists_ack_before_canonical_release_and_retries_without_relay() {
    use crate::broadcaster::*;
    let h = synced();
    let mut operation = h
        .session
        .prepare_transfer(transfer(&h))
        .unwrap()
        .prove(&Backend, false)
        .unwrap();
    let id = operation.id().to_owned();
    operation
        .calldata(h.session.wallet.owner_address())
        .unwrap();
    let config = Configuration {
        endpoint: "https://relay.example".into(),
        quote_signer: Address::repeat_byte(8),
        fee_recipient: Address::repeat_byte(9),
    };
    let token = sdk::CancellationToken::generate();
    let saved = sdk::PreparedBroadcasterState {
        cancellation_token: Some(token.clone()),
        endpoint: config.endpoint.clone(),
        signer: config.quote_signer,
        fee_recipient: config.fee_recipient,
        quote: SignedQuote {
            quote: Quote {
                schedule: Some(Schedule {
                    publish_after: "1".into(),
                    execute_before: "2".into(),
                    cancel_token_hash: token.commitment(),
                }),
                execution: Execution::Direct,
                token: Address::repeat_byte(1),
                fee_recipient: config.fee_recipient,
                fee_amount: "1".into(),
                deadline: "3".into(),
                max_gas: "100000".into(),
                request_hash: B256::repeat_byte(3),
            },
            signature: "unused cancellation signature".into(),
            request_hash_format: None,
            provenance_required: None,
        },
        intent_hash: B256::repeat_byte(3),
        sidecars: vec![],
        pre_send_refusal: None,
        attempted: true,
        submission_id: None,
        submitted_data: vec![],
        member_proof: None,
    };
    // Restore through the snapshot codec so the test exercises the same persistence boundary as restart.
    let mut state = h.session.snapshot().unwrap();
    let record = state.operations.get_mut(&id).unwrap();
    let mut snapshot = serde_json::to_value(&record.snapshot).unwrap();
    snapshot["broadcaster"] = serde_json::to_value(&saved).unwrap();
    record.snapshot = serde_json::from_value(snapshot).unwrap();
    record.broadcaster_id = Some(id.clone());
    h.session.commit(state).unwrap();
    let mut operation = h.session.resume(&id, Some(&Backend)).unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let offline = Arc::new(AtomicBool::new(false));
    let client = BroadcasterClient::new(
        config,
        CancellationTransport {
            calls: calls.clone(),
            offline: offline.clone(),
        },
    )
    .unwrap();
    assert!(client
        .cancel(&mut operation)
        .unwrap_err()
        .contains("recover"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut state = h.session.snapshot().unwrap();
    state
        .operations
        .get_mut(&id)
        .unwrap()
        .broadcaster_submission_id = Some("server-id".into());
    h.session.commit(state).unwrap();
    let nullifier = h.session.snapshot().unwrap().notes[&h.commitment].nullifier;
    h.chain.spent.lock().unwrap().insert(nullifier);
    assert!(client.cancel(&mut operation).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let state = h.session.snapshot().unwrap();
    assert!(state.operations[&id].broadcaster_cancelled);
    assert!(state.notes[&h.commitment].reserved_by.is_some());
    offline.store(true, Ordering::SeqCst);
    h.chain.spent.lock().unwrap().clear();
    h.chain.offline.store(true, Ordering::SeqCst);
    assert!(client.cancel(&mut operation).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    h.chain.offline.store(false, Ordering::SeqCst);
    // Reopen the journal after the durable acknowledgement, while the relay remains offline.
    operation = h.session.resume(&id, Some(&Backend)).unwrap();
    h.chain.reorg.store(true, Ordering::SeqCst);
    assert!(client.cancel(&mut operation).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    h.chain.reorg.store(false, Ordering::SeqCst);
    assert_eq!(
        client.cancel(&mut operation).unwrap().state,
        StatusState::Cancelled
    );
    assert_eq!(
        client.cancel(&mut operation).unwrap().state,
        StatusState::Cancelled
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(h.session.snapshot().unwrap().notes[&h.commitment]
        .reserved_by
        .is_none());
}

#[test]
fn managed_host_send_preserves_known_hash_on_host_error_without_resending() {
    let h = synced();
    let mut operation = h
        .session
        .prepare_transfer(transfer(&h))
        .unwrap()
        .prove(&Backend, false)
        .unwrap();
    let mut sender = host_sender(&h);
    sender.fail = true;
    sender.known_error_hash = Some(B256::repeat_byte(0x72));
    let error = h
        .session
        .send_transaction(&mut operation, &sender, send_options(&h))
        .unwrap_err();
    assert_eq!(error.transaction_hash, sender.known_error_hash);
    assert!(error.to_string().contains("do not resend"));
    assert!(h
        .session
        .send_transaction(&mut operation, &sender, send_options(&h))
        .is_err());
    assert_eq!(sender.calls.lock().unwrap().len(), 1);
    assert!(h.session.snapshot().unwrap().notes[&h.commitment]
        .reserved_by
        .is_some());
}
#[test]
fn managed_host_send_rejects_independent_worker_of_same_store() {
    let h = synced();
    let mut operation = h
        .session
        .prepare_transfer(transfer(&h))
        .unwrap()
        .prove(&Backend, false)
        .unwrap();
    let other = WalletSession::connect(
        h.session.invisi.clone(),
        h.session.wallet.clone(),
        h.session.store.clone(),
        h.session.source.clone(),
        h.session.scope.namespace.clone(),
    )
    .unwrap();
    let sender = host_sender(&h);
    assert!(other
        .send_transaction(&mut operation, &sender, send_options(&h))
        .unwrap_err()
        .message
        .contains("worker"));
    assert!(sender.calls.lock().unwrap().is_empty());
    assert!(!h.session.snapshot().unwrap().operations[operation.id()].externalized);
}

#[test]
fn explicit_import_and_collection_preserve_discovery_and_reservations() {
    let h = harness();
    let (_, _, path, root) = h.source.proofs.lock().unwrap()[&h.commitment];
    let input = NoteInput {
        note: h.note.clone(),
        tree_id: 1,
        leaf_index: 0,
        path,
        root,
    };
    h.session
        .import_notes(std::slice::from_ref(&input))
        .unwrap();
    let imported = h.session.snapshot().unwrap();
    assert!(imported.discovery_ranges.is_empty());
    assert!(imported.discovery_through.is_none());
    assert_eq!(imported.notes.len(), 1);
    assert_eq!(h.source.discovery_reads.load(Ordering::SeqCst), 0);
    let options = CollectionOptions {
        deadline: 2_000_000_100,
    };
    assert!(h
        .session
        .prepare_collection(
            sdk::word_address(h.note.token_address).unwrap(),
            h.session.wallet.owner_address(),
            &[h.commitment, h.commitment],
            options
        )
        .is_err());
    let _op = h
        .session
        .prepare_collection(
            sdk::word_address(h.note.token_address).unwrap(),
            h.session.wallet.owner_address(),
            &[h.commitment],
            options,
        )
        .unwrap();
    let reservation = h.session.snapshot().unwrap().notes[&h.commitment]
        .reserved_by
        .clone();
    assert!(reservation.is_some());
    h.session
        .import_notes(std::slice::from_ref(&input))
        .unwrap();
    assert_eq!(
        h.session.snapshot().unwrap().notes[&h.commitment].reserved_by,
        reservation
    );
    h.chain
        .spent
        .lock()
        .unwrap()
        .insert(imported.notes[&h.commitment].nullifier);
    h.session
        .import_notes(std::slice::from_ref(&input))
        .unwrap();
    h.chain.spent.lock().unwrap().clear();
    h.session.import_notes(&[input]).unwrap();
    assert!(h.session.snapshot().unwrap().notes[&h.commitment].spent);
}

#[test]
fn explicit_import_rejects_bad_openings_atomically() {
    let h = harness();
    let (_, _, path, root) = h.source.proofs.lock().unwrap()[&h.commitment];
    let mut input = NoteInput {
        note: h.note.clone(),
        tree_id: 1,
        leaf_index: 0,
        path,
        root,
    };
    input.note.owner_address = U256::from(1);
    assert!(h.session.import_notes(&[input]).is_err());
    assert_eq!(h.session.snapshot().unwrap().revision, 0);
}

#[test]
fn explicit_import_is_atomic_on_membership_failure_and_revision_race() {
    let h = harness();
    let (_, _, path, root) = h.source.proofs.lock().unwrap()[&h.commitment];
    let input = NoteInput {
        note: h.note.clone(),
        tree_id: 1,
        leaf_index: 0,
        path,
        root,
    };
    h.source
        .proofs
        .lock()
        .unwrap()
        .get_mut(&h.commitment)
        .unwrap()
        .1 = 1;
    assert!(h
        .session
        .import_notes(std::slice::from_ref(&input))
        .is_err());
    assert_eq!(h.session.snapshot().unwrap().revision, 0);
    h.source
        .proofs
        .lock()
        .unwrap()
        .get_mut(&h.commitment)
        .unwrap()
        .1 = 0;
    let concurrent = h.session.clone();
    *h.source.membership_hook.lock().unwrap() = Some(Box::new(move || {
        concurrent.commit(concurrent.snapshot().unwrap()).unwrap();
    }));
    assert!(h.session.import_notes(&[input]).is_err());
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.revision, 1);
    assert!(state.notes.is_empty());
}

#[test]
fn collection_default_deadline_is_frozen_from_construction_time() {
    let h = harness();
    let (_, _, path, root) = h.source.proofs.lock().unwrap()[&h.commitment];
    h.session
        .import_notes(&[NoteInput {
            note: h.note.clone(),
            tree_id: 1,
            leaf_index: 0,
            path,
            root,
        }])
        .unwrap();
    h.session
        .prepare_collection(
            sdk::word_address(h.note.token_address).unwrap(),
            h.session.wallet.owner_address(),
            &[h.commitment],
            CollectionOptions::default(),
        )
        .unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(
        state.operations.values().next().unwrap().deadline,
        block(10).timestamp + 300
    );
}

#[test]
fn explicit_import_authenticates_fresh_membership_without_supplied_path() {
    let h = harness();
    let input = NoteInput {
        note: h.note.clone(),
        tree_id: 1,
        leaf_index: 0,
        path: [U256::from(999); 16],
        root: U256::ZERO,
    };
    h.session.import_notes(&[input]).unwrap();
    let (_, _, expected_path, expected_root) = h.source.proofs.lock().unwrap()[&h.commitment];
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.notes[&h.commitment].input.path, expected_path);
    assert_eq!(state.notes[&h.commitment].input.root, expected_root);
}

#[test]
fn resume_uses_host_provenance_factory_without_mutating_on_resolution_failure() {
    let mut h = synced();
    let operation = h.session.prepare_transfer(transfer(&h)).unwrap();
    let id = operation.id().to_owned();
    let revision = h.session.snapshot().unwrap().revision;
    h.session.invisi.provenance_factory = Some(Arc::new(|scope| {
        assert_eq!(scope, context());
        Err("host provenance unavailable".into())
    }));
    assert_eq!(
        h.session.resume(&id, None).unwrap_err().to_string(),
        "host provenance unavailable"
    );
    assert_eq!(h.session.snapshot().unwrap().revision, revision);
    operation.abandon().unwrap();
}

fn shield_receipt_logs(
    token: U256,
    payer: Address,
    amount: U256,
    deadline: U256,
    deliveries: Vec<abi::Delivery>,
    insertion: P::CommitmentsInserted,
) -> Vec<CanonicalLog> {
    let token = sdk::word_address(token).unwrap();
    let params = abi::CrossTreeTransactParams {
        token,
        sources: vec![],
        nullifiers: vec![],
        noteCommitments: insertion.commitments.clone(),
        withdrawalAddress: Address::ZERO,
        withdrawalAmount: U256::ZERO,
        deadline,
        feeRecipient: Address::ZERO,
        feeAmount: U256::ZERO,
    };
    let id = crate::protocol::note_operation_id(
        context().chain_id,
        sdk::word_address(context().protocol_address).unwrap(),
        0,
        &params,
        payer,
        amount,
        &deliveries,
    )
    .unwrap();
    let operation = P::NoteOperation {
        operationId: id,
        token,
        kind: 0,
        outputCount: U256::from(deliveries.len()),
        deadline,
        feeRecipient: Address::ZERO,
        feeAmount: U256::ZERO,
    };
    let deposit = P::PublicDeposit {
        operationId: id,
        token,
        payer,
        amount,
    };
    let mut packed = vec![];
    for d in deliveries {
        packed.extend_from_slice(&(d.ciphertext.len() as u16).to_be_bytes());
        packed.extend_from_slice(&d.ciphertext);
        packed.extend_from_slice(&d.clue);
    }
    let outputs = P::NoteOutputs {
        operationId: id,
        treeId: insertion.treeId,
        startLeafIndex: insertion.startLeafIndex,
        packedDeliveries: packed.into(),
    };
    vec![
        log(&operation, 0),
        log(&deposit, 1),
        log(&insertion, 2),
        log(&outputs, 3),
    ]
}

#[test]
#[ignore = "deterministic pipeline benchmark; run explicitly with --ignored --nocapture"]
fn benchmark_wallet_history_pipeline() {
    for use_public in [false, true] {
        for note_block in [10, 120] {
            let h = harness();
            h.source.indexed_height.store(127, Ordering::SeqCst);
            h.chain.height.store(127, Ordering::SeqCst);
            h.source.receipt.lock().unwrap().block = block(note_block);
            h.source.read_latency_ms.store(2, Ordering::SeqCst);
            let session = if use_public {
                use crate::public_history::*;
                h.session
                    .clone()
                    .with_public_history(Arc::new(
                        PublicHistory::new(
                            Arc::new(
                                PublicHistoryStore::new(
                                    Arc::new(MemoryAtomicRecords::default()),
                                    Retention::default(),
                                )
                                .unwrap(),
                            ),
                            PublicHistoryScope {
                                chain_id: context().chain_id,
                                protocol_address: sdk::word_address(context().protocol_address)
                                    .unwrap(),
                                runtime_code_hash: B256::with_last_byte(42),
                                deployment_block: 0,
                            },
                            h.source.clone(),
                        )
                        .unwrap(),
                    ))
                    .unwrap()
            } else {
                h.session.clone()
            };
            for label in ["cold", "warm"] {
                let indexed = h.source.indexed_reads.load(Ordering::SeqCst);
                let headers = h.source.block_reads.load(Ordering::SeqCst);
                let discovery = h.source.discovery_reads.load(Ordering::SeqCst);
                let receipts = h.source.receipt_reads.load(Ordering::SeqCst);
                let membership = h.source.membership_reads.load(Ordering::SeqCst);
                let consumption = h.chain.nullifier_reads.load(Ordering::SeqCst);
                let revision = session.snapshot().unwrap().revision;
                let start = std::time::Instant::now();
                session
                    .scan(
                        &AppDecryptor::default(),
                        ScanOptions {
                            page_size: 16,
                            ..Default::default()
                        },
                    )
                    .unwrap();
                let state = session.snapshot().unwrap();
                assert!(state.credit_replay_from.is_none());
                assert_eq!(state.discovery_through.as_ref().unwrap().number, 127);
                assert!(state.notes.contains_key(&h.commitment));
                println!("wallet_history public={use_public} note_block={note_block} {label} elapsed_us={} indexed_reads={} block_reads={} discovery_reads={} receipt_reads={} membership_reads={} consumption_reads={} private_commits={}",
                    start.elapsed().as_micros(),h.source.indexed_reads.load(Ordering::SeqCst)-indexed,
                    h.source.block_reads.load(Ordering::SeqCst)-headers,h.source.discovery_reads.load(Ordering::SeqCst)-discovery,
                    h.source.receipt_reads.load(Ordering::SeqCst)-receipts,h.source.membership_reads.load(Ordering::SeqCst)-membership,
                    h.chain.nullifier_reads.load(Ordering::SeqCst)-consumption,state.revision-revision);
            }
        }
    }
}

#[test]
fn repeated_complete_scan_has_no_history_download_or_credit_replay_and_still_checks_consumption() {
    let h = harness();
    h.session
        .scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let before = h.source.discovery_reads.load(Ordering::SeqCst);
    let nf = h.session.snapshot().unwrap().notes[&h.commitment].nullifier;
    h.chain.spent.lock().unwrap().insert(nf);
    h.session
        .scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(h.source.discovery_reads.load(Ordering::SeqCst), before);
    assert!(state.credit_replay_from.is_none());
    assert!(state.notes[&h.commitment].spent);
}

#[test]
fn scan_state_reads_are_hash_scoped_and_never_reused_across_invocations() {
    let h = harness();
    h.source.indexed_height.store(127, Ordering::SeqCst);
    h.chain.height.store(127, Ordering::SeqCst);
    h.source.receipt.lock().unwrap().block = block(120);
    let before = h.chain.nullifier_reads.load(Ordering::SeqCst);
    h.session
        .scan(
            &AppDecryptor::default(),
            ScanOptions {
                page_size: 16,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        h.chain.nullifier_reads.load(Ordering::SeqCst) - before,
        1,
        "one immutable numeric-block state read per scan"
    );
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.observed_through, Some(block(127)));
    let nf = state.notes[&h.commitment].nullifier;
    h.chain.spent.lock().unwrap().insert(nf);
    h.session
        .scan(&AppDecryptor::default(), ScanOptions::default())
        .unwrap();
    assert!(h.session.snapshot().unwrap().notes[&h.commitment].spent);
    assert_eq!(
        h.chain.nullifier_reads.load(Ordering::SeqCst) - before,
        2,
        "a new scan reads consumption again"
    );
    h.source.fork.store(true, Ordering::SeqCst);
    assert!(
        h.session
            .scan(&AppDecryptor::default(), ScanOptions::default())
            .is_err(),
        "same-height fork cannot reuse numeric reads"
    );
}

#[test]
fn scan_rejects_observation_behind_discovery_target_before_private_commit() {
    let h = harness();
    h.source.indexed_height.store(20, Ordering::SeqCst);
    let before = h.session.snapshot().unwrap().revision;
    assert!(h
        .session
        .scan(&AppDecryptor::default(), ScanOptions::default())
        .is_err());
    assert_eq!(h.session.snapshot().unwrap().revision, before);
}

#[test]
#[ignore = "credit replay pipeline benchmark; run explicitly with --ignored --nocapture"]
fn benchmark_credit_replay_pipeline() {
    reverse_credit_discovery_case(false, true);
}

#[test]
fn inventory_only_discards_preparation_material_and_fetches_it_lazily() {
    let h = harness();
    h.chain.preparation_enabled.store(true, Ordering::SeqCst);
    h.session
        .refresh(RefreshOptions::from_block(0))
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    assert!(h.session.snapshot().unwrap().preparation_snapshot.is_some());
    *h.chain.nonce_hook.lock().unwrap() = Some(Box::new(|| {
        panic!("inventory refresh fetched transaction nonce")
    }));
    h.session
        .refresh_with_behavior(
            RefreshOptions::from_block(10),
            RefreshBehavior {
                inventory_only: true,
            },
        )
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    assert!(h.session.snapshot().unwrap().preparation_snapshot.is_none());
    h.chain.nonce_hook.lock().unwrap().take();
    // Preparation has an online fallback after material was deliberately discarded.
    assert!(h.session.prepare_transfer(transfer(&h)).is_ok());
}

#[test]
fn inventory_only_rechecks_consumption_on_every_refresh_and_rejects_reorg() {
    let h = harness();
    for spent in [false, true, false] {
        if spent {
            h.chain
                .spent
                .lock()
                .unwrap()
                .insert(sdk::field_word(h.note.nullifier().unwrap()));
        } else {
            h.chain.spent.lock().unwrap().clear();
        }
        h.session
            .refresh_with_behavior(
                RefreshOptions::from_block(0),
                RefreshBehavior {
                    inventory_only: true,
                },
            )
            .unwrap()
            .decrypt(&AppDecryptor::default())
            .unwrap();
        assert_eq!(
            h.session.snapshot().unwrap().notes[&h.commitment].spent,
            spent
        );
    }
    let pending = h
        .session
        .refresh_with_behavior(
            RefreshOptions::from_block(10),
            RefreshBehavior {
                inventory_only: true,
            },
        )
        .unwrap();
    let before = h.session.snapshot().unwrap().revision;
    h.chain.reorg.store(true, Ordering::SeqCst);
    assert!(pending.decrypt(&AppDecryptor::default()).is_err());
    assert_eq!(h.session.snapshot().unwrap().revision, before);
}

#[test]
fn inventory_only_preparation_lazily_replaces_expired_selected_path() {
    let h = harness();
    h.session
        .refresh_with_behavior(
            RefreshOptions::from_block(0),
            RefreshBehavior {
                inventory_only: true,
            },
        )
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    let mut path = [U256::ZERO; 16];
    path[0] = U256::from(123);
    let root = sdk::merkle_root(h.note.commitment().unwrap(), 0, &path).unwrap();
    h.chain.roots.lock().unwrap().clear();
    h.chain.roots.lock().unwrap().insert(sdk::field_word(root));
    h.source
        .proofs
        .lock()
        .unwrap()
        .insert(h.commitment, (1, 0, path, root));
    let before = h.source.membership_reads.load(Ordering::SeqCst);
    assert!(h.session.prepare_transfer(transfer(&h)).is_ok());
    assert_eq!(h.source.membership_reads.load(Ordering::SeqCst), before + 1);
}

#[test]
fn inventory_only_preserves_primary_deployment_identity_gate() {
    let h = harness();
    let pending = h
        .session
        .refresh_with_behavior(
            RefreshOptions::from_block(0),
            RefreshBehavior {
                inventory_only: true,
            },
        )
        .unwrap();
    h.chain.changed_context.store(true, Ordering::SeqCst);
    assert!(pending.decrypt(&AppDecryptor::default()).is_err());
    assert_eq!(h.session.snapshot().unwrap().revision, 0);
}

#[test]
fn inventory_only_deduplicates_roles_and_rechecks_historical_consumed_credit_revocation() {
    let h = harness();
    let identity = sdk::address_word(h.session.wallet.owner_address());
    let delivery = CreditDeliveryState {
        note: crate::credit::CreditState {
            context: context(),
            token_address: h.note.token_address,
            owner_wallet_identity: identity,
            spender_wallet_identity: identity,
            grant_id: 1,
            nonce: U256::from(74),
            expiry: 2_100_000_000,
            credit_shared_key: U256::from(75),
            policy: Default::default(),
            usage: Default::default(),
            available_credit: U256::from(400),
            unlimited: false,
            payload: vec![],
        },
        owner_receiving_keys: h.session.wallet.receiving_keys().clone(),
        spender_receiving_keys: h.session.wallet.receiving_keys().clone(),
    };
    let commitment = sdk::field_word(delivery.note.commitment().unwrap());
    let nullifier = sdk::field_word(delivery.note.nullifier().unwrap());
    let path = [U256::ZERO; 16];
    let root = sdk::merkle_root(delivery.note.commitment().unwrap(), 0, &path).unwrap();
    let mut state = h.session.snapshot().unwrap();
    for role in [CreditRole::Owner, CreditRole::Spender] {
        state.credits.insert(
            credit_key(commitment, role),
            StoredCredit {
                delivery: delivery.clone(),
                commitment,
                nullifier,
                tree_id: 2,
                leaf_index: 0,
                path,
                root,
                block: block(10),
                transaction_hash: B256::repeat_byte(9),
                role,
                consumed: true,
                status: 1,
                revoked: false,
                reserved_by: None,
            },
        );
    }
    h.session.commit(state).unwrap();
    h.chain.spent.lock().unwrap().insert(nullifier);
    for revoked in [false, true, false] {
        h.chain.revoked.store(revoked, Ordering::SeqCst);
        let nullifier_before = h.chain.nullifier_reads.load(Ordering::SeqCst);
        let revocation_before = h.chain.revocation_reads.load(Ordering::SeqCst);
        h.session
            .refresh_with_behavior(
                RefreshOptions::from_block(10),
                RefreshBehavior {
                    inventory_only: true,
                },
            )
            .unwrap()
            .decrypt(&AppDecryptor::default())
            .unwrap();
        let state = h.session.snapshot().unwrap();
        assert!(state
            .credits
            .values()
            .all(|c| c.consumed && c.revoked == revoked));
        assert_eq!(
            h.chain.nullifier_reads.load(Ordering::SeqCst) - nullifier_before,
            2
        );
        assert_eq!(
            h.chain.revocation_reads.load(Ordering::SeqCst) - revocation_before,
            1
        );
    }
}

#[test]
fn inventory_read_error_cancellation_and_mid_read_reorg_never_commit() {
    for failure in ["read", "cancel", "reorg"] {
        let h = synced();
        let before = h.session.snapshot().unwrap().revision;
        let pending = h
            .session
            .refresh_with_behavior(
                RefreshOptions::from_block(10),
                RefreshBehavior {
                    inventory_only: true,
                },
            )
            .unwrap();
        let cancel = crate::public_history::CancellationToken::default();
        let cancel_for_hook = cancel.clone();
        let chain = h.chain.clone();
        *h.chain.nullifier_hook.lock().unwrap() = Some(Box::new(move || match failure {
            "read" => chain.offline.store(true, Ordering::SeqCst),
            "cancel" => cancel_for_hook.cancel(),
            "reorg" => chain.reorg.store(true, Ordering::SeqCst),
            _ => unreachable!(),
        }));
        if failure == "cancel" {
            assert!(h
                .session
                .scan_with_progress(
                    &AppDecryptor::default(),
                    ScanOptions::default(),
                    &cancel,
                    |_| Ok(())
                )
                .is_err());
        } else {
            assert!(pending.decrypt(&AppDecryptor::default()).is_err());
        }
        h.chain.offline.store(false, Ordering::SeqCst);
        h.chain.reorg.store(false, Ordering::SeqCst);
        assert_eq!(h.session.snapshot().unwrap().revision, before);
    }
}

#[test]
#[ignore = "inventory/preparation request and local-time benchmark; run with --ignored --nocapture"]
fn benchmark_wallet_state_refresh_materialization() {
    for size in [1, 8, 32, 128, 256] {
        for inventory_only in [false, true] {
            let h = harness();
            h.chain.preparation_enabled.store(true, Ordering::SeqCst);
            let mut state = h.session.snapshot().unwrap();
            for index in 0..size {
                let mut note = h.note.clone();
                note.nonce = U256::from(index + 500);
                let commitment = sdk::field_word(note.commitment().unwrap());
                let path = [U256::ZERO; 16];
                let root = sdk::merkle_root(note.commitment().unwrap(), 0, &path).unwrap();
                h.chain.roots.lock().unwrap().insert(sdk::field_word(root));
                state.notes.insert(
                    commitment,
                    StoredNote {
                        input: NoteInput {
                            note: note.clone(),
                            tree_id: (index + 2) as u64,
                            leaf_index: 0,
                            path,
                            root,
                        },
                        commitment,
                        nullifier: sdk::field_word(note.nullifier().unwrap()),
                        block: block(10),
                        transaction_hash: B256::repeat_byte(9),
                        spent: false,
                        reserved_by: None,
                    },
                );
            }
            h.session.commit(state).unwrap();
            let started = std::time::Instant::now();
            h.session
                .refresh_with_behavior(
                    RefreshOptions::from_block(10),
                    RefreshBehavior { inventory_only },
                )
                .unwrap()
                .decrypt(&AppDecryptor::default())
                .unwrap();
            let elapsed = started.elapsed();
            // The fixture's canonical receipt contributes one additional Note.
            let state = h.session.snapshot().unwrap();
            assert_eq!(state.notes.len(), size + 1);
            assert_eq!(state.preparation_snapshot.is_some(), !inventory_only);
            assert_eq!(h.chain.nullifier_reads.load(Ordering::SeqCst), size + 1);
            assert_eq!(
                h.chain.nonce_reads.load(Ordering::SeqCst),
                usize::from(!inventory_only)
            );
            println!("wallet_notes={} inventory_only={inventory_only} nullifiers={} root_reads={} nonce_reads={} membership_paths={} membership_batches={} local_us={}",size+1,h.chain.nullifier_reads.load(Ordering::SeqCst),h.chain.root_reads.load(Ordering::SeqCst),h.chain.nonce_reads.load(Ordering::SeqCst),h.source.membership_reads.load(Ordering::SeqCst),h.source.membership_batches.load(Ordering::SeqCst),elapsed.as_micros());
        }
    }
}

#[test]
fn online_refresh_reauthenticates_same_block_cached_root_acceptance() {
    let h = harness();
    h.source.receipt.lock().unwrap().block = block(5);
    h.chain.preparation_enabled.store(true, Ordering::SeqCst);
    h.session
        .refresh(RefreshOptions::from_block(0))
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    let mut state = h.session.snapshot().unwrap();
    let note = state.notes.get_mut(&h.commitment).unwrap();
    note.input.path[0] = U256::from(999);
    note.input.root = sdk::merkle_root(h.note.commitment().unwrap(), 0, &note.input.path).unwrap();
    let forged = sdk::field_word(note.input.root);
    state.preparation_snapshot.as_mut().unwrap().facts.roots = vec![(1, forged, true)];
    h.session.commit(state).unwrap();
    let reads = h.source.membership_reads.load(Ordering::SeqCst);
    h.session
        .refresh(RefreshOptions::from_block(10))
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    assert_ne!(
        sdk::field_word(
            h.session.snapshot().unwrap().notes[&h.commitment]
                .input
                .root
        ),
        forged
    );
    assert_eq!(h.source.membership_reads.load(Ordering::SeqCst), reads + 1);
}

fn import_private_note_above_index(h: &Harness) -> B256 {
    h.chain.height.store(20, Ordering::SeqCst);
    let mut note = h.note.clone();
    note.nonce += U256::from(1);
    let commitment = sdk::field_word(note.commitment().unwrap());
    let path = [U256::ZERO; 16];
    let root = sdk::merkle_root(note.commitment().unwrap(), 0, &path).unwrap();
    h.chain.roots.lock().unwrap().insert(sdk::field_word(root));
    h.source
        .proofs
        .lock()
        .unwrap()
        .insert(commitment, (2, 0, path, root));
    h.session
        .import_notes(&[NoteInput {
            note,
            tree_id: 2,
            leaf_index: 0,
            path,
            root,
        }])
        .unwrap();
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.observed_through, Some(block(20)));
    assert_eq!(state.notes[&commitment].block, block(20));
    assert_eq!(h.source.indexed_height.load(Ordering::SeqCst), 10);
    commitment
}

#[test]
fn inventory_only_fences_private_observation_if_fork_occurs_after_staging() {
    let h = synced();
    let imported = import_private_note_above_index(&h);
    let pending = h
        .session
        .refresh_with_behavior(
            RefreshOptions::from_block(10),
            RefreshBehavior {
                inventory_only: true,
            },
        )
        .unwrap();
    let before = serde_json::to_value(h.session.snapshot().unwrap()).unwrap();
    h.chain.fork_from.store(20, Ordering::SeqCst);
    h.chain.height.store(21, Ordering::SeqCst);
    assert!(pending.decrypt(&AppDecryptor::default()).is_err());
    assert_eq!(
        serde_json::to_value(h.session.snapshot().unwrap()).unwrap(),
        before
    );
    assert!(h.session.snapshot().unwrap().notes.contains_key(&imported));
}

#[test]
fn empty_scan_fences_private_observation_outside_completed_discovery() {
    let h = synced();
    import_private_note_above_index(&h);
    let before = serde_json::to_value(h.session.snapshot().unwrap()).unwrap();
    let discovery = h.source.discovery_reads.load(Ordering::SeqCst);
    h.chain.fork_from.store(20, Ordering::SeqCst);
    h.chain.height.store(21, Ordering::SeqCst);
    assert!(h
        .session
        .scan(&AppDecryptor::default(), ScanOptions::default())
        .is_err());
    assert_eq!(h.source.discovery_reads.load(Ordering::SeqCst), discovery);
    assert_eq!(
        serde_json::to_value(h.session.snapshot().unwrap()).unwrap(),
        before
    );
}

struct PeriodRolloverRelay {
    base: SessionCreditRelay,
    chain: Arc<Chain>,
    requirements: std::sync::atomic::AtomicUsize,
    cross_before_submit: bool,
}
impl sdk::PreparedBroadcaster for PeriodRolloverRelay {
    fn provenance_mode(&self) -> Option<()> {
        None
    }
    fn configuration(&self) -> crate::broadcaster::Configuration {
        self.base.configuration()
    }
    fn fee(&self, token: Address, data: Option<&[u8]>) -> Result<crate::broadcaster::Fee> {
        self.base.fee(token, data)
    }
    fn quote(
        &self,
        data: &[u8],
        chain_id: u64,
        protocol: Address,
        now: u64,
        sidecars: &[crate::provenance::ProofSidecar],
    ) -> Result<crate::broadcaster::VerifiedQuote> {
        self.base.quote(data, chain_id, protocol, now, sidecars)
    }
    fn submission_requirements(&self, quote: &crate::broadcaster::VerifiedQuote) -> Result<bool> {
        let round = self.requirements.fetch_add(1, Ordering::SeqCst);
        // Session validates once before journaling; direct submission validates again afterward.
        if self.cross_before_submit && round == 1 {
            self.chain.height.store(73_600, Ordering::SeqCst);
        }
        self.base.submission_requirements(quote)
    }
    fn submit(
        &self,
        data: &[u8],
        quote: &crate::broadcaster::VerifiedQuote,
        sidecars: &[crate::provenance::ProofSidecar],
    ) -> Result<crate::broadcaster::Status> {
        self.base.submit(data, quote, sidecars)
    }
}

#[test]
fn credit_period_rejection_cannot_be_retried_as_uncertain_but_transport_loss_can() {
    for cross_before_submit in [true, false] {
        let h = harness();
        let alice = wallet(1);
        let bob = wallet(2);
        let delivery = CreditDeliveryState {
            note: crate::credit::CreditState {
                context: context(),
                token_address: h.note.token_address,
                spender_wallet_identity: sdk::address_word(bob.owner_address()),
                owner_wallet_identity: sdk::address_word(alice.owner_address()),
                grant_id: 2,
                nonce: U256::from(74),
                expiry: 2_100_000_000,
                credit_shared_key: U256::from(75),
                policy: Default::default(),
                usage: Default::default(),
                available_credit: U256::from(400),
                unlimited: false,
                payload: vec![],
            },
            owner_receiving_keys: alice.receiving_keys().clone(),
            spender_receiving_keys: bob.receiving_keys().clone(),
        };
        let prepared = h
            .session
            .invisi
            .prepare_create_credit_with_initial_payment(
                &alice,
                delivery,
                Some(sdk::InitialCreditPayment {
                    amount: U256::from(7),
                    net_amount: None,
                    payload: vec![],
                }),
                2_000_172_800,
                sdk::Fee::default(),
            )
            .unwrap();
        let mut operation = h
            .session
            .register(ManagedPrepared::Credit(prepared))
            .unwrap();
        let relay = Arc::new(PeriodRolloverRelay {
            base: SessionCreditRelay {
                requests: Default::default(),
                lookup_mode: 0.into(),
                attempts: 0.into(),
            },
            chain: h.chain.clone(),
            requirements: 0.into(),
            cross_before_submit,
        });
        operation
            .quote_for_broadcaster(
                relay.clone(),
                &sdk::BroadcasterOptions {
                    max_fee_amount: Some(U256::from(100)),
                    ..Default::default()
                },
            )
            .unwrap();
        let request = operation.export_wallet_request("period").unwrap();
        let response =
            serde_json::from_value(crate::wallet::execute(&key(1), &request.as_value()).unwrap())
                .unwrap();
        let mut operation = operation
            .with_wallet_response(&response)
            .unwrap()
            .prove(&Backend, false)
            .unwrap();
        let id = operation.id().to_owned();
        let error = operation
            .submit_for_broadcaster(relay.as_ref())
            .unwrap_err();
        if cross_before_submit {
            assert!(error.starts_with("CREDIT_PERIOD_CHANGED:"), "{error}");
        } else {
            assert!(error.contains("uncertain"), "{error}");
        }
        drop(operation);
        h.chain.height.store(73_600, Ordering::SeqCst);
        let mut resumed = h.session.resume(&id, Some(&Backend)).unwrap();
        if cross_before_submit {
            for _ in 0..2 {
                assert!(resumed
                    .submit_for_broadcaster(relay.as_ref())
                    .unwrap_err()
                    .starts_with("CREDIT_PERIOD_CHANGED:"));
            }
            assert_eq!(relay.base.attempts.load(Ordering::SeqCst), 0);
            h.session.abandon_operation(&id, None).unwrap();
        } else {
            assert_eq!(
                resumed.submit_for_broadcaster(relay.as_ref()).unwrap().id,
                "server-owned"
            );
            assert_eq!(relay.base.attempts.load(Ordering::SeqCst), 2);
        }
    }
}

type RefusalReplies = Arc<Mutex<std::collections::VecDeque<serde_json::Value>>>;

struct RefusalRpcTransport {
    base: ClientQuoteTransport,
    replies: RefusalReplies,
    fail_store: Option<Arc<GasGuardStore>>,
}
impl crate::rpc::RpcTransport for RefusalRpcTransport {
    fn send(&self, request: &serde_json::Value) -> crate::rpc::Result<serde_json::Value> {
        if request["method"] == "broadcaster_submitTransaction"
            || request["method"] == "broadcaster_getTransactionStatus"
        {
            let reply = self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected extra submission");
            if reply.is_null() {
                return Err(crate::rpc::Error::Transport("lost RPC response".into()));
            }
            if let Some(result) = reply.get("result") {
                return Ok(serde_json::json!({"jsonrpc":"2.0","id":request["id"],"result":result}));
            }
            if let Some(store) = &self.fail_store {
                store.fail_writes.store(true, Ordering::SeqCst);
            }
            return Ok(serde_json::json!({"jsonrpc":"2.0","id":request["id"],"error":reply}));
        }
        self.base.send(request)
    }
}
fn refusal_client(
    h: &Harness,
    reply: serde_json::Value,
    fail_store: bool,
) -> (
    crate::broadcaster::BroadcasterClient<RefusalRpcTransport>,
    RefusalReplies,
) {
    let relay = Arc::new(SessionCreditRelay {
        requests: Default::default(),
        lookup_mode: 0.into(),
        attempts: 0.into(),
    });
    let replies = Arc::new(Mutex::new(std::collections::VecDeque::from([reply])));
    let client = crate::broadcaster::BroadcasterClient::new(
        sdk::PreparedBroadcaster::configuration(relay.as_ref()),
        RefusalRpcTransport {
            base: ClientQuoteTransport {
                relay,
                chain: h.chain.clone(),
            },
            replies: replies.clone(),
            fail_store: fail_store.then(|| h.store.clone()),
        },
    )
    .unwrap();
    (client, replies)
}
fn refusal_credit_operation(h: &Harness, session: &WalletSession, kind: &str) -> Operation {
    let owner = session.wallet();
    let deadline = h.chain.snapshot().unwrap().timestamp + 172_800;
    let delivery = CreditDeliveryState {
        note: crate::credit::CreditState {
            context: context(),
            token_address: h.note.token_address,
            spender_wallet_identity: sdk::address_word(owner.owner_address()),
            owner_wallet_identity: sdk::address_word(owner.owner_address()),
            grant_id: if kind == "initial" { 2 } else { 1 },
            nonce: U256::from(74),
            expiry: 2_100_000_000,
            credit_shared_key: U256::from(75),
            policy: Default::default(),
            usage: Default::default(),
            available_credit: U256::from(400),
            unlimited: false,
            payload: vec![],
        },
        owner_receiving_keys: owner.receiving_keys().clone(),
        spender_receiving_keys: owner.receiving_keys().clone(),
    };
    let prepared = if kind == "initial" {
        session
            .invisi
            .prepare_create_credit_with_initial_payment(
                owner,
                delivery,
                Some(sdk::InitialCreditPayment {
                    amount: U256::from(7),
                    net_amount: None,
                    payload: vec![],
                }),
                deadline,
                sdk::Fee::default(),
            )
            .unwrap()
    } else {
        let commitment = sdk::field_word(delivery.note.commitment().unwrap());
        let nullifier = sdk::field_word(delivery.note.nullifier().unwrap());
        let path = [U256::ZERO; 16];
        let root = sdk::merkle_root(delivery.note.commitment().unwrap(), 0, &path).unwrap();
        h.chain.roots.lock().unwrap().insert(sdk::field_word(root));
        let mut state = session.snapshot().unwrap();
        state.credits.insert(
            credit_key(commitment, CreditRole::Spender),
            StoredCredit {
                delivery: delivery.clone(),
                commitment,
                nullifier,
                tree_id: 2,
                leaf_index: 0,
                path,
                root,
                block: block(10),
                transaction_hash: B256::repeat_byte(9),
                role: CreditRole::Spender,
                consumed: false,
                status: 1,
                revoked: false,
                reserved_by: None,
            },
        );
        session.commit(state).unwrap();
        session
            .invisi
            .prepare_draw_credit_explicit(
                owner,
                vec![sdk::CreditInput {
                    payload: None,
                    delivery,
                    tree_id: 2,
                    leaf_index: 0,
                    path,
                    root,
                    debit: U256::from(7),
                }],
                &wallet(2),
                deadline,
                sdk::Fee::default(),
                vec![],
            )
            .unwrap()
    };
    session.register(ManagedPrepared::Credit(prepared)).unwrap()
}
fn quote_and_prove_refusal_operation(
    h: &Harness,
    mut operation: Operation,
    client: &crate::broadcaster::BroadcasterClient<RefusalRpcTransport>,
) -> Operation {
    client
        .quote(
            &mut operation,
            h.chain.clone(),
            &sdk::BroadcasterOptions {
                max_fee_amount: Some(U256::from(100)),
                ..Default::default()
            },
        )
        .unwrap();
    let request = operation.export_wallet_request("refusal-consent").unwrap();
    let response =
        serde_json::from_value(crate::wallet::execute(&key(1), &request.as_value()).unwrap())
            .unwrap();
    operation
        .with_wallet_response(&response)
        .unwrap()
        .prove(&Backend, false)
        .unwrap()
}
#[test]
fn structured_first_refusal_restores_managed_credit_across_encrypted_restart() {
    for kind in ["initial", "draw"] {
        for (code, reason) in [
            (-32024, "CREDIT_PERIOD_CHANGED"),
            (-32025, "INSUFFICIENT_EXECUTION_SLACK"),
            (-32026, "CREDIT_PERIOD_ENDING"),
        ] {
            let h = harness();
            // Ending-period recovery also crosses a UTC month boundary.
            if code == -32026 {
                h.chain.height.store(1_196_740, Ordering::SeqCst);
            }
            let store = Arc::new(
                EncryptedWalletStore::new(Arc::new(MemoryAtomicRecords::default()), [9; 32])
                    .unwrap(),
            );
            let connect = || {
                WalletSession::connect(
                    h.session.invisi.clone(),
                    h.session.wallet().clone(),
                    store.clone(),
                    h.source.clone(),
                    "refusal-restart",
                )
                .unwrap()
            };
            let session = connect();
            let (client, replies) = refusal_client(
                &h,
                serde_json::json!({"code":code,"message":format!("{reason}: refresh proof")}),
                false,
            );
            let operation = refusal_credit_operation(&h, &session, kind);
            let mut operation = quote_and_prove_refusal_operation(&h, operation, &client);
            let id = operation.id().to_owned();
            let error = client.submit(&mut operation, h.chain.as_ref()).unwrap_err();
            assert!(error.starts_with(&format!("{reason}:")), "{error}");
            assert!(!operation.broadcaster_state().unwrap().attempted);
            let revision = session.snapshot().unwrap().revision;
            assert!(
                operation
                    .calldata(session.wallet().owner_address())
                    .is_err(),
                "refused managed request still exports sendable calldata"
            );
            assert_eq!(session.snapshot().unwrap().revision, revision);
            assert!(client
                .submit(&mut operation, h.chain.as_ref())
                .unwrap_err()
                .starts_with(&format!("{reason}:")));
            assert_eq!(
                session.snapshot().unwrap().revision,
                revision,
                "retired request must not acquire a fresh send marker"
            );
            drop(operation);
            drop(session);
            h.chain.height.store(
                if code == -32026 { 1_196_800 } else { 73_600 },
                Ordering::SeqCst,
            );
            let session = connect();
            let state = session.snapshot().unwrap();
            let record = &state.operations[&id];
            assert!(!record.externalized);
            assert!(record.broadcaster_id.is_none());
            assert!(record.broadcaster_submission_id.is_none());
            assert!(record.transaction_hash.is_none());
            assert!(state
                .credits
                .values()
                .all(|credit| credit.reserved_by.as_deref() == Some(&id)));
            let mut resumed = session.resume(&id, Some(&Backend)).unwrap();
            assert!(!resumed.broadcaster_state().unwrap().attempted);
            assert!(client
                .submit(&mut resumed, h.chain.as_ref())
                .unwrap_err()
                .starts_with(&format!("{reason}:")));
            assert!(replies.lock().unwrap().is_empty());
            session.abandon_operation(&id, None).unwrap();
            assert!(session
                .snapshot()
                .unwrap()
                .credits
                .values()
                .all(|credit| credit.reserved_by.is_none()));
            let fresh = refusal_credit_operation(&h, &session, kind);
            assert!(fresh.export_wallet_authorization().is_ok());
        }
    }
}

#[test]
fn acknowledged_refusal_abandon_requires_canonical_unspent_scope_and_generation() {
    for failure in ["spent", "deployment", "reorg", "invalidated", "generation"] {
        let h = harness();
        let (client, _) = refusal_client(
            &h,
            serde_json::json!({"code":-32024,"message":"CREDIT_PERIOD_CHANGED: regenerate"}),
            false,
        );
        let operation = refusal_credit_operation(&h, &h.session, "draw");
        let mut operation = quote_and_prove_refusal_operation(&h, operation, &client);
        let id = operation.id().to_owned();
        assert!(client.submit(&mut operation, h.chain.as_ref()).is_err());
        let state = h.session.snapshot().unwrap();
        let generation = state.operations[&id].generation;
        match failure {
            "spent" => {
                h.chain
                    .spent
                    .lock()
                    .unwrap()
                    .insert(state.credits.values().next().unwrap().nullifier);
            }
            "deployment" => h.chain.changed_context.store(true, Ordering::SeqCst),
            "reorg" => h.chain.reorg.store(true, Ordering::SeqCst),
            "invalidated" => {
                let mut state = state.clone();
                state.invalidated = true;
                h.session.commit(state).unwrap();
            }
            _ => {}
        }
        let revision = h
            .store
            .inner
            .snapshot(&h.session.scope.key())
            .unwrap()
            .revision;
        assert!(
            h.session
                .abandon_operation(
                    &id,
                    Some(if failure == "generation" {
                        generation - 1
                    } else {
                        generation
                    })
                )
                .is_err(),
            "unsafe release for {failure}"
        );
        let after = h.store.inner.snapshot(&h.session.scope.key()).unwrap();
        assert_eq!(after.revision, revision);
        assert!(after
            .credits
            .values()
            .all(|credit| credit.reserved_by.as_deref() == Some(&id)));
    }
}

#[test]
fn prior_manual_export_retains_uncertainty_after_first_structured_relay_refusal() {
    let h = harness();
    let (client, replies) = refusal_client(
        &h,
        serde_json::json!({"code":-32025,"message":"INSUFFICIENT_EXECUTION_SLACK: refresh"}),
        false,
    );
    let operation = refusal_credit_operation(&h, &h.session, "initial");
    let mut operation = quote_and_prove_refusal_operation(&h, operation, &client);
    let id = operation.id().to_owned();
    operation.calldata(Address::ZERO).unwrap();
    let before = h.session.snapshot().unwrap();
    assert!(before.operations[&id].externalized);
    assert!(before.operations[&id].broadcaster_id.is_none());
    let error = client.submit(&mut operation, h.chain.as_ref()).unwrap_err();
    assert!(
        error.starts_with("INSUFFICIENT_EXECUTION_SLACK:"),
        "{error}"
    );
    let after = h.session.snapshot().unwrap();
    let record = &after.operations[&id];
    assert!(record.externalized);
    assert_eq!(record.status, OperationStatus::Exported);
    assert!(
        record.broadcaster_id.is_some(),
        "prior exported authority must retain frozen uncertain relay attempt"
    );
    assert!(record.snapshot.broadcaster_pre_send_refusal().is_none());
    assert_eq!(record.call, before.operations[&id].call);
    assert!(h.session.abandon_operation(&id, None).is_err());
    replies
        .lock()
        .unwrap()
        .push_back(serde_json::json!({"result":{"id":"after-export","state":"pending"}}));
    assert_eq!(
        client.submit(&mut operation, h.chain.as_ref()).unwrap().id,
        "after-export"
    );
}

#[test]
fn later_exact_refusal_never_releases_unknown_or_failed_rollback_submission() {
    for fail_rollback in [false, true] {
        let h = harness();
        let refusal =
            serde_json::json!({"code":-32024,"message":"CREDIT_PERIOD_CHANGED: regenerate"});
        let (client, replies) = refusal_client(
            &h,
            if fail_rollback {
                refusal.clone()
            } else {
                serde_json::Value::Null
            },
            fail_rollback,
        );
        let operation = refusal_credit_operation(&h, &h.session, "initial");
        let mut operation = quote_and_prove_refusal_operation(&h, operation, &client);
        let id = operation.id().to_owned();
        let first = client.submit(&mut operation, h.chain.as_ref()).unwrap_err();
        assert!(
            first.contains(if fail_rollback {
                "save failure"
            } else {
                "lost RPC response"
            }),
            "{first}"
        );
        h.store.fail_writes.store(false, Ordering::SeqCst);
        let before = h.session.snapshot().unwrap();
        assert!(before.operations[&id].externalized);
        assert!(before.operations[&id].broadcaster_id.is_some());
        drop(operation);
        h.chain.height.store(73_600, Ordering::SeqCst);
        let mut resumed = h.session.resume(&id, Some(&Backend)).unwrap();
        // A later explicit refusal cannot prove the earlier uncertain attempt was unsent.
        replies.lock().unwrap().push_back(refusal);
        let replay = client.submit(&mut resumed, h.chain.as_ref()).unwrap_err();
        assert!(replay.contains("CREDIT_PERIOD_CHANGED"), "{replay}");
        let after = h.session.snapshot().unwrap();
        assert!(after.operations[&id].externalized);
        assert!(after.operations[&id].broadcaster_id.is_some());
        assert!(after.operations[&id]
            .snapshot
            .broadcaster_pre_send_refusal()
            .is_none());
        assert!(h.session.abandon_operation(&id, None).is_err());
    }
}

struct SupersedingRefusalTransport {
    base: RefusalRpcTransport,
    session: WalletSession,
    operation_id: Arc<Mutex<String>>,
}
impl crate::rpc::RpcTransport for SupersedingRefusalTransport {
    fn send(&self, request: &serde_json::Value) -> crate::rpc::Result<serde_json::Value> {
        if request["method"] == "broadcaster_submitTransaction" {
            self.session
                .resume(&self.operation_id.lock().unwrap(), Some(&Backend))
                .unwrap();
        }
        self.base.send(request)
    }
}
#[test]
fn stale_worker_cannot_commit_refusal_rollback_or_release() {
    let h = harness();
    let relay = Arc::new(SessionCreditRelay {
        requests: Default::default(),
        lookup_mode: 0.into(),
        attempts: 0.into(),
    });
    let operation_id = Arc::new(Mutex::new(String::new()));
    let client=crate::broadcaster::BroadcasterClient::new(sdk::PreparedBroadcaster::configuration(relay.as_ref()),SupersedingRefusalTransport{
        base:RefusalRpcTransport{base:ClientQuoteTransport{relay,chain:h.chain.clone()},replies:Arc::new(Mutex::new(std::collections::VecDeque::from([serde_json::json!({"code":-32024,"message":"CREDIT_PERIOD_CHANGED: regenerate"})]))),fail_store:None},
        session:h.session.clone(),operation_id:operation_id.clone(),
    }).unwrap();
    let operation = refusal_credit_operation(&h, &h.session, "initial");
    let mut operation = operation;
    client
        .quote(
            &mut operation,
            h.chain.clone(),
            &sdk::BroadcasterOptions {
                max_fee_amount: Some(U256::from(100)),
                ..Default::default()
            },
        )
        .unwrap();
    let request = operation.export_wallet_request("lease-consent").unwrap();
    let response =
        serde_json::from_value(crate::wallet::execute(&key(1), &request.as_value()).unwrap())
            .unwrap();
    let mut operation = operation
        .with_wallet_response(&response)
        .unwrap()
        .prove(&Backend, false)
        .unwrap();
    let id = operation.id().to_owned();
    *operation_id.lock().unwrap() = id.clone();
    assert!(client
        .submit(&mut operation, h.chain.as_ref())
        .unwrap_err()
        .contains("stale operation"));
    let state = h.session.snapshot().unwrap();
    assert!(state.operations[&id].externalized);
    assert!(state.operations[&id].broadcaster_id.is_some());
    assert!(state.operations[&id]
        .snapshot
        .broadcaster_pre_send_refusal()
        .is_none());
    assert!(operation.abandon().is_err());
    assert!(h.session.abandon_operation(&id, None).is_err());
}

#[test]
fn known_submission_and_transaction_evidence_survives_later_refusal() {
    for has_hash in [false, true] {
        let h = harness();
        let hash = B256::repeat_byte(8);
        let mut accepted = serde_json::json!({"id":"accepted-server-id","state":"pending"});
        if has_hash {
            accepted["transactionHash"] = serde_json::json!(hash);
        }
        let (client, replies) = refusal_client(&h, serde_json::json!({"result":accepted}), false);
        let operation = refusal_credit_operation(&h, &h.session, "initial");
        let mut operation = quote_and_prove_refusal_operation(&h, operation, &client);
        let id = operation.id().to_owned();
        assert_eq!(
            client.submit(&mut operation, h.chain.as_ref()).unwrap().id,
            "accepted-server-id"
        );
        replies.lock().unwrap().push_back(
            serde_json::json!({"code":-32024,"message":"CREDIT_PERIOD_CHANGED: regenerate"}),
        );
        assert!(client
            .submit(&mut operation, h.chain.as_ref())
            .unwrap_err()
            .contains("CREDIT_PERIOD_CHANGED"));
        let state = h.session.snapshot().unwrap();
        let record = &state.operations[&id];
        assert!(record.externalized);
        assert_eq!(
            record.broadcaster_submission_id.as_deref(),
            Some("accepted-server-id")
        );
        assert_eq!(record.transaction_hash, has_hash.then_some(hash));
        assert!(record.snapshot.broadcaster_pre_send_refusal().is_none());
        assert!(h.session.abandon_operation(&id, None).is_err());
    }
}

#[test]
fn same_handle_acceptance_after_failed_refusal_rollback_reloads_cleanly() {
    let h = harness();
    let (client, replies) = refusal_client(
        &h,
        serde_json::json!({"code":-32024,"message":"CREDIT_PERIOD_CHANGED: regenerate"}),
        true,
    );
    let operation = refusal_credit_operation(&h, &h.session, "initial");
    let mut operation = quote_and_prove_refusal_operation(&h, operation, &client);
    let id = operation.id().to_owned();
    assert!(client
        .submit(&mut operation, h.chain.as_ref())
        .unwrap_err()
        .contains("save failure"));
    assert!(operation
        .broadcaster_state()
        .unwrap()
        .pre_send_refusal
        .is_some());
    h.store.fail_writes.store(false, Ordering::SeqCst);
    replies.lock().unwrap().push_back(
        serde_json::json!({"result":{"id":"accepted-after-uncertainty","state":"pending"}}),
    );
    assert_eq!(
        client.submit(&mut operation, h.chain.as_ref()).unwrap().id,
        "accepted-after-uncertainty"
    );
    drop(operation);
    let resumed = h.session.resume(&id, Some(&Backend)).unwrap();
    let saved = resumed.broadcaster_state().unwrap();
    assert!(saved.pre_send_refusal.is_none());
    assert!(saved.attempted);
    assert_eq!(
        saved.submission_id.as_deref(),
        Some("accepted-after-uncertainty")
    );
    let record = h.session.snapshot().unwrap().operations[&id].clone();
    assert!(record.externalized);
    assert_eq!(
        record.broadcaster_submission_id.as_deref(),
        Some("accepted-after-uncertainty")
    );
    assert!(h.session.abandon_operation(&id, None).is_err());
}

// Uses real SDK preparation, EIP-712 signatures and journal boundaries; only the remote relay is a fixture.
struct SubmitGateRelay {
    quote_reads: std::sync::atomic::AtomicUsize,
    inner: SessionCreditRelay,
    available: AtomicBool,
    store: Arc<dyn WalletStore>,
    scope: String,
}
impl sdk::PreparedBroadcaster for SubmitGateRelay {
    fn lookup_status(&self, id: &str) -> Result<Option<crate::broadcaster::Status>> {
        self.inner.lookup_status(id)
    }

    fn provenance_mode(&self) -> Option<()> {
        None
    }
    fn configuration(&self) -> crate::broadcaster::Configuration {
        self.inner.configuration()
    }
    fn submission_requirements(&self, q: &crate::broadcaster::VerifiedQuote) -> Result<bool> {
        if !self.available.load(Ordering::SeqCst) {
            return Err("service requirements changed".into());
        }
        self.inner.submission_requirements(q)
    }
    fn fee(&self, t: Address, d: Option<&[u8]>) -> Result<crate::broadcaster::Fee> {
        self.inner.fee(t, d)
    }
    fn quote(
        &self,
        d: &[u8],
        c: u64,
        p: Address,
        n: u64,
        s: &[crate::provenance::ProofSidecar],
    ) -> Result<crate::broadcaster::VerifiedQuote> {
        self.quote_reads.fetch_add(1, Ordering::SeqCst);
        self.inner.quote(d, c, p, n, s)
    }
    fn submit(
        &self,
        d: &[u8],
        q: &crate::broadcaster::VerifiedQuote,
        s: &[crate::provenance::ProofSidecar],
    ) -> Result<crate::broadcaster::Status> {
        let state = self.store.snapshot(&self.scope)?;
        let record = state
            .operations
            .values()
            .find(|record| record.broadcaster_id.is_some())
            .unwrap();
        let snapshot = serde_json::to_value(&record.snapshot).unwrap();
        assert_eq!(
            snapshot["broadcaster"]["quote"],
            serde_json::to_value(q.signed()).unwrap(),
            "exact quote must be durable before transport"
        );
        assert!(
            state
                .operations
                .values()
                .any(|record| record.externalized && record.broadcaster_id.is_some()),
            "journal must commit before transport"
        );
        self.inner.submit(d, q, s)
    }
}
fn submit_gate_relay(h: &Harness) -> Arc<SubmitGateRelay> {
    Arc::new(SubmitGateRelay {
        quote_reads: 0.into(),
        inner: SessionCreditRelay {
            requests: Mutex::new(vec![]),
            lookup_mode: 0.into(),
            attempts: 1.into(),
        },
        available: AtomicBool::new(true),
        store: h.session.store.clone(),
        scope: h.session.scope.key(),
    })
}

fn ready_public_funding_submit(h: &Harness) -> (Operation, Arc<SubmitGateRelay>) {
    h.chain.preparation_enabled.store(true, Ordering::SeqCst);
    let token = sdk::word_address(h.note.token_address).unwrap();
    let mut op = h
        .session
        .prepare_shield_with_signature_funding(
            sdk::ShieldPreparation {
                token,
                outputs: vec![sdk::NoteOutput::identity(
                    context(),
                    token,
                    U256::from(123),
                    U256::from(20),
                )
                .unwrap()],
                funding: abi::FundingParams {
                    payer: h.session.wallet.owner_address(),
                    amount: U256::from(20),
                    ..sdk::empty_funding()
                },
                fee: Default::default(),
                deadline: 2_000_000_100,
            },
            sdk::SignatureFundingNonce::Current,
        )
        .unwrap();
    let relay = submit_gate_relay(h);
    op.quote_for_broadcaster(
        relay.clone(),
        &sdk::BroadcasterOptions {
            max_fee_amount: Some(U256::from(100)),
            ..Default::default()
        },
    )
    .unwrap();
    let funding = op.export_funding_authorization().unwrap();
    let (sig, recovery) = k256::ecdsa::SigningKey::from_slice(&key(1))
        .unwrap()
        .sign_prehash_recoverable(funding.digest.as_slice())
        .unwrap();
    let mut signature = sig.to_bytes().to_vec();
    signature.push(recovery.to_byte());
    (
        op.with_funding_signature(signature)
            .unwrap()
            .ready()
            .unwrap(),
        relay,
    )
}
#[test]
fn public_funding_submit_preflight_reads_once_after_persistence() {
    let h = harness();
    let (mut op, relay) = ready_public_funding_submit(&h);
    h.chain.snapshot_reads.store(0, Ordering::SeqCst);
    h.chain.balance_reads.store(0, Ordering::SeqCst);
    h.chain.nonce_reads.store(0, Ordering::SeqCst);
    h.chain.funding_blocks.lock().unwrap().clear();
    let persisted = h.chain.clone();
    *h.store.before_write.lock().unwrap() = Some(Box::new(move || {
        assert_eq!(persisted.snapshot_reads.load(Ordering::SeqCst), 0);
        assert_eq!(persisted.balance_reads.load(Ordering::SeqCst), 0);
        assert_eq!(persisted.nonce_reads.load(Ordering::SeqCst), 0);
        persisted.height.store(11, Ordering::SeqCst);
    }));
    let advancing = h.chain.clone();
    *h.chain.nonce_hook.lock().unwrap() = Some(Box::new(move || {
        // Moving the head during validation must not mix its pinned reads.
        advancing.height.store(12, Ordering::SeqCst);
    }));
    op.submit_for_broadcaster(relay.as_ref()).unwrap();
    assert_eq!(relay.inner.requests.lock().unwrap().len(), 1);
    assert_eq!(
        h.chain.snapshot_reads.load(Ordering::SeqCst),
        1,
        "one live snapshot after journal persistence, immediately before send"
    );
    assert_eq!(h.chain.balance_reads.load(Ordering::SeqCst), 1);
    assert_eq!(h.chain.nonce_reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        *h.chain.funding_blocks.lock().unwrap(),
        vec![("balance", 11), ("nonce", 11)]
    );
}
#[test]
fn failed_post_commit_authority_guard_retains_exact_handoff_for_recovery() {
    for (change, reason) in [("network", "deployment"), ("wallet", "wallet fence")] {
        let h = synced();
        let (mut op, relay) = if change == "wallet" {
            let mut plan = transfer(&h);
            plan.withdrawal = None;
            plan.outputs = vec![sdk::NoteOutput::for_recipient(
                context(),
                plan.token,
                &wallet(2),
                U256::from(30),
                vec![],
            )
            .unwrap()];
            plan.automatic_change = true;
            let mut op = h.session.prepare_transfer(plan).unwrap();
            let relay = submit_gate_relay(&h);
            op.quote_for_broadcaster(
                relay.clone(),
                &sdk::BroadcasterOptions {
                    max_fee_amount: Some(U256::from(100)),
                    ..Default::default()
                },
            )
            .unwrap();
            (authorize_offline(op), relay)
        } else {
            ready_public_funding_submit(&h)
        };
        let id = op.id().to_owned();
        let frozen = serde_json::to_value(op.broadcaster_state().unwrap()).unwrap();
        let expected_data = op.broadcaster_state().unwrap().submitted_data.clone();
        if change == "network" {
            // Hold the first-send write while another thread switches network.
            let (entered, waiting) = std::sync::mpsc::sync_channel(0);
            let (release, done) = std::sync::mpsc::sync_channel(0);
            let done = Mutex::new(done);
            *h.store.before_write.lock().unwrap() = Some(Box::new(move || {
                entered.send(()).unwrap();
                done.lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            }));
            std::thread::scope(|scope| {
                let chain = h.chain.clone();
                scope.spawn(move || {
                    waiting
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                    chain.changed_context.store(true, Ordering::SeqCst);
                    release.send(()).unwrap();
                });
                assert!(op
                    .submit_for_broadcaster(relay.as_ref())
                    .unwrap_err()
                    .contains(reason));
            });
        } else {
            // The wallet read in the final guard fails once. Its durable journal remains readable.
            let store = h.store.clone();
            *h.store.before_write.lock().unwrap() = Some(Box::new(move || {
                store.fail_next_snapshot.store(true, Ordering::SeqCst)
            }));
            assert!(op
                .submit_for_broadcaster(relay.as_ref())
                .unwrap_err()
                .contains(reason));
        }
        assert!(relay.inner.requests.lock().unwrap().is_empty());
        let state = h.store.snapshot(&h.session.scope.key()).unwrap();
        let record = &state.operations[&id];
        assert_eq!(
            record.broadcaster_id.as_ref(),
            Some(&id),
            "lost durable handoff after {change}"
        );
        assert!(record.externalized);
        if change == "wallet" {
            assert_eq!(
                state.notes[&h.commitment].reserved_by.as_deref(),
                Some(id.as_str())
            );
        }
        assert_eq!(record.call.as_ref().unwrap().data, expected_data);
        assert_eq!(
            serde_json::to_value(&record.snapshot).unwrap()["broadcaster"],
            frozen
        );
        assert!(h.session.abandon_operation(&id, None).is_err());
        h.chain.offline.store(true, Ordering::SeqCst);
        let mut restored = h.session.resume(&id, None).unwrap();
        let reads = h.chain.snapshot_reads.load(Ordering::SeqCst);
        let status = restored.submit_for_broadcaster(relay.as_ref()).unwrap();
        assert_eq!(status.id, "server-owned");
        assert_eq!(
            relay.inner.requests.lock().unwrap()[0]["data"],
            hex::encode(&expected_data)
        );
        assert_eq!(
            relay.inner.requests.lock().unwrap()[0]["signed"],
            frozen["quote"]
        );
        assert_eq!(
            relay.inner.requests.lock().unwrap()[0]["sidecars"],
            frozen["sidecars"]
        );
        relay.inner.lookup_mode.store(1, Ordering::SeqCst);
        assert!(restored
            .submit_for_broadcaster(relay.as_ref())
            .unwrap_err()
            .contains("provider offline"));
        relay.inner.lookup_mode.store(0, Ordering::SeqCst);
        assert_eq!(
            restored.submit_for_broadcaster(relay.as_ref()).unwrap().id,
            status.id
        );
        assert_eq!(relay.inner.requests.lock().unwrap().len(), 1);
        assert_eq!(h.chain.snapshot_reads.load(Ordering::SeqCst), reads);
    }
}
#[test]
fn wallet_write_epochs_cover_direct_adapters_and_inflight_writes() {
    let records = Arc::new(MemoryAtomicRecords::default());
    let first = EncryptedWalletStore::new(records.clone(), [9; 32]).unwrap();
    let second = EncryptedWalletStore::new(records, [9; 32]).unwrap();
    let writes = WalletWrites::shared(first.mutation_identity(), "scope");
    let before = writes.idle_epoch().unwrap();
    let in_flight = second.begin_mutation("scope").unwrap();
    assert!(writes.idle_epoch().is_err());
    drop(in_flight);
    assert!(writes.idle_epoch().unwrap() > before);
    let before = writes.idle_epoch().unwrap();
    second
        .compare_and_swap("other", 0, WalletState::default())
        .unwrap();
    assert_eq!(writes.idle_epoch().unwrap(), before);
    second
        .compare_and_swap("scope", 0, WalletState::default())
        .unwrap();
    assert!(writes.idle_epoch().unwrap() > before);
}
#[cfg(feature = "sqlite")]
#[test]
fn wallet_write_epochs_cover_separate_sqlite_connections() {
    let path =
        std::env::temp_dir().join(format!("invisi-wallet-write-{}.db", uuid::Uuid::new_v4()));
    {
        let first = EncryptedWalletStore::new(
            Arc::new(sqlite::SQLiteRecords::open(&path).unwrap()),
            [9; 32],
        )
        .unwrap();
        let second = EncryptedWalletStore::new(
            Arc::new(sqlite::SQLiteRecords::open(&path).unwrap()),
            [9; 32],
        )
        .unwrap();
        let writes = WalletWrites::shared(first.mutation_identity(), "scope");
        let before = writes.idle_epoch().unwrap();
        second
            .compare_and_swap("scope", 0, WalletState::default())
            .unwrap();
        assert!(writes.idle_epoch().unwrap() > before);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn wallet_write_during_last_network_read_fences_first_send() {
    let h = harness();
    let other = WalletSession::connect(
        h.session.invisi.clone(),
        h.session.wallet.clone(),
        h.store.clone(),
        h.source.clone(),
        "test",
    )
    .unwrap();
    assert_write_fences_first_send(&h, move || {
        let mut state = other.snapshot().unwrap();
        state.credit_replay_revision += 1;
        other.commit(state).unwrap();
    });
}

#[test]
fn direct_record_reorg_during_last_network_read_fences_first_send() {
    let mut h = synced();
    let scope = h.session.scope.key();
    let store = Arc::new(
        RecordWalletStore::with_recent_records(
            Arc::new(MemoryAtomicRecords::default()),
            [8; 32],
            0,
        )
        .unwrap(),
    );
    let mut seed = h.session.snapshot().unwrap();
    seed.revision = 0;
    let note = seed.notes.get_mut(&h.commitment).unwrap();
    note.spent = true;
    let from = note.block.number;
    store.compare_and_swap(&scope, 0, seed).unwrap();
    h.session = WalletSession::connect(
        h.session.invisi.clone(),
        h.session.wallet.clone(),
        store.clone(),
        h.source.clone(),
        "test",
    )
    .unwrap();
    let observed = AtomicBool::new(false);
    assert_write_fences_first_send(&h, || {
        let clock = WalletWrites::shared(store.mutation_identity(), &scope);
        let before = clock.idle_epoch().unwrap();
        let revision = store.snapshot(&scope).unwrap().revision;
        let page = store.history_page(&scope, None, 10).unwrap();
        assert_eq!(page.entries.len(), 1);
        assert!(matches!(page.entries[0].record, WalletRecord::Note(_)));
        store.recover_reorg(&scope, from).unwrap();
        assert_eq!(store.snapshot(&scope).unwrap().revision, revision + 1);
        assert!(store
            .history_page(&scope, None, 10)
            .unwrap()
            .entries
            .is_empty());
        observed.store(clock.idle_epoch().unwrap() > before, Ordering::SeqCst);
    });
    assert!(
        observed.load(Ordering::SeqCst),
        "direct reorg did not advance the write epoch"
    );
}

fn assert_write_fences_first_send(h: &Harness, write: impl FnOnce() + Send) {
    let (mut op, relay) = ready_public_funding_submit(h);
    let id = op.id().to_string();
    let data = op.broadcaster_state().unwrap().submitted_data.clone();
    let (entered, wait_for_network) = std::sync::mpsc::sync_channel(0);
    let (release, proceed) = std::sync::mpsc::sync_channel(0);
    let proceed = Mutex::new(proceed);
    *h.chain.network_read_hook.lock().unwrap() = Some(Box::new(move || {
        entered.send(()).unwrap();
        proceed
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
    }));
    std::thread::scope(|scope| {
        scope.spawn(move || {
            wait_for_network
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            write();
            release.send(()).unwrap();
        });
        let result = op.submit_for_broadcaster(relay.as_ref());
        assert!(
            relay.inner.requests.lock().unwrap().is_empty(),
            "sent after wallet changed during final network read"
        );
        assert!(result.unwrap_err().contains("wallet"));
    });
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.operations[&id].broadcaster_id.as_ref(), Some(&id));
    assert!(state.operations[&id].externalized);
    h.chain.offline.store(true, Ordering::SeqCst);
    let mut restored = h.session.resume(&id, None).unwrap();
    assert_eq!(
        restored.submit_for_broadcaster(relay.as_ref()).unwrap().id,
        "server-owned"
    );
    assert_eq!(
        relay.inner.requests.lock().unwrap()[0]["data"],
        hex::encode(&data)
    );
    assert_eq!(
        restored.submit_for_broadcaster(relay.as_ref()).unwrap().id,
        "server-owned"
    );
    assert_eq!(relay.inner.requests.lock().unwrap().len(), 1);
}

#[test]
fn public_funding_submit_preflight_rechecks_changes_after_journal_commit() {
    for change in ["nonce", "funds", "reorg", "expiry", "service"] {
        let h = harness();
        let (mut op, relay) = ready_public_funding_submit(&h);
        let chain = h.chain.clone();
        let changed_relay = relay.clone();
        *h.store.before_write.lock().unwrap() = Some(Box::new(move || match change {
            "nonce" => chain.nonce.store(1, Ordering::SeqCst),
            "funds" => chain.insufficient_funds.store(true, Ordering::SeqCst),
            "reorg" => chain.reorg.store(true, Ordering::SeqCst),
            "expiry" => chain.height.store(200, Ordering::SeqCst),
            "service" => changed_relay.available.store(false, Ordering::SeqCst),
            _ => unreachable!(),
        }));
        assert!(
            op.submit_for_broadcaster(relay.as_ref()).is_err(),
            "must reject {change}"
        );
        assert!(
            relay.inner.requests.lock().unwrap().is_empty(),
            "must not send after {change}"
        );
        let state = h.store.snapshot(&h.session.scope.key()).unwrap();
        let record = &state.operations[op.id()];
        assert!(
            record.broadcaster_id.is_none(),
            "pre-send refusal must not leave a retry shortcut for {change}"
        );
        // The unchanged rejection must still fail after restart, before any relay send.
        let retry = h
            .session
            .resume(op.id(), None)
            .and_then(|mut resumed| resumed.submit_for_broadcaster(relay.as_ref()));
        assert!(retry.is_err(), "resume must reject {change}");
        assert!(relay.inner.requests.lock().unwrap().is_empty());
    }
}

fn expired_unfrozen_public_funding_submit(h: &Harness) -> (Operation, Arc<SubmitGateRelay>) {
    let (op, relay) = ready_public_funding_submit(h);
    let id = op.id().to_owned();
    let mut signed = op.broadcaster_state().unwrap().quote.clone();
    signed.quote.deadline = block(10).timestamp.to_string();
    let trust = crate::broadcaster::Trust {
        chain_id: context().chain_id,
        protocol: sdk::word_address(context().protocol_address).unwrap(),
        signer: sdk::PreparedBroadcaster::configuration(relay.as_ref()).quote_signer,
    };
    let (sig, recovery) = k256::ecdsa::SigningKey::from_slice(&key(1))
        .unwrap()
        .sign_prehash_recoverable(
            crate::broadcaster::quote_digest(&signed.quote, &trust)
                .unwrap()
                .as_slice(),
        )
        .unwrap();
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(recovery.to_byte());
    signed.signature = format!("0x{}", hex::encode(bytes));
    let mut state = h.session.snapshot().unwrap();
    let record = state.operations.get_mut(&id).unwrap();
    let mut snapshot = serde_json::to_value(&record.snapshot).unwrap();
    // Preserve an old pre-finalization journal whose quote can still be explicitly renewed.
    snapshot
        .as_object_mut()
        .unwrap()
        .remove("broadcasterEnvelopeHash");
    snapshot["broadcaster"]["submittedData"] = serde_json::json!([]);
    snapshot["broadcaster"]["quote"] = serde_json::to_value(signed).unwrap();
    record.snapshot = serde_json::from_value(snapshot).unwrap();
    h.session.commit(state).unwrap();
    h.chain.height.store(11, Ordering::SeqCst);
    relay.quote_reads.store(0, Ordering::SeqCst);
    (h.session.resume(&id, None).unwrap(), relay)
}
#[test]
fn explicit_finalization_renews_durably_and_replays_exact_quote_on_uncertainty() {
    let h = harness();
    let (mut op, relay) = expired_unfrozen_public_funding_submit(&h);
    assert!(op
        .submit_for_broadcaster(relay.as_ref())
        .unwrap_err()
        .contains("FINALIZATION_REQUIRED"));
    assert!(relay.inner.requests.lock().unwrap().is_empty());
    let mut op = op.finalize_broadcaster(relay.as_ref()).unwrap();
    relay.inner.attempts.store(0, Ordering::SeqCst);
    h.chain.snapshot_reads.store(0, Ordering::SeqCst);
    let error = op.submit_for_broadcaster(relay.as_ref()).unwrap_err();
    assert!(error.contains("uncertain relay response"), "{error}");
    assert_eq!(h.chain.snapshot_reads.load(Ordering::SeqCst), 1);
    let sent = relay.inner.requests.lock().unwrap()[0].clone();
    assert_eq!(sent["signed"]["quote"]["deadline"], "2000000100");
    let persisted = h.session.snapshot().unwrap();
    let record = &persisted.operations[op.id()];
    let snapshot = serde_json::to_value(&record.snapshot).unwrap();
    assert_eq!(snapshot["broadcaster"]["quote"], sent["signed"]);
    h.chain.height.store(200, Ordering::SeqCst);
    h.chain.nonce.store(1, Ordering::SeqCst);
    let mut resumed = h.session.resume(op.id(), None).unwrap();
    resumed.submit_for_broadcaster(relay.as_ref()).unwrap();
    assert_eq!(relay.inner.requests.lock().unwrap().len(), 2);
    assert_eq!(h.chain.snapshot_reads.load(Ordering::SeqCst), 1);
}
#[test]
fn expired_quote_renewal_save_failure_never_reaches_transport() {
    let h = harness();
    let (op, relay) = expired_unfrozen_public_funding_submit(&h);
    h.store.fail_writes.store(true, Ordering::SeqCst);
    let error = op.finalize_broadcaster(relay.as_ref()).unwrap_err();
    assert!(error.contains("journal save failure"), "{error}");
    assert_eq!(relay.quote_reads.load(Ordering::SeqCst), 1);
    assert!(relay.inner.requests.lock().unwrap().is_empty());
}

#[test]
fn renewed_quote_still_rechecks_expiry_after_journal_write() {
    let h = harness();
    let (op, relay) = expired_unfrozen_public_funding_submit(&h);
    let mut op = op.finalize_broadcaster(relay.as_ref()).unwrap();
    h.chain.snapshot_reads.store(0, Ordering::SeqCst);
    let chain = h.chain.clone();
    *h.store.before_write.lock().unwrap() = Some(Box::new(move || {
        chain.height.store(200, Ordering::SeqCst);
    }));
    assert!(op.submit_for_broadcaster(relay.as_ref()).is_err());
    assert_eq!(relay.quote_reads.load(Ordering::SeqCst), 1);
    assert_eq!(h.chain.snapshot_reads.load(Ordering::SeqCst), 1);
    assert!(relay.inner.requests.lock().unwrap().is_empty());
    assert!(h.session.snapshot().unwrap().operations[op.id()]
        .broadcaster_id
        .is_none());
}

mod compact;

#[test]
fn repeated_fee_previews_do_not_reserve_notes_or_create_payments() {
    let h = synced();
    let original = h.session.snapshot().unwrap();
    let mut payment = transfer(&h);
    payment.withdrawal = None;
    payment.outputs =
        vec![
            sdk::NoteOutput::identity(context(), payment.token, U256::from(716), U256::from(30))
                .unwrap(),
        ];
    payment.automatic_change = true;
    for plan in [transfer(&h), payment.clone(), payment.clone()] {
        let estimate = h.session.preview_transfer_fee(plan, false).unwrap();
        assert!(estimate.proof_capacity.is_some());
        assert!(!estimate.intent.data.is_empty());
    }
    let state = h.session.snapshot().unwrap();
    assert_eq!(state.revision, original.revision);
    assert!(state.operations.is_empty());
    assert!(state
        .notes
        .values()
        .all(|n| !n.spent && n.reserved_by.is_none()));
    let op = h.session.prepare_transfer(payment.clone()).unwrap();
    assert!(h.session.prepare_transfer(payment).is_err());
    assert_eq!(h.session.snapshot().unwrap().operations.len(), 1);
    op.abandon().unwrap();
}

#[test]
fn record_history_version_survives_height_only_commits_but_invalidates_on_wallet_changes() {
    let h = harness();
    let records = Arc::new(MemoryAtomicRecords::default());
    let connect = || {
        WalletSession::connect(
            Invisi::new(h.chain.clone()),
            h.session.wallet.clone(),
            Arc::new(RecordWalletStore::new(records.clone(), [49; 32]).unwrap()),
            h.source.clone(),
            "history-version",
        )
        .unwrap()
    };
    let session = connect();
    session
        .refresh(RefreshOptions::from_block(0))
        .unwrap()
        .decrypt(&AppDecryptor::default())
        .unwrap();
    let mut state = session.snapshot().unwrap();
    assert!(!state.notes.is_empty());
    let (revision, display) = session.history_version().unwrap();
    state.discovery_through = Some(block(11));
    state.observed_through = Some(block(11));
    session.commit(state).unwrap();
    assert_eq!(
        connect().history_version().unwrap(),
        (revision + 1, display)
    );
    let mut state = session.snapshot().unwrap();
    state.notes.values_mut().next().unwrap().spent = true;
    session.commit(state).unwrap();
    assert_eq!(
        session.history_version().unwrap(),
        (revision + 2, revision + 2)
    );
    let mut state = session.snapshot().unwrap();
    state.invalidated = true;
    session.commit(state).unwrap();
    assert_eq!(
        connect().history_version().unwrap(),
        (revision + 3, revision + 3)
    );
}

#[test]
fn fee_previews_reject_public_generation_drift_without_mutating_wallet() {
    use crate::public_history::*;
    for transfer_preview in [true, false] {
        let h = synced();
        // Include a live journal and reserved input in the state being protected.
        let _operation = h.session.prepare_transfer(transfer(&h)).unwrap();
        let history = Arc::new(
            PublicHistory::new(
                Arc::new(
                    PublicHistoryStore::new(
                        Arc::new(MemoryAtomicRecords::default()),
                        Retention::default(),
                    )
                    .unwrap(),
                ),
                PublicHistoryScope {
                    chain_id: context().chain_id,
                    protocol_address: sdk::word_address(context().protocol_address).unwrap(),
                    runtime_code_hash: B256::with_last_byte(42),
                    deployment_block: 0,
                },
                h.source.clone(),
            )
            .unwrap(),
        );
        let session = h
            .session
            .clone()
            .with_public_history(history.clone())
            .unwrap();
        let before = serde_json::to_value(h.store.snapshot(&session.scope.key()).unwrap()).unwrap();
        history.store.rewind(&history.scope, None).unwrap();
        let result = if transfer_preview {
            session.preview_transfer_fee(transfer(&h), false)
        } else {
            let mut funding = sdk::empty_funding();
            funding.payer = session.wallet.owner_address();
            funding.amount = h.note.amount;
            session.preview_shield_fee(
                sdk::ShieldPreparation {
                    token: sdk::word_address(h.note.token_address).unwrap(),
                    outputs: vec![sdk::NoteOutput::from_note(
                        h.note.clone(),
                        Some(session.wallet.receiving_keys()),
                    )
                    .unwrap()],
                    funding,
                    fee: sdk::Fee::default(),
                    deadline: 2_000_000_100,
                },
                false,
            )
        };
        assert!(result.err().unwrap().message.contains("canonical resync"));
        let after = serde_json::to_value(h.store.snapshot(&session.scope.key()).unwrap()).unwrap();
        assert_eq!(before, after, "preview changed wallet state");
    }
}
