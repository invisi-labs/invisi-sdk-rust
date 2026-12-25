use super::*;
mod branch;
mod compact;
mod inventory;
mod spends;
pub use spends::{RecoveredSpend, SpendAmounts, SpendIndex};
mod trusted;
use crate::{
    protocol::{self, InvisiCore as P},
    public_history::CancellationToken,
    rpc::{
        self, CanonicalHead, CanonicalReceipt, CanonicalTransaction, ChainReceipts,
        ChainTransactions, Membership, MembershipInput, ProtocolRpcClient, RpcTransport,
    },
    sdk::InventoryRead,
};
pub use compact::fast::CompactPageCache;
pub(super) use compact::fast::Discovery;
use compact::CompactChecks;
pub use compact::COMPACT_HISTORY_PENDING;
pub use inventory::CompactInventory;
use std::{collections::BTreeSet, sync::Mutex};
pub(super) use trusted::TrustedSync;

/// Indexed discovery chooses candidates; receipts and membership follow the configured chain reader.
/// With `TrustedProvider`, chain facts are trusted service assertions rather than independent reads.
pub trait SessionSource: Send + Sync {
    fn context(&self) -> ProtocolContext;
    /// True only when a custom reader has deliberately disabled live access.
    /// Transport errors and unverified chain responses must never set this.
    fn is_offline(&self) -> bool {
        false
    }
    fn deployment_start(&self) -> u64;
    fn runtime_code_hash(&self) -> Option<B256> {
        None
    }
    fn indexed_head(&self) -> Result<CanonicalBlock>;
    fn known_head(&self) -> Result<CanonicalBlock> {
        self.indexed_head()
    }
    fn block(&self, number: u64) -> Result<CanonicalBlock>;
    /// Optional authenticated bulk-header reader; failures must not fall back to unverified data.
    fn blocks(&self, _numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        None
    }
    /// Optional live canonical headers for reorg fences; indexed history is insufficient.
    fn canonical_blocks(&self, _numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        None
    }
    /// Authenticate only the prefix selected by the local chain and caller.
    /// Adapters backed by ProtocolRpcClient should delegate to get_events_target.
    fn discovery_status(&self) -> Result<Option<rpc::ProtocolStatus>> {
        Ok(None)
    }
    fn discovery_page(&self, _range: &rpc::EventRange) -> Result<rpc::EventPage> {
        Err("compact page unavailable".into())
    }
    fn compact_target(&self, through: u64) -> Result<Option<CanonicalBlock>> {
        let head = self.indexed_head()?;
        if head.number <= through {
            Ok(Some(head))
        } else {
            self.block(through).map(Some)
        }
    }
    /// A coverage endpoint alone never proves native finality. Custom readers
    /// without a verified finality source must leave the checkpoint unset.
    fn compact_heads(
        &self,
        through: u64,
    ) -> Result<Option<(CanonicalBlock, Option<CanonicalBlock>)>> {
        Ok(self.compact_target(through)?.map(|target| (target, None)))
    }
    fn compact_memberships(
        &self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
    ) -> Result<Vec<Membership>> {
        self.memberships(inputs, block)
    }
    /// Opt-in deployment-bound discovery audit, separate from live payment reads.
    fn compact_audit_headers(&self, _numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        None
    }
    /// Explicitly trusted sources can use compact discovery by default.
    fn trusts_compact_events(&self) -> bool {
        false
    }
    /// Independent readers can opt into compact discovery while retaining
    /// canonical receipt checks for every wallet-relevant transaction.
    fn compact_scanner(&self, _range: &rpc::EventRange) -> Result<rpc::EventScanner<'_>> {
        Err("compact event discovery unavailable".into())
    }
    fn discover(&self, from: u64, to: u64) -> Result<Vec<B256>>;
    fn receipt(&self, hash: B256) -> Result<Option<CanonicalReceipt>>;
    fn transaction(&self, hash: B256) -> Result<Option<CanonicalTransaction>>;
    fn membership(&self, input: &MembershipInput, block: &CanonicalBlock) -> Result<Membership>;
    /// Ordered bounded batch. Implementations may share evidence within this operation only.
    fn memberships(
        &self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
    ) -> Result<Vec<Membership>> {
        if inputs.len() > 256 {
            return Err("membership batch exceeds 256".into());
        }
        inputs
            .iter()
            .map(|input| self.membership(input, block))
            .collect()
    }
    /// Returns ordered paths with the roots authenticated at the requested block.
    fn public_history_memberships(
        &self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
    ) -> Result<Vec<Membership>> {
        let mut paths = Vec::with_capacity(inputs.len());
        let mut roots = BTreeSet::new();
        for batch in inputs.chunks(256) {
            let proofs = self.memberships(batch, block)?;
            if proofs.len() != batch.len() {
                return Err("incomplete public membership batch".into());
            }
            for proof in &proofs {
                if &proof.block != block {
                    return Err("public membership binding mismatch".into());
                }
                if roots.insert((proof.tree_id, proof.root))
                    && !self.known_root(proof.tree_id, proof.root, block)?
                {
                    return Err("public membership root is not canonical".into());
                }
            }
            paths.extend(proofs);
        }
        Ok(paths)
    }
    fn verify_public_history_page(
        &self,
        from: u64,
        block: &CanonicalBlock,
        collect_inputs: &mut dyn FnMut(&[B256]) -> Result<Vec<MembershipInput>>,
    ) -> Result<(Vec<MembershipInput>, Vec<Membership>)> {
        let hashes = self.discover(from, block.number)?;
        let inputs = collect_inputs(&hashes)?;
        let proofs = self.public_history_memberships(&inputs, block)?;
        Ok((inputs, proofs))
    }
    fn known_root(&self, _tree: u64, _root: B256, _block: &CanonicalBlock) -> Result<bool> {
        Err("shared public proofs require canonical root verification".into())
    }
}
impl<T: RpcTransport, C: CanonicalHead + ChainReceipts + ChainTransactions> SessionSource
    for ProtocolRpcClient<T, C>
{
    fn context(&self) -> ProtocolContext {
        ProtocolContext {
            chain_id: self.deployment().chain_id().expect("validated deployment"),
            protocol_address: sdk::address_word(self.deployment().protocol.address),
        }
    }
    fn deployment_start(&self) -> u64 {
        self.deployment().protocol.from_block
    }
    fn runtime_code_hash(&self) -> Option<B256> {
        Some(self.deployment().protocol.runtime_code_hash)
    }
    fn known_root(&self, tree: u64, root: B256, block: &CanonicalBlock) -> Result<bool> {
        use alloy_sol_types::SolCall;
        if self.chain.block(block.number).map_err(|e| e.to_string())? != *block {
            return Err("canonical root block changed".into());
        }
        let data = P::rootHistoryCall {
            _0: U256::from(tree),
            _1: root,
        }
        .abi_encode();
        let data = self
            .chain
            .call(self.deployment().protocol.address, &data, block.number)
            .map_err(|e| e.to_string())?;
        if data.len() != 32 {
            return Err("invalid canonical root response".into());
        }
        let value = U256::from_be_slice(&data);
        if value > U256::from(1) {
            return Err("noncanonical root boolean".into());
        }
        if self.chain.block(block.number).map_err(|e| e.to_string())? != *block {
            return Err("canonical root block changed".into());
        }
        Ok(value == U256::from(1))
    }

    fn known_head(&self) -> Result<CanonicalBlock> {
        self.chain.head().map_err(|e| e.to_string())
    }
    fn indexed_head(&self) -> Result<CanonicalBlock> {
        self.get_indexed_head()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Protocol RPC has no indexed head".into())
    }
    fn block(&self, number: u64) -> Result<CanonicalBlock> {
        self.chain.block(number).map_err(|e| e.to_string())
    }
    fn blocks(&self, numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        self.chain
            .blocks(numbers)
            .map(|r| r.map_err(|e| e.to_string()))
    }
    fn canonical_blocks(&self, numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        self.chain
            .canonical_blocks(numbers)
            .map(|r| r.map_err(|e| e.to_string()))
    }
    fn discovery_status(&self) -> Result<Option<rpc::ProtocolStatus>> {
        self.discovery_status(true)
            .map(Some)
            .map_err(|e| e.to_string())
    }
    fn discovery_page(&self, range: &rpc::EventRange) -> Result<rpc::EventPage> {
        self.get_events(range, None).map_err(|e| e.to_string())
    }
    fn compact_target(&self, through: u64) -> Result<Option<CanonicalBlock>> {
        self.get_events_target(through).map_err(|e| e.to_string())
    }
    fn compact_heads(
        &self,
        through: u64,
    ) -> Result<Option<(CanonicalBlock, Option<CanonicalBlock>)>> {
        self.get_event_heads(through).map_err(|e| e.to_string())
    }
    fn compact_memberships(
        &self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
    ) -> Result<Vec<Membership>> {
        self.get_event_memberships(inputs, block)
            .map_err(|e| e.to_string())
    }
    fn compact_audit_headers(&self, numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        self.chain
            .compact_audit_headers(self.deployment(), numbers)
            .map(|r| r.map_err(|e| e.to_string()))
    }
    fn trusts_compact_events(&self) -> bool {
        self.chain.trusts_compact_events(self.deployment())
    }
    fn compact_scanner(&self, range: &rpc::EventRange) -> Result<rpc::EventScanner<'_>> {
        self.event_scanner(range).map_err(|e| e.to_string())
    }
    fn discover(&self, from: u64, to: u64) -> Result<Vec<B256>> {
        let (notes, credits) = self
            .get_history_updates(from, to)
            .map_err(|e| e.to_string())?;
        if notes.block != credits.block {
            return Err("indexed discovery anchor mismatch".into());
        }
        Ok(notes
            .items
            .into_iter()
            .map(|v| v.leaf.transaction_hash)
            .chain(credits.items.into_iter().map(|v| v.transaction_hash))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect())
    }
    fn receipt(&self, hash: B256) -> Result<Option<CanonicalReceipt>> {
        self.chain.receipt(hash).map_err(|e| e.to_string())
    }
    fn transaction(&self, hash: B256) -> Result<Option<CanonicalTransaction>> {
        self.chain.transaction(hash).map_err(|e| e.to_string())
    }
    fn memberships(
        &self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
    ) -> Result<Vec<Membership>> {
        self.get_memberships(inputs, block)
            .map_err(|e| e.to_string())
    }
    fn public_history_memberships(
        &self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
    ) -> Result<Vec<Membership>> {
        self.get_public_history_memberships(inputs, block)
            .map_err(|e| e.to_string())
    }
    fn verify_public_history_page(
        &self,
        from: u64,
        block: &CanonicalBlock,
        collect_inputs: &mut dyn FnMut(&[B256]) -> Result<Vec<MembershipInput>>,
    ) -> Result<(Vec<MembershipInput>, Vec<Membership>)> {
        let discovery = self
            .discover_public_history(from, block.number)
            .map_err(|e| e.to_string())?;
        let inputs = collect_inputs(discovery.transaction_hashes())?;
        let proofs = discovery
            .memberships(&inputs, block)
            .map_err(|e| e.to_string())?;
        Ok((inputs, proofs))
    }
    fn membership(&self, input: &MembershipInput, block: &CanonicalBlock) -> Result<Membership> {
        self.get_membership(input, block).map_err(|e| e.to_string())
    }
}
#[derive(Clone, Debug)]
pub struct RefreshOptions {
    pub from_block: u64,
    pub to_block: Option<u64>,
    pub page_size: u64,
    pub reset: bool,
}
impl RefreshOptions {
    pub fn from_block(from_block: u64) -> Self {
        Self {
            from_block,
            to_block: None,
            page_size: 10000,
            reset: false,
        }
    }
}
/// Optional refresh materialization; default retains full offline preparation support.
#[derive(Clone, Copy, Debug, Default)]
pub struct RefreshBehavior {
    /// Skip transaction material preload and discard any earlier preparation snapshot.
    pub inventory_only: bool,
}
#[derive(Clone, Debug)]
pub struct RefreshResult {
    pub block: CanonicalBlock,
    pub notes: usize,
    pub credits: usize,
    pub revision: u64,
}
#[derive(Clone)]
enum Candidate {
    Note(rpc::NoteOutput),
    Credit(rpc::IndexedCreditState, CreditRole),
}
#[derive(Clone)]
enum Decoded {
    Note(crate::note::Note),
    Credit(CreditDeliveryState),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum ApplyState {
    Pending,
    Applying,
    Applied,
}
// Values are scoped to one numeric block and hash, and this object never outlives
// a scan/replay call. Canonical fences deliberately bypass these read caches.

struct ScanReadSnapshot {
    block: CanonicalBlock,
    inventory: Mutex<BTreeMap<InventoryRead, u8>>,
}
impl ScanReadSnapshot {
    fn new(block: CanonicalBlock) -> Self {
        Self {
            block,
            inventory: Mutex::new(BTreeMap::new()),
        }
    }

    fn inventory(
        &self,
        session: &WalletSession,
        requests: &BTreeSet<InventoryRead>,
        cancel: Option<&CancellationToken>,
    ) -> Result<BTreeMap<InventoryRead, u8>> {
        let cache = self
            .inventory
            .lock()
            .map_err(|_| "scan inventory cache poisoned")?;
        let mut values = BTreeMap::new();
        let mut missing = Vec::new();
        for request in requests {
            if let Some(value) = cache.get(request) {
                values.insert(*request, *value);
            } else {
                missing.push(*request);
            }
        }
        drop(cache);

        let chain = &session.invisi.chain;
        let check = || cancel.map_or(Ok(()), CancellationToken::check);
        let mut remaining = missing.as_slice();
        while !remaining.is_empty() {
            check()?;
            let batch = &remaining[..remaining.len().min(20)];
            if batch.len() > 1 {
                if let Some(replies) = chain.inventory_at(batch, &self.block) {
                    let replies = replies?;
                    if replies.len() != batch.len() {
                        return Err("inventory read batch count mismatch".into());
                    }
                    values.extend(batch.iter().copied().zip(replies));
                    remaining = &remaining[batch.len()..];
                    continue;
                }
            }
            let replies = bounded_reads(remaining, &|request| {
                check()?;
                match *request {
                    InventoryRead::Consumed(n) => {
                        chain.nullifier_spent(n, &self.block).map(u8::from)
                    }
                    InventoryRead::GrantStatus(o, t, id) => {
                        chain.credit_status(o, t, id, &self.block)
                    }
                }
            })?;
            values.extend(remaining.iter().copied().zip(replies));
            break;
        }
        check()?;
        let mut cache = self
            .inventory
            .lock()
            .map_err(|_| "scan inventory cache poisoned")?;
        for request in missing {
            if cache.len() >= 8192 {
                break;
            }
            cache.insert(request, values[&request]);
        }
        Ok(values)
    }
}

// Synchronous provider traits are Send + Sync. Scoped workers borrow them safely,
// join before returning, and preserve input order independently of completion order.
fn bounded_reads<T: Sync, R: Send>(
    tasks: &[T],
    read: &(impl Fn(&T) -> Result<R> + Sync),
) -> Result<Vec<R>> {
    if tasks.len() <= 1 {
        return tasks.iter().map(read).collect();
    }
    std::thread::scope(|scope| {
        let handles = tasks
            .chunks(tasks.len().div_ceil(4))
            .map(|chunk| scope.spawn(move || chunk.iter().map(read).collect::<Result<Vec<_>>>()))
            .collect::<Vec<_>>();
        let results = handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err("inventory read worker panicked".into()))
            })
            .collect::<Vec<_>>();
        let mut output = Vec::with_capacity(tasks.len());
        for result in results {
            output.extend(result?);
        }
        Ok(output)
    })
}

pub struct PendingWalletRefresh {
    session: WalletSession,
    base: WalletState,
    anchor: CanonicalBlock,
    receipts: Vec<CanonicalReceipt>,
    candidates: BTreeMap<String, Candidate>,
    options: RefreshOptions,
    apply_state: Mutex<ApplyState>,
    pub(crate) completion: Option<Vec<(String, u64, bool)>>,
    pub(super) public_generation: Option<u64>,
    discovery_block: CanonicalBlock,
    queue_credit_replay: bool,
    replay_advance: Option<(u64, u64, u64)>,
    cancellation: Option<crate::public_history::CancellationToken>,
    pub(super) offline: bool,
    memberships: Vec<crate::public_history::CachedMembership>,
    read_snapshot: Option<Arc<ScanReadSnapshot>>,
    inventory_only: bool,
    // Compact logs are transient indexed projections. Never use them as
    // settlement receipts, archive entries or evidence of transaction inclusion.
    compact: bool,
    fenced_empty: bool,
    inventory_mode: inventory::Mode,
    compact_indexed_head: Option<CanonicalBlock>,
    compact_checkpoint: Option<CanonicalBlock>,
}
impl std::fmt::Debug for PendingWalletRefresh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingWalletRefresh")
            .field("block", &self.anchor)
            .field("candidate_count", &self.candidates.len())
            .finish_non_exhaustive()
    }
}
impl WalletState {
    fn require_receipt_coverage(&self, reset: bool) -> Result<()> {
        if self.compact_history && !reset {
            return Err(
                "receipt-backed discovery after compact history requires reset: true".into(),
            );
        }
        Ok(())
    }
}

impl WalletSession {
    fn restore_archive(&self, state: &mut WalletState, include_discoveries: bool) -> Result<()> {
        let scope = self.scope.key();
        // Cold inputs may have been spent on the detached branch.
        // Restore current-generation records only, never discoveries superseded
        // by an earlier private reset. Always retain the operation journal.
        if self.store.supports_history_paging() {
            let mut after = None;
            loop {
                let page = self.store.history_page(&scope, after.as_deref(), 100)?;
                for entry in page.entries {
                    let valid = include_discoveries
                        && entry.public_history_generation == state.public_history_generation;
                    match entry.record {
                        WalletRecord::Operation(op) => {
                            state.operations.insert(op.id.clone(), op);
                        }
                        WalletRecord::Note(n) if valid => {
                            state.notes.insert(n.commitment, n);
                        }
                        WalletRecord::Credit(c) if valid => {
                            state.credits.insert(credit_key(c.commitment, c.role), c);
                        }
                        _ => {}
                    }
                }
                after = page.next_cursor;
                if after.is_none() {
                    break;
                }
            }
        }
        Ok(())
    }
    // Validate the caller’s range only. A newest-first rebuild can legitimately
    // commit a first page whose own lower bound is above deployment.
    fn check_reset_range(&self, reset: bool, from: Option<u64>) -> Result<()> {
        if reset && from.is_some_and(|n| n != self.source.deployment_start()) {
            return Err("wallet reset must start at protocol deployment".into());
        }
        Ok(())
    }

    pub fn refresh(&self, options: RefreshOptions) -> Result<PendingWalletRefresh> {
        self.check_reset_range(options.reset, Some(options.from_block))?;
        self.store
            .read_summary(&self.scope.key())?
            .require_receipt_coverage(options.reset)?;
        let head = self.source.indexed_head()?;
        self.refresh_at_head(options, &head, None)
    }
    /// Refresh inventory with optional transaction material preloading.
    /// The original `refresh` API continues to retain offline preparation material.
    pub fn refresh_with_behavior(
        &self,
        options: RefreshOptions,
        behavior: RefreshBehavior,
    ) -> Result<PendingWalletRefresh> {
        let mut pending = self.refresh(options)?;
        pending.inventory_only = behavior.inventory_only;
        Ok(pending)
    }
    // The indexed snapshot is immutable for this scan only. Every private commit
    // still performs independent live canonical and consumption/revocation checks.
    fn refresh_at_head(
        &self,
        options: RefreshOptions,
        head: &CanonicalBlock,
        validation: Option<&crate::public_history::ValidatedCoverage<'_>>,
    ) -> Result<PendingWalletRefresh> {
        let mut base = self.snapshot()?;
        if let Some(history) = &self.public_history {
            let generation = history.snapshot()?.generation;
            if base
                .public_history_generation
                .is_some_and(|g| g != generation)
                && !base.invalidated
            {
                self.recover_store_reorg(
                    history
                        .snapshot()?
                        .reorg_from
                        .unwrap_or(self.source.deployment_start()),
                )?;
                base = self.snapshot()?;
                base.invalidated = true;
                self.commit(base.clone())?;
                base = self.snapshot()?;
            }
        }
        if base.invalidated && !options.reset {
            return Err("wallet requires canonical resync".into());
        }
        if options.from_block < self.source.deployment_start()
            || options.page_size == 0
            || options.page_size > rpc::MAX_UPDATE_BLOCKS
        {
            return Err("invalid refresh range or page size".into());
        }
        let to = options.to_block.unwrap_or(head.number);
        if to < options.from_block || to > head.number {
            return Err("refresh outside indexed history".into());
        }
        let anchor = self.source.block(to)?;
        if anchor.number != to {
            return Err("wrong refresh block".into());
        }
        self.invisi.chain.canonical(&anchor)?;
        if !options.reset {
            if let Some(previous) = &base.observed_through {
                self.invisi.chain.canonical(previous)?;
            }
        }
        if let Some(history) = &self.public_history {
            let mut receipts = vec![];
            let mut generation = None;
            let mut start = options.from_block;
            loop {
                let end = start.saturating_add(options.page_size.min(256) - 1).min(to);
                let (page, acquired_generation) = history.acquire_checked(
                    start,
                    end,
                    &crate::public_history::CancellationToken::default(),
                    validation,
                )?;
                if generation.is_some_and(|g| g != acquired_generation) {
                    return Err("public history generation changed during acquisition".into());
                }
                generation = Some(acquired_generation);
                receipts.extend(page.receipts);
                if end == to {
                    break;
                }
                start = end + 1;
            }
            let mut pending = self.stage_refresh(base, anchor, receipts, options, None)?;
            pending.bind_acquired_generation(
                generation.ok_or("public acquisition generation missing")?,
            )?;
            return Ok(pending);
        }
        let mut transactions = BTreeSet::new();
        let mut start = options.from_block;
        loop {
            let end = start.saturating_add(options.page_size - 1).min(to);
            transactions.extend(self.source.discover(start, end)?);
            if end == to {
                break;
            }
            start = end.checked_add(1).ok_or("refresh range overflow")?;
        }
        let mut receipts = Vec::new();
        for hash in transactions {
            if hash == B256::ZERO {
                return Err("zero discovery transaction hash".into());
            }
            let receipt = self
                .source
                .receipt(hash)?
                .ok_or("missing canonical candidate receipt")?;
            if receipt.transaction_hash != hash
                || !receipt.success
                || receipt.block.number < options.from_block
                || receipt.block.number > to
            {
                return Err("candidate receipt outside selected canonical range".into());
            }
            self.invisi.chain.canonical(&receipt.block)?;
            receipts.push(receipt);
        }
        receipts.sort_by_key(|r| (r.block.number, r.logs.first().map_or(0, |l| l.log_index)));
        self.stage_refresh(base, anchor, receipts, options, None)
    }
    pub(crate) fn stage_refresh(
        &self,
        base: WalletState,
        anchor: CanonicalBlock,
        receipts: Vec<CanonicalReceipt>,
        options: RefreshOptions,
        completion: Option<Vec<(String, u64, bool)>>,
    ) -> Result<PendingWalletRefresh> {
        let mut candidates = BTreeMap::new();
        let mut keys = BTreeSet::new();
        for receipt in &receipts {
            if !receipt.success {
                continue;
            }
            let decoded =
                protocol::decode_receipt_outputs_with_context(self.scope.context, receipt)?;
            for note in decoded.notes {
                if note.delivery.ciphertext.is_empty() {
                    continue;
                }
                let key = format!(
                    "{}:{}:{}:funds",
                    receipt.transaction_hash, note.leaf.tree_id, note.leaf.leaf_index
                );
                if !keys.insert(key.clone()) {
                    continue;
                }
                candidates.insert(key, Candidate::Note(note));
            }
            for credit in decoded.credits {
                for role in [CreditRole::Owner, CreditRole::Spender] {
                    let key = format!(
                        "{}:{}:{}:{role:?}",
                        receipt.transaction_hash, credit.leaf.tree_id, credit.leaf.leaf_index
                    );
                    if !keys.insert(key.clone()) {
                        continue;
                    }
                    candidates.insert(key, Candidate::Credit(credit.clone(), role));
                }
            }
        }
        Ok(PendingWalletRefresh {
            session: self.clone(),
            base,
            discovery_block: anchor.clone(),
            queue_credit_replay: false,
            replay_advance: None,
            cancellation: None,
            offline: false,
            memberships: vec![],
            read_snapshot: None,
            inventory_only: false,
            compact: false,
            fenced_empty: false,
            inventory_mode: inventory::Mode::Full,
            compact_indexed_head: None,
            compact_checkpoint: None,
            anchor,
            receipts,
            candidates,
            options,
            apply_state: Mutex::new(ApplyState::Pending),
            completion,
            public_generation: self
                .public_history
                .as_ref()
                .map(|h| h.snapshot().map(|s| s.generation))
                .transpose()?,
        })
    }
    pub(crate) fn verified_membership(
        &self,
        leaf: &rpc::LeafMetadata,
        anchor: &CanonicalBlock,
    ) -> Result<(U256, [U256; 16])> {
        let input = MembershipInput {
            tree_id: leaf.tree_id,
            leaf_index: leaf.leaf_index,
            commitment: leaf.commitment,
            root: None,
        };
        let proof = self.source.membership(&input, anchor)?;
        if proof.block != *anchor
            || proof.tree_id != leaf.tree_id
            || proof.leaf_index != leaf.leaf_index
            || proof.leaf != leaf.commitment
            || proof.path.len() != 16
        {
            return Err("membership response binding mismatch".into());
        }
        let root = U256::from_be_slice(proof.root.as_slice());
        let path: Vec<U256> = proof
            .path
            .iter()
            .map(|v| U256::from_be_slice(v.as_slice()))
            .collect();
        let path: [U256; 16] = path.try_into().map_err(|_| "membership depth mismatch")?;
        if sdk::merkle_root(
            U256::from_be_slice(leaf.commitment.as_slice()),
            u16::try_from(leaf.leaf_index).map_err(|_| "leaf index overflow")?,
            &path,
        )? != root
            || !self
                .invisi
                .chain
                .known_root(leaf.tree_id, proof.root, anchor)?
        {
            return Err("membership proof or canonical root mismatch".into());
        }
        Ok((root, path))
    }
}
impl PendingWalletRefresh {
    pub(super) fn bind_acquired_generation(&mut self, generation: u64) -> Result<()> {
        self.public_generation = Some(generation);
        if self
            .session
            .public_history
            .as_ref()
            .ok_or("public history unavailable")?
            .snapshot()?
            .generation
            != generation
        {
            return Err("public history generation changed during page handoff".into());
        }
        Ok(())
    }
    pub fn block(&self) -> &CanonicalBlock {
        &self.anchor
    }
    pub fn decrypt(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
    ) -> Result<RefreshResult> {
        {
            let mut status = self
                .apply_state
                .lock()
                .map_err(|_| "refresh lock poisoned")?;
            if *status != ApplyState::Pending {
                return Err("wallet refresh already applying or applied".into());
            }
            *status = ApplyState::Applying;
        }
        let result = self.apply(decryptor);
        let mut status = self
            .apply_state
            .lock()
            .map_err(|_| "refresh lock poisoned")?;
        *status = if result.is_ok() {
            ApplyState::Applied
        } else {
            ApplyState::Pending
        };
        result
    }
    // Move cold and active operations through the same branch check before
    // writing the first replacement page. Until an offline reset can compare
    // the old endpoint, keep the inputs locked and disable new handoffs.
    fn reconcile_reset_journal(
        &self,
        next: &mut WalletState,
        observation: &CanonicalBlock,
    ) -> Result<()> {
        let prior = self
            .base
            .observed_through
            .iter()
            .chain(self.base.compact_indexed_head.iter())
            .chain(self.base.discovery_ranges.last().map(|r| &r.block))
            .chain(self.base.discovery_through.iter())
            .max_by_key(|block| block.number);
        let mut headers = BTreeMap::new();
        for record in next.operations.values_mut() {
            let pending = record.pending_reset_check.take();
            if pending.is_none() && !self.options.reset {
                continue;
            }
            let (status, anchor) = if let Some(check) = pending {
                check
            } else if record.status.terminal() {
                let Some(resolved) = &record.resolved_at else {
                    continue;
                };
                (record.status, resolved.clone())
            } else if record.externalized && !record.compact_reconciliation_only {
                (
                    record.status,
                    prior.unwrap_or(record.snapshot.anchor()).clone(),
                )
            } else {
                record.mark_reorged(false)?;
                continue;
            };
            let matches = if self.offline || anchor.number > observation.number {
                // The offline head and the page endpoint may differ. Only a
                // matching height can contradict a prior observation here.
                if [observation, &self.discovery_block]
                    .iter()
                    .any(|h| h.number == anchor.number && **h != anchor)
                {
                    false
                } else {
                    record.pending_reset_check = Some((status, anchor));
                    if self.options.reset {
                        record.mark_reorged(false)?;
                    }
                    continue;
                }
            } else if headers.get(&anchor.number) == Some(&anchor) {
                true
            } else if self.session.header_matches(&anchor, observation)? {
                headers.insert(anchor.number, anchor.clone());
                true
            } else {
                false
            };
            if !matches {
                record.mark_reorged(true)?;
            } else if status.terminal() {
                record.status = status;
                record.resolved_at = Some(anchor);
            } else if self.options.reset {
                record.mark_reorged(false)?;
            }
        }
        Ok(())
    }

    fn apply(&self, decryptor: &dyn crate::delivery::DeliveryDecryptor) -> Result<RefreshResult> {
        let session = &self.session;
        if let Some(token) = &self.cancellation {
            token.check()?;
        }
        if session.snapshot()?.revision != self.base.revision {
            return Err("wallet changed; prepare refresh again".into());
        }
        if self.offline {
            self.check_offline_branch()?;
        }
        if !self.compact && self.completion.is_none() {
            self.base.require_receipt_coverage(self.options.reset)?;
        }
        let mut checks = self
            .compact
            .then(|| CompactChecks::new(session, &self.receipts))
            .transpose()?;
        let mut decoded = Vec::new();
        let mut unresolved = if self.options.reset {
            BTreeMap::new()
        } else {
            self.base.unresolved_deliveries.clone()
        };
        let candidates = self.candidates.iter().collect::<Vec<_>>();
        let detection = candidates
            .iter()
            .map(|(_, candidate)| {
                let (leaf, clue, role) = match candidate {
                    Candidate::Note(v) => (
                        &v.leaf,
                        v.delivery.clue.clone(),
                        crate::delivery::DeliveryRole::Funds,
                    ),
                    Candidate::Credit(v, r) => (
                        &v.leaf,
                        v.deliveries[if *r == CreditRole::Owner { 0 } else { 1 }]
                            .clue
                            .clone(),
                        if *r == CreditRole::Owner {
                            crate::delivery::DeliveryRole::Owner
                        } else {
                            crate::delivery::DeliveryRole::Spender
                        },
                    ),
                };
                crate::delivery::DetectionCandidate {
                    clue,
                    context: crate::delivery::DeliveryContext {
                        context: session.scope.context,
                        token_address: sdk::address_word(leaf.token),
                        output_commitment: U256::from_be_slice(leaf.commitment.as_slice()),
                    },
                    owner: sdk::address_word(session.wallet.owner_address()),
                    role,
                }
            })
            .collect::<Vec<_>>();
        let mut detected = vec![];
        for batch in detection.chunks(1024) {
            let matches = decryptor.detect(batch)?;
            if matches.len() != batch.len() {
                return Err("native detection result count mismatch".into());
            }
            detected.extend(matches);
        }
        if detected.len() != candidates.len() {
            return Err("native detection result count mismatch".into());
        }
        for (((key, candidate), context), detected) in
            candidates.into_iter().zip(detection.iter()).zip(detected)
        {
            if !detected {
                unresolved.remove(key);
                continue;
            }
            let (leaf, outcome) = match candidate {
                Candidate::Note(note) => (
                    &note.leaf,
                    decryptor.decrypt_note_outcome(
                        &note.delivery.ciphertext,
                        &context.context,
                        context.owner,
                    )?,
                ),
                Candidate::Credit(credit, role) => (
                    &credit.leaf,
                    decryptor.decrypt_credit_outcome(
                        &credit.deliveries[if *role == CreditRole::Owner { 0 } else { 1 }]
                            .ciphertext,
                        &context.context,
                        *role,
                        context.owner,
                    )?,
                ),
            };
            let plain = match outcome {
                crate::delivery::DecryptionOutcome::NonRecipient => {
                    unresolved.remove(key);
                    continue;
                }
                crate::delivery::DecryptionOutcome::AuthenticationFailed => {
                    let receipt = if let Some(checks) = &mut checks {
                        checks.receipt(leaf.transaction_hash)?
                    } else {
                        self.receipts
                            .iter()
                            .find(|r| r.transaction_hash == leaf.transaction_hash)
                            .ok_or("unresolved receipt unavailable")?
                    };
                    unresolved.insert(
                        key.clone(),
                        UnresolvedDelivery {
                            receipt: receipt.clone(),
                            key: key.clone(),
                        },
                    );
                    continue;
                }
                crate::delivery::DecryptionOutcome::Plaintext(p) => p,
            };
            let fixed = AuthenticatedPlaintext(zeroize::Zeroizing::new(plain));
            if let Some(checks) = &mut checks {
                checks.relevant(leaf.transaction_hash)?;
            }
            let value = match candidate {
                Candidate::Note(note) => Decoded::Note(
                    session
                        .wallet
                        .decrypt_note(&fixed, &note.delivery.ciphertext, &context.context)?
                        .ok_or("authenticated plaintext missing")?,
                ),
                Candidate::Credit(credit, role) => Decoded::Credit(
                    session
                        .wallet
                        .decrypt_credit(
                            &fixed,
                            &credit.deliveries[if *role == CreditRole::Owner { 0 } else { 1 }]
                                .ciphertext,
                            &context.context,
                            *role,
                        )?
                        .ok_or("authenticated plaintext missing")?,
                ),
            };
            unresolved.remove(key);
            decoded.push((candidate.clone(), value));
        }
        // Empty compact pages never leave this call for decryption. Keep the
        // final source and primary checks below, after all live inventory reads.
        let empty_compact = self.compact && self.receipts.is_empty() && self.candidates.is_empty();
        if session.source.context() != session.scope.context
            || !self.offline
                && !empty_compact
                && session.source.block(self.anchor.number)? != self.anchor
        {
            return Err("canonical refresh anchor changed".into());
        }
        if !self.offline && !empty_compact {
            session.invisi.chain.canonical(&self.anchor)?;
            let mut checked =
                std::collections::BTreeMap::from([(self.anchor.number, &self.anchor)]);
            for receipt in self.receipts.iter().filter(|_| !self.compact) {
                if self.public_generation.is_none() {
                    if session.source.receipt(receipt.transaction_hash)?.as_ref() != Some(receipt) {
                        return Err("canonical candidate receipt changed".into());
                    }
                    session.invisi.chain.canonical(&receipt.block)?;
                    continue;
                }
                match checked.entry(receipt.block.number) {
                    std::collections::btree_map::Entry::Occupied(entry) => {
                        if *entry.get() != &receipt.block {
                            return Err("conflicting canonical receipt block".into());
                        }
                    }
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        session.invisi.chain.canonical(&receipt.block)?;
                        entry.insert(&receipt.block);
                    }
                }
            }
        }
        if let (Some(history), Some(generation)) = (&session.public_history, self.public_generation)
        {
            if history.snapshot()?.generation != generation {
                return Err("public history generation changed".into());
            }
        }
        let mut next = self.base.clone();
        next.unresolved_delivery_count = Some(unresolved.len());
        next.unresolved_deliveries = unresolved;
        if self.options.reset {
            session.restore_archive(&mut next, false)?;
            next.uncovered_outcomes = Some(Vec::new());
            next.notes.clear();
            next.spend_index = SpendIndex::default();
            next.credits.clear();
            next.invalidated = false;
            next.observed_through = None;
            next.discovery_through = None;
            next.discovery_ranges.clear();
            next.compact_history = false;
            next.compact_inventory = None;
            next.compact_verified_height = None;
            // Replace the progress boundary with the first committed page.
            // Native finality and an authenticated target outlive the discovery mode.
            next.recovery_boundary = None;
            next.discovery_reset_revision = Some(
                next.revision
                    .checked_add(1)
                    .ok_or("wallet revision exhausted")?,
            );
            next.credit_replay_from = None;
            next.credit_replay_target = None;
            next.credit_replay_through = None;
        }
        let observation = if self.offline {
            self.anchor.clone()
        } else if let Some(reads) = &self.read_snapshot {
            reads.block.clone()
        } else {
            session.invisi.chain.snapshot()?
        };
        if !self.compact && !self.offline && !self.options.reset {
            session.reconcile_outcomes(&mut next, &observation)?;
        }
        if !self.compact && !self.offline {
            if let Some(goal) = &next.compact_indexed_head {
                if goal.number <= observation.number
                    && !session.header_matches(goal, &observation)?
                {
                    next.compact_indexed_head = None;
                }
            }
        }
        // Keep event origin and committed coverage at the page endpoint. For old
        // events that root may no longer be listed. Verify paths at the same
        // live observation as consumption, even when scanning a bounded gap.
        let membership_anchor = if self.compact {
            &self
                .read_snapshot
                .as_ref()
                .ok_or("missing compact observation")?
                .block
        } else {
            &self.anchor
        };
        // Only authenticated wallet matches share a root lookup. Paths remain
        // local to this page and are recomputed by membership_for before use.
        let batched;
        let paths = if self.offline {
            Some(&self.memberships)
        } else if self.compact && decoded.len() > 1 {
            batched = compact_paths(session, &decoded, membership_anchor)?;
            Some(&batched)
        } else {
            None
        };
        let mut fresh_roots = BTreeSet::new();
        let mut note_count = 0;
        let mut credit_count = 0;
        let mut fresh_credit_from: Option<u64> = None;
        for (candidate, value) in decoded {
            match (candidate, value) {
                (Candidate::Note(output), Decoded::Note(note)) => {
                    if note.context != session.scope.context
                        || note.token_address != sdk::address_word(output.leaf.token)
                        || sdk::field_word(note.commitment().map_err(|e| e.to_string())?)
                            != output.leaf.commitment
                    {
                        return Err("decoded Note receipt context mismatch".into());
                    }
                    let (root, path) =
                        membership_for(session, &output.leaf, membership_anchor, paths)?;
                    fresh_roots.insert((output.leaf.tree_id, sdk::field_word(root)));
                    let nullifier = sdk::field_word(note.nullifier().map_err(|e| e.to_string())?);
                    let reserved_by = next
                        .notes
                        .get(&output.leaf.commitment)
                        .and_then(|n| n.reserved_by.clone());
                    if let Some(previous) = next.notes.get(&output.leaf.commitment) {
                        if previous.input.note != note
                            || previous.input.tree_id != output.leaf.tree_id
                            || previous.input.leaf_index as u32 != output.leaf.leaf_index
                            || previous.transaction_hash != B256::ZERO
                                && previous.transaction_hash != output.leaf.transaction_hash
                        {
                            return Err("conflicting canonical Note identity".into());
                        }
                    }
                    next.notes.insert(
                        output.leaf.commitment,
                        StoredNote {
                            input: NoteInput {
                                note,
                                tree_id: output.leaf.tree_id,
                                leaf_index: u16::try_from(output.leaf.leaf_index)
                                    .map_err(|_| "leaf index overflow")?,
                                path,
                                root,
                            },
                            commitment: output.leaf.commitment,
                            nullifier,
                            block: output.leaf.block,
                            transaction_hash: output.leaf.transaction_hash,
                            spent: false,
                            reserved_by,
                        },
                    );
                    note_count += 1;
                }
                (Candidate::Credit(output, role), Decoded::Credit(delivery)) => {
                    if !next
                        .credits
                        .contains_key(&credit_key(output.leaf.commitment, role))
                    {
                        fresh_credit_from =
                            Some(fresh_credit_from.map_or(output.leaf.block.number, |n| {
                                n.min(output.leaf.block.number)
                            }));
                    }
                    insert_credit(
                        session,
                        &mut next,
                        &output.leaf,
                        delivery,
                        role,
                        membership_anchor,
                        paths,
                    )?;
                    if let Some(credit) =
                        next.credits.get(&credit_key(output.leaf.commitment, role))
                    {
                        fresh_roots.insert((credit.tree_id, sdk::field_word(credit.root)));
                    }
                    credit_count += 1;
                }
                _ => return Err("decoded wallet result mismatch".into()),
            }
        }
        let mut changes = inventory::Changes::default();
        // One nullifier can belong to both roles. Index keys rather than copying
        // secret-bearing records, and extend the index as successors are recovered.
        let mut credit_parents: BTreeMap<B256, Vec<String>> = BTreeMap::new();
        for (key, record) in &next.credits {
            credit_parents
                .entry(record.nullifier)
                .or_default()
                .push(key.clone());
        }
        let owned_inputs = next
            .notes
            .values()
            .map(|n| n.nullifier)
            .collect::<BTreeSet<_>>();
        let reverse_gap = self.options.from_block
            > next.discovery_through.as_ref().map_or_else(
                || session.source.deployment_start(),
                |b| b.number.saturating_add(1),
            );
        // A canonical draw can recover an owned successor using its authenticated predecessor shared key.
        for receipt in &self.receipts {
            if !receipt.success {
                continue;
            }
            let records =
                protocol::decode_receipt_outputs_with_context(session.scope.context, receipt)?;
            if let Some(checks) = &mut checks {
                if next.spend_index.record(
                    receipt,
                    &records,
                    &owned_inputs,
                    reverse_gap && session.source.trusts_compact_events(),
                    session.scope.owner_address,
                )? {
                    checks.relevant(receipt.transaction_hash)?;
                }
            }
            if self.inventory_mode == inventory::Mode::Incremental {
                changes.record(&records, receipt.block.number);
            }
            for (log_index, event) in records.events {
                if let P::InvisiCoreEvents::CreditStateTransition(event) = event {
                    for (i, nullifier) in event.state.nullifiers.iter().enumerate() {
                        let predecessors =
                            credit_parents.get(nullifier).cloned().unwrap_or_default();
                        for previous_key in predecessors {
                            let previous = next
                                .credits
                                .get(&previous_key)
                                .ok_or("Credit predecessor disappeared")?
                                .clone();
                            let commitment = event.state.creditCommitments[i];
                            let key = credit_key(commitment, previous.role);
                            if next.credits.contains_key(&key) {
                                continue;
                            }
                            if let Some(checks) = &mut checks {
                                checks.relevant(receipt.transaction_hash)?;
                            }
                            let recovered = crate::credit::recover_credit_state(
                                session.scope.context,
                                &previous.delivery.note,
                                &crate::credit::CreditStateRecovery {
                                    timestamp: receipt.block.timestamp,
                                    credit_nullifier: U256::from_be_slice(nullifier.as_slice()),
                                    state_commitment: U256::from_be_slice(commitment.as_slice()),
                                    recovery_amount: U256::from_be_slice(
                                        event.state.recoveryAmounts[i].as_slice(),
                                    ),
                                },
                            )
                            .map_err(|e| e.to_string())?;
                            let leaf = rpc::LeafMetadata {
                                block: receipt.block.clone(),
                                tree_id: u64::try_from(event.outputTreeId)
                                    .map_err(|_| "Credit tree overflow")?,
                                leaf_index: event.creditLeafIndices[i],
                                commitment,
                                token: sdk::word_address(previous.delivery.note.token_address)?,
                                transaction_hash: receipt.transaction_hash,
                                log_index,
                                kind: "CreditStateTransition".into(),
                            };
                            insert_credit(
                                session,
                                &mut next,
                                &leaf,
                                CreditDeliveryState {
                                    note: recovered,
                                    owner_receiving_keys: previous.delivery.owner_receiving_keys,
                                    spender_receiving_keys: previous
                                        .delivery
                                        .spender_receiving_keys,
                                },
                                previous.role,
                                membership_anchor,
                                if self.offline {
                                    Some(&self.memberships)
                                } else {
                                    None
                                },
                            )?;
                            let recovered =
                                next.credits.get(&key).ok_or("recovered Credit missing")?;
                            credit_parents
                                .entry(recovered.nullifier)
                                .or_default()
                                .push(key);
                            fresh_credit_from = Some(
                                fresh_credit_from
                                    .map_or(leaf.block.number, |n| n.min(leaf.block.number)),
                            );
                            credit_count += 1;
                        }
                    }
                }
            }
        }
        self.reconcile_reset_journal(&mut next, &observation)?;
        if !self.offline {
            if next
                .notes
                .values()
                .any(|n| n.block.number > observation.number)
                || next
                    .credits
                    .values()
                    .any(|c| c.block.number > observation.number)
            {
                return Err("primary observation predates wallet inventory".into());
            }
            self.update_inventory(&mut next, &observation, changes, empty_compact)?;
        } else {
            next.compact_inventory = None;
        }
        let mut completions = self.completion.clone().unwrap_or_default();
        let mut completion_receipts = self
            .receipts
            .iter()
            .filter(|_| !self.compact)
            .map(|r| (r.transaction_hash, r.clone()))
            .collect::<BTreeMap<_, _>>();
        if !self.offline && self.inventory_mode != inventory::Mode::Review {
            for operation in next
                .operations
                .values()
                .filter(|o| !o.status.terminal() && o.transaction_hash.is_some())
            {
                if completions.iter().any(|(id, _, _)| id == &operation.id) {
                    continue;
                }
                let hash = operation
                    .transaction_hash
                    .ok_or("tracked transaction hash missing")?;
                let receipt = if let Some(r) = completion_receipts.get(&hash) {
                    Some(r.clone())
                } else {
                    session.source.receipt(hash)?
                };
                if let Some(receipt) = receipt {
                    if receipt.transaction_hash != hash {
                        return Err("inflight receipt hash mismatch".into());
                    }
                    if receipt.block.number > observation.number {
                        continue;
                    }
                    session.invisi.chain.canonical(&receipt.block)?;
                    completions.push((operation.id.clone(), operation.generation, receipt.success));
                    completion_receipts.insert(hash, receipt);
                }
            }
        }
        {
            for (id, generation, success) in &completions {
                let record = next
                    .operations
                    .get_mut(id)
                    .ok_or("operation journal disappeared")?;
                if record.generation != *generation {
                    return Err("stale operation reconciliation".into());
                }
                let hash = record
                    .transaction_hash
                    .ok_or("operation transaction hash missing")?;
                let transaction = session
                    .source
                    .transaction(hash)?
                    .ok_or("canonical transaction missing")?;
                let call = record.call.as_ref().ok_or("operation calldata missing")?;
                if transaction.hash != hash
                    || transaction.chain_id != session.scope.context.chain_id
                    || transaction.to != Some(call.to)
                    || !super::operation::record_matches_transaction_data(
                        record,
                        &transaction.input,
                    )
                    || transaction.value != call.value
                    || transaction.block.as_ref().is_none_or(|block| {
                        completion_receipts
                            .get(&hash)
                            .is_none_or(|r| r.block != *block)
                    })
                {
                    return Err("reconciliation transaction differs from exported call".into());
                }
                record.pending_reset_check = None;
                record.status = if *success {
                    OperationStatus::Confirmed
                } else {
                    OperationStatus::Reverted
                };
                record.resolved_at = Some(
                    completion_receipts
                        .get(&hash)
                        .ok_or("completion receipt unavailable")?
                        .block
                        .clone(),
                );
                record.generation = record
                    .generation
                    .checked_add(1)
                    .ok_or("operation generation exhausted")?;
            }
        }
        next.observed_through = if self.offline {
            None
        } else {
            Some(observation.clone())
        };
        // Keep the evidence source with the encrypted account, including when
        // a different session or store instance resumes the same deployment.
        if self.compact && (self.completion.is_none() || self.replay_advance.is_some()) {
            next.compact_history = true;
        }
        if self.completion.is_none() {
            if self.compact {
                next.compact_verified_height = Some(
                    next.compact_verified_height
                        .unwrap_or(0)
                        .max(self.discovery_block.number),
                );
            }
            if next.discovery_ranges.is_empty() {
                if let Some(previous) = &next.discovery_through {
                    next.discovery_ranges
                        .push(crate::public_history::CoverageRange {
                            from_block: session.source.deployment_start(),
                            block: previous.clone(),
                        });
                }
            }
            next.discovery_ranges = crate::public_history::merge_coverage(
                &next.discovery_ranges,
                crate::public_history::CoverageRange {
                    from_block: self.options.from_block,
                    block: self.discovery_block.clone(),
                },
            )?;
            next.discovery_through = next
                .discovery_ranges
                .iter()
                .find(|r| r.from_block == session.source.deployment_start())
                .map(|r| r.block.clone());
            next.recovery_boundary
                .get_or_insert(self.options.from_block);
        }
        if self.compact {
            next.spend_index.finish(
                &next.notes,
                next.discovery_through.as_ref().map(|b| b.number),
                session.scope.owner_address,
            );
        }
        if let (Some(index), Some(end)) = (&mut next.compact_inventory, &next.discovery_through) {
            index.prune(end.number);
        }
        if self.queue_credit_replay {
            if let Some(from) = fresh_credit_from {
                let maximum = next
                    .discovery_ranges
                    .last()
                    .map_or(self.anchor.number, |r| r.block.number)
                    .max(self.anchor.number);
                schedule_credit_replay(&mut next, from, maximum)?;
            }
        }
        if let Some((through, revision, required)) = self.replay_advance {
            if next.credit_replay_revision == revision {
                next.credit_replay_through = Some(through);
                if through >= required {
                    next.credit_replay_from = None;
                    next.credit_replay_target = None;
                    next.credit_replay_through = None;
                }
            }
        }
        next.public_history_generation = self.public_generation.or(next.public_history_generation);
        let no_fresh_roots = BTreeSet::new();
        if self.offline || self.inventory_only {
            next.preparation_snapshot = None;
        } else {
            session.retain_preparation(
                &mut next,
                &observation,
                if &observation == membership_anchor {
                    &fresh_roots
                } else {
                    &no_fresh_roots
                },
            )?;
        }
        if !self.offline {
            if !self.compact {
                session.invisi.chain.canonical(&observation)?;
                session.invisi.chain.canonical(&self.anchor)?;
                session.check_receipt_branch(&self.base, &observation, self.options.reset)?;
            }
            if session.invisi.chain.context() != session.scope.context {
                return Err("refresh chain identity changed".into());
            }
        }
        if let (Some(history), Some(generation)) = (&session.public_history, self.public_generation)
        {
            if history.snapshot()?.generation != generation {
                return Err("public history generation changed before commit".into());
            }
        }
        if let Some(token) = &self.cancellation {
            token.check()?;
        }
        if self.compact {
            next.compact_indexed_head = self.compact_indexed_head.clone();
            // A completely empty increment performed its live batch after the
            // download. Reuse it only if there were no further chain reads.
            let fenced = self.fenced_empty
                && empty_compact
                && self.can_extend_inventory(&self.base, &observation);
            if !fenced && session.source.block(self.discovery_block.number)? != self.discovery_block
            {
                return Err("compact endpoint changed before commit".into());
            }
            // Keep this final observation independent of planning and page reads.
            // Deduplicate exact matches only, never conflicting hashes at one height.
            let mut fences = vec![self.discovery_block.clone()];
            for block in [
                Some(&observation),
                Some(&self.anchor),
                self.compact_checkpoint.as_ref(),
                self.base
                    .observed_through
                    .as_ref()
                    .filter(|_| !self.options.reset),
            ]
            .into_iter()
            .flatten()
            {
                if !fences.contains(block) {
                    fences.push(block.clone());
                }
            }
            if !fenced {
                session.invisi.chain.canonical_batch(&fences)?;
            }
            if session.invisi.chain.context() != session.scope.context {
                return Err("refresh chain identity changed".into());
            }
            if let Some(checkpoint) = &self.compact_checkpoint {
                next.compact_checkpoint = Some(checkpoint.clone());
            }
            if let (Some(history), Some(generation)) =
                (&session.public_history, self.public_generation)
            {
                if self.completion.is_none() {
                    history.store.record_compact_coverage(
                        &history.scope,
                        crate::public_history::CoverageRange {
                            from_block: self.options.from_block,
                            block: self.discovery_block.clone(),
                        },
                        generation,
                    )?;
                }
            }
            if let Some(token) = &self.cancellation {
                token.check()?;
            }
        }
        let expected = next.revision;
        session.commit(next)?;
        if let (Some(history), Some(generation)) = (&session.public_history, self.public_generation)
        {
            if history.snapshot()?.generation != generation {
                session.fence_public_history()?;
                return Err("public history generation changed during private commit".into());
            }
        }
        Ok(RefreshResult {
            block: self.anchor.clone(),
            notes: note_count,
            credits: credit_count,
            revision: expected + 1,
        })
    }
}
fn schedule_credit_replay(state: &mut WalletState, from: u64, target: u64) -> Result<()> {
    if state.credit_replay_from.is_none() || state.credit_replay_through.is_some_and(|n| from <= n)
    {
        state.credit_replay_through = None;
    }
    state.credit_replay_from = Some(state.credit_replay_from.map_or(from, |n| n.min(from)));
    state.credit_replay_target = Some(state.credit_replay_target.map_or(target, |n| n.max(target)));
    state.credit_replay_revision = state
        .credit_replay_revision
        .checked_add(1)
        .ok_or("credit replay revision exhausted")?;
    Ok(())
}

fn insert_credit(
    session: &WalletSession,
    state: &mut WalletState,
    leaf: &rpc::LeafMetadata,
    delivery: CreditDeliveryState,
    role: CreditRole,
    anchor: &CanonicalBlock,
    memberships: Option<&Vec<crate::public_history::CachedMembership>>,
) -> Result<()> {
    delivery.validate().map_err(|e| e.to_string())?;
    let identity = if role == CreditRole::Owner {
        delivery.note.owner_wallet_identity
    } else {
        delivery.note.spender_wallet_identity
    };
    if identity != sdk::address_word(session.wallet.owner_address())
        || delivery.note.context != session.scope.context
        || delivery.note.token_address != sdk::address_word(leaf.token)
        || sdk::field_word(delivery.note.commitment().map_err(|e| e.to_string())?)
            != leaf.commitment
    {
        return Err("Credit receipt owner or context mismatch".into());
    }
    let (root, path) = membership_for(session, leaf, anchor, memberships)?;
    let key = credit_key(leaf.commitment, role);
    if let Some(previous) = state.credits.get(&key) {
        if previous.tree_id != leaf.tree_id
            || previous.leaf_index as u32 != leaf.leaf_index
            || previous
                .delivery
                .note
                .commitment()
                .map_err(|e| e.to_string())?
                != delivery.note.commitment().map_err(|e| e.to_string())?
        {
            return Err("conflicting canonical Credit identity".into());
        }
    }
    let prior = state
        .credits
        .get(&key)
        .map(|c| (c.consumed, c.status, c.revoked));
    let nullifier = sdk::field_word(delivery.note.nullifier().map_err(|e| e.to_string())?);
    let reserved_by = state.credits.get(&key).and_then(|c| c.reserved_by.clone());
    state.credits.insert(
        key,
        StoredCredit {
            delivery,
            commitment: leaf.commitment,
            nullifier,
            tree_id: leaf.tree_id,
            leaf_index: u16::try_from(leaf.leaf_index).map_err(|_| "Credit index overflow")?,
            path,
            root,
            block: leaf.block.clone(),
            transaction_hash: leaf.transaction_hash,
            role,
            consumed: prior.is_some_and(|c| c.0),
            status: prior.map_or(0, |c| c.1),
            revoked: prior.is_some_and(|c| c.2),
            reserved_by,
        },
    );
    Ok(())
}

struct AuthenticatedPlaintext(zeroize::Zeroizing<Vec<u8>>);
impl crate::delivery::DeliveryDecryptor for AuthenticatedPlaintext {
    fn decrypt_note(
        &self,
        _: &[u8],
        _: &crate::delivery::DeliveryContext,
        _: U256,
    ) -> Result<Option<Vec<u8>>> {
        Ok(Some(self.0.to_vec()))
    }
    fn decrypt_credit(
        &self,
        _: &[u8],
        _: &crate::delivery::DeliveryContext,
        _: CreditRole,
        _: U256,
    ) -> Result<Option<Vec<u8>>> {
        Ok(Some(self.0.to_vec()))
    }
}
impl WalletSession {
    pub fn retry_unresolved(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
    ) -> Result<RefreshResult> {
        self.sync_view().retry_unresolved_inner(decryptor)
    }

    fn retry_unresolved_inner(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
    ) -> Result<RefreshResult> {
        let base = self.snapshot()?;
        let anchor = self.source.indexed_head()?;
        let mut receipts = BTreeMap::new();
        for unresolved in base.unresolved_deliveries.values() {
            receipts.insert(
                unresolved.receipt.transaction_hash,
                unresolved.receipt.clone(),
            );
        }
        let keys = base
            .unresolved_deliveries
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>();
        let mut pending = self.stage_refresh(
            base,
            anchor.clone(),
            receipts.into_values().collect(),
            RefreshOptions {
                from_block: anchor.number,
                to_block: Some(anchor.number),
                page_size: 1,
                reset: false,
            },
            Some(vec![]),
        )?;
        pending.candidates.retain(|key, _| keys.contains(key));
        pending.queue_credit_replay = true;
        pending.options.from_block = pending
            .receipts
            .iter()
            .map(|r| r.block.number)
            .min()
            .unwrap_or(anchor.number);
        pending.decrypt(decryptor)
    }
}

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub from_block: Option<u64>,
    pub to_block: Option<u64>,
    pub page_size: u64,
    pub reset: bool,
    pub offline: bool,
}
impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            from_block: None,
            to_block: None,
            page_size: 100,
            reset: false,
            offline: false,
        }
    }
}
impl WalletSession {
    pub fn scan(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        options: ScanOptions,
    ) -> Result<RefreshResult> {
        self.scan_with_progress(
            decryptor,
            options,
            &crate::public_history::CancellationToken::default(),
            |_| Ok(()),
        )
    }
    pub fn scan_with_progress(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        options: ScanOptions,
        cancel: &crate::public_history::CancellationToken,
        progress: impl FnMut(&RefreshResult) -> Result<()>,
    ) -> Result<RefreshResult> {
        if !options.offline && (self.trusted_sync.is_some() || self.source.trusts_compact_events())
        {
            return self.scan_compact_with_progress(decryptor, options, cancel, progress);
        }
        self.scan_with_receipts(decryptor, options, cancel, progress)
    }
    /// Explicit receipt-backed discovery and offline page preparation. Set
    /// `reset` to audit a range already discovered through compact history.
    pub fn scan_with_receipts(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        options: ScanOptions,
        cancel: &crate::public_history::CancellationToken,
        mut progress: impl FnMut(&RefreshResult) -> Result<()>,
    ) -> Result<RefreshResult> {
        cancel.check()?;
        self.check_reset_range(options.reset, options.from_block)?;
        self.fence_public_history()?;
        self.store
            .read_summary(&self.scope.key())?
            .require_receipt_coverage(options.reset)?;
        let validation = match (&self.public_history, options.offline) {
            (Some(history), false) => match history.validate_scan_coverage() {
                Ok(validation) => validation,
                Err(error) => {
                    self.fence_public_history()?;
                    return Err(error);
                }
            },
            _ => None,
        };
        if options.page_size == 0 || options.page_size > 256 {
            return Err("scan page size must be 1..256".into());
        }
        let indexed = if options.offline {
            let history = self
                .public_history
                .as_ref()
                .ok_or("offline scan requires public history")?;
            history
                .store
                .receipt_snapshot(&history.scope)?
                .indexed_head
                .ok_or("offline public head unavailable")?
        } else {
            self.source.indexed_head()?
        };
        let known = if options.offline {
            indexed.clone()
        } else {
            self.invisi.chain.canonical_snapshot()?
        };
        let read_snapshot =
            (!options.offline).then(|| Arc::new(ScanReadSnapshot::new(known.clone())));
        let target = options.to_block.unwrap_or(indexed.number);
        if !options.offline && known.number < target {
            return Err("primary observation is behind scan target".into());
        }
        let lower = options.from_block.unwrap_or(self.source.deployment_start());
        if target > indexed.number || lower < self.source.deployment_start() || lower > target {
            return Err("scan outside indexed history".into());
        }
        if !options.offline {
            self.check_receipt_branch(&self.snapshot()?, &known, options.reset)?;
            if let Some(history) = &self.public_history {
                history
                    .store
                    .note_head(&history.scope, indexed.clone(), known)?;
            }
        }
        let target_anchor = if options.offline {
            self.public_history
                .as_ref()
                .ok_or("offline public history unavailable")?
                .acquire_offline(target, target)?
                .0
                .block
        } else {
            self.source.block(target)?
        };
        if target_anchor.number != target {
            return Err("wrong scan target block".into());
        }
        let synthetic = crate::public_history::PublicHistorySnapshot {
            revision: 0,
            generation: 1,
            scope_key: String::new(),
            coverage: vec![],
            pages: vec![],
            through: None,
            indexed_head: Some(indexed.clone()),
            known_head: Some(indexed.clone()),
            finalized_head: None,
            reorg_from: None,
        };
        let history = if let Some(h) = &self.public_history {
            h.snapshot()?
        } else {
            synthetic
        };
        let initial = super::first_scan_range(
            &self.snapshot()?,
            &history,
            self.source.deployment_start(),
            lower,
            target,
            options.page_size,
            options.reset,
        );
        let mut reset = options.reset;
        let mut first = true;
        let mut notes = 0;
        let mut credits = 0;
        let mut last = None;
        loop {
            cancel.check()?;
            let state = self.snapshot()?;
            state.require_receipt_coverage(reset)?;
            if state.invalidated && !reset {
                return Err("wallet requires canonical resync".into());
            }
            let range = if first {
                initial.clone()
            } else {
                super::first_scan_range(
                    &state,
                    &history,
                    self.source.deployment_start(),
                    lower,
                    target,
                    options.page_size,
                    false,
                )
            };
            let Some(range) = range else { break };
            let settings = RefreshOptions {
                from_block: range.from_block,
                to_block: Some(range.to_block),
                page_size: options.page_size,
                reset,
            };
            let mut pending = if options.offline {
                let history = self
                    .public_history
                    .as_ref()
                    .ok_or("offline public history unavailable")?;
                let (page, generation) =
                    history.acquire_offline(range.from_block, range.to_block)?;
                let mut pending = self.stage_refresh(
                    state.clone(),
                    page.block.clone(),
                    page.receipts,
                    settings,
                    None,
                )?;
                pending.bind_acquired_generation(generation)?;
                pending.offline = true;
                pending.memberships = page.memberships;
                pending
            } else {
                self.refresh_at_head(settings, &indexed, validation.as_ref())?
            };
            pending.cancellation = Some(cancel.clone());
            pending.read_snapshot = read_snapshot.clone();
            pending.queue_credit_replay =
                range.direction == "backward" || state.discovery_through.is_none();
            pending.anchor = target_anchor.clone();
            cancel.check()?;
            let result = pending.decrypt(decryptor)?;
            notes += result.notes;
            credits += result.credits;
            let mut committed = result.clone();
            committed.block = pending.discovery_block.clone();
            progress(&committed)?;
            last = Some(result);
            first = false;
            reset = false;
        }
        if first {
            let state = self.snapshot()?;
            state.require_receipt_coverage(false)?;
            let anchor = target_anchor.clone();
            let mut pending = self.stage_refresh(
                state,
                anchor.clone(),
                vec![],
                RefreshOptions {
                    from_block: target,
                    to_block: Some(target),
                    page_size: 1,
                    reset: false,
                },
                Some(vec![]),
            )?;
            pending.offline = options.offline;
            pending.cancellation = Some(cancel.clone());
            pending.read_snapshot = read_snapshot.clone();
            last = Some(pending.decrypt(decryptor)?);
        }
        if !options.offline {
            credits += self.replay_credits_at(
                decryptor,
                &target_anchor,
                &indexed,
                options.page_size,
                cancel,
                read_snapshot,
            )?;
        }
        let mut result = last.ok_or("no scan result")?;
        result.notes = notes;
        result.credits = credits;
        result.revision = self.snapshot()?.revision;
        Ok(result)
    }
    pub fn replay_credits(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        target: u64,
        size: u64,
        cancel: &crate::public_history::CancellationToken,
    ) -> Result<usize> {
        if size == 0 || size > 256 {
            return Err("invalid credit replay page size".into());
        }
        if self.snapshot()?.credit_replay_from.is_none() {
            return Ok(0);
        }
        let indexed = self.source.indexed_head()?;
        let anchor = self.source.block(target)?;
        let observation = self.invisi.chain.snapshot()?;
        if observation.number < target {
            return Err("primary observation is behind replay target".into());
        }
        let read_snapshot = Arc::new(ScanReadSnapshot::new(observation));
        self.replay_credits_at(
            decryptor,
            &anchor,
            &indexed,
            size,
            cancel,
            Some(read_snapshot),
        )
    }
    fn replay_credits_at(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        anchor: &CanonicalBlock,
        indexed: &CanonicalBlock,
        size: u64,
        cancel: &crate::public_history::CancellationToken,
        read_snapshot: Option<Arc<ScanReadSnapshot>>,
    ) -> Result<usize> {
        let target = anchor.number;
        let state = self.snapshot()?;
        let Some(from) = state.credit_replay_from else {
            return Ok(0);
        };
        let required = state.credit_replay_target.unwrap_or(target).max(
            state
                .discovery_ranges
                .last()
                .map_or(target, |r| r.block.number),
        );
        let revision = state.credit_replay_revision;
        let mut start = state
            .credit_replay_through
            .map_or(from, |n| n.saturating_add(1));
        let mut count = 0;
        while start <= target {
            cancel.check()?;
            let end = start.saturating_add(size - 1).min(target);
            let mut pending = self.refresh_at_head(
                RefreshOptions {
                    from_block: start,
                    to_block: Some(end),
                    page_size: size,
                    reset: false,
                },
                indexed,
                None,
            )?;
            pending.candidates.clear();
            pending.completion = Some(vec![]);
            pending.anchor = anchor.clone();
            pending.replay_advance = Some((end, revision, required));
            pending.read_snapshot = read_snapshot.clone();
            pending.cancellation = Some(cancel.clone());
            cancel.check()?;
            count += pending.decrypt(decryptor)?.credits;
            if end == target {
                break;
            }
            start = end + 1;
        }
        Ok(count)
    }
}

fn compact_paths(
    session: &WalletSession,
    decoded: &[(Candidate, Decoded)],
    anchor: &CanonicalBlock,
) -> Result<Vec<crate::public_history::CachedMembership>> {
    let mut unique = BTreeSet::new();
    let mut inputs = Vec::new();
    for (candidate, _) in decoded {
        let leaf = match candidate {
            Candidate::Note(note) => &note.leaf,
            Candidate::Credit(credit, _) => &credit.leaf,
        };
        if unique.insert((leaf.tree_id, leaf.leaf_index, leaf.commitment)) {
            inputs.push(MembershipInput {
                tree_id: leaf.tree_id,
                leaf_index: leaf.leaf_index,
                commitment: leaf.commitment,
                root: None,
            });
        }
    }
    let mut paths = Vec::with_capacity(inputs.len());
    let mut known = BTreeSet::new();
    for chunk in inputs.chunks(256) {
        let proofs = session.source.memberships(chunk, anchor)?;
        if proofs.len() != chunk.len() {
            return Err("incomplete compact membership batch".into());
        }
        for (input, proof) in chunk.iter().zip(proofs) {
            if proof.block != *anchor
                || proof.tree_id != input.tree_id
                || proof.leaf_index != input.leaf_index
                || proof.leaf != input.commitment
            {
                return Err("membership response binding mismatch".into());
            }
            if known.insert((proof.tree_id, proof.root))
                && !session
                    .invisi
                    .chain
                    .known_root(proof.tree_id, proof.root, anchor)?
            {
                return Err("membership proof or canonical root mismatch".into());
            }
            paths.push(crate::public_history::CachedMembership {
                tree_id: input.tree_id,
                leaf_index: input.leaf_index,
                commitment: input.commitment,
                block: anchor.clone(),
                root: U256::from_be_slice(proof.root.as_slice()),
                path: proof
                    .path
                    .iter()
                    .map(|p| U256::from_be_slice(p.as_slice()))
                    .collect::<Vec<_>>()
                    .try_into()
                    .map_err(|_| "membership depth mismatch")?,
            });
        }
    }
    Ok(paths)
}

fn membership_for(
    session: &WalletSession,
    leaf: &rpc::LeafMetadata,
    anchor: &CanonicalBlock,
    cached: Option<&Vec<crate::public_history::CachedMembership>>,
) -> Result<(U256, [U256; 16])> {
    if let Some(cached) = cached {
        let proof = cached
            .iter()
            .find(|p| {
                p.tree_id == leaf.tree_id
                    && p.leaf_index == leaf.leaf_index
                    && p.commitment == leaf.commitment
            })
            .ok_or("offline public membership unavailable; synchronize page online")?;
        if proof.block.number > anchor.number || proof.block.number < leaf.block.number {
            return Err("offline proof snapshot is outside selected history; synchronize exact range online".into());
        }
        if sdk::merkle_root(
            U256::from_be_slice(leaf.commitment.as_slice()),
            u16::try_from(leaf.leaf_index).map_err(|_| "leaf index overflow")?,
            &proof.path,
        )? != proof.root
        {
            return Err("offline public membership mismatch".into());
        }
        Ok((proof.root, proof.path))
    } else {
        session.verified_membership(leaf, anchor)
    }
}

#[cfg(test)]
mod replay_schedule_tests {
    use super::*;
    #[test]
    fn later_grant_preserves_committed_replay_progress_but_earlier_parent_rewinds() {
        let mut state = WalletState::default();
        schedule_credit_replay(&mut state, 10, 100).unwrap();
        state.credit_replay_through = Some(50);
        schedule_credit_replay(&mut state, 70, 120).unwrap();
        assert_eq!(state.credit_replay_through, Some(50));
        assert_eq!(state.credit_replay_target, Some(120));
        schedule_credit_replay(&mut state, 20, 110).unwrap();
        assert_eq!(state.credit_replay_through, None);
        assert_eq!(state.credit_replay_from, Some(10));
        assert_eq!(state.credit_replay_target, Some(120));
    }
}

#[cfg(test)]
mod bounded_read_tests {
    use super::*;
    #[test]
    fn four_workers_overlap_and_merge_in_input_order() {
        let barrier = std::sync::Barrier::new(4);
        let active = std::sync::atomic::AtomicUsize::new(0);
        let peak = std::sync::atomic::AtomicUsize::new(0);
        let output = bounded_reads(&[1, 2, 3, 4, 5, 6, 7, 8], &|value| {
            let count = active.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            peak.fetch_max(count, std::sync::atomic::Ordering::SeqCst);
            barrier.wait();
            active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            Ok(value * 2)
        })
        .unwrap();
        assert_eq!(output, vec![2, 4, 6, 8, 10, 12, 14, 16]);
        assert_eq!(peak.load(std::sync::atomic::Ordering::SeqCst), 4);
    }
    #[test]
    fn worker_error_discards_all_results() {
        assert!(bounded_reads(&[1, 2, 3, 4, 5], &|value| {
            if *value == 3 {
                Err("read failed".into())
            } else {
                Ok(*value)
            }
        })
        .is_err());
    }
}
