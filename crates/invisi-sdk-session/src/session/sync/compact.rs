//! Sparse discovery into the same authenticated wallet commit path as receipt scans.
pub(super) mod fast;
mod reorg;
use super::*;
use rpc::{EventBatch, EventDirection, EventRange, MAX_EVENT_BLOCKS};

/// A healthy automatic scan found no indexed interval yet. No private reset,
/// coverage or progress callback occurred. Retry the missing ranges later.
pub const COMPACT_HISTORY_PENDING: &str = "no indexed compact coverage yet";

fn audit_page(source: &dyn SessionSource, projections: &[CanonicalReceipt]) -> Result<bool> {
    let mut expected = BTreeMap::new();
    for tx in projections {
        if expected
            .insert(tx.block.number, &tx.block)
            .is_some_and(|old| old != &tx.block)
        {
            return Err("conflicting compact block".into());
        }
    }
    if expected.is_empty() {
        return Ok(false);
    }
    let numbers = expected.keys().copied().collect::<Vec<_>>();
    let Some(result) = source.compact_audit_headers(&numbers) else {
        return Ok(false);
    };
    if result?.iter().ne(expected.into_values()) {
        return Err("compact audit header mismatch".into());
    }
    Ok(true)
}

/// Only a locally relevant transaction requires independent evidence. An
/// unresolved delivery always needs a real receipt for persistent retry.
pub(super) struct CompactChecks<'a> {
    session: &'a WalletSession,
    indexed: BTreeMap<B256, &'a CanonicalReceipt>,
    audited: BTreeMap<B256, CanonicalReceipt>,
    headers: BTreeSet<B256>,
    batch_verified: bool,
}
impl<'a> CompactChecks<'a> {
    pub(super) fn new(
        session: &'a WalletSession,
        projections: &'a [CanonicalReceipt],
    ) -> Result<Self> {
        // Check every changed height in the public page, independent of wallet
        // matches. Never publish private coverage on partial or conflicting replies.
        let batch_verified = audit_page(session.source.as_ref(), projections)?;
        Ok(Self {
            batch_verified,
            session,
            indexed: projections
                .iter()
                .map(|tx| (tx.transaction_hash, tx))
                .collect(),
            audited: BTreeMap::new(),
            headers: BTreeSet::new(),
        })
    }

    pub(super) fn receipt(&mut self, hash: B256) -> Result<&CanonicalReceipt> {
        match self.audited.entry(hash) {
            std::collections::btree_map::Entry::Occupied(entry) => Ok(entry.into_mut()),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let tx = self
                    .indexed
                    .get(&hash)
                    .ok_or("missing compact transaction")?;
                let receipt = self
                    .session
                    .source
                    .receipt(hash)?
                    .ok_or("missing compact audit receipt")?;
                let core = sdk::word_address(self.session.scope.context.protocol_address)?;
                if receipt.transaction_hash != hash
                    || !receipt.success
                    || receipt.block != tx.block
                    || receipt
                        .logs
                        .iter()
                        .filter(|log| log.address == core)
                        .ne(&tx.logs)
                {
                    return Err("compact transaction disagrees with canonical receipt".into());
                }
                self.session.invisi.chain.canonical(&receipt.block)?;
                Ok(entry.insert(receipt))
            }
        }
    }

    pub(super) fn relevant(&mut self, hash: B256) -> Result<()> {
        if self.batch_verified {
            return self
                .indexed
                .contains_key(&hash)
                .then_some(())
                .ok_or_else(|| "missing compact transaction".into());
        }
        if !self.session.source.trusts_compact_events() {
            self.receipt(hash)?;
        } else {
            let tx = self
                .indexed
                .get(&hash)
                .ok_or("missing compact transaction")?;
            if self.headers.insert(tx.block.hash) {
                self.session.invisi.chain.canonical(&tx.block)?;
            }
        }
        Ok(())
    }
}

impl WalletSession {
    /// Explicit compact discovery. Independent readers still check actual
    /// receipts for locally relevant transactions. See `scan_compact_with_progress`.
    pub fn scan_compact(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        options: ScanOptions,
    ) -> Result<RefreshResult> {
        self.scan_compact_with_progress(decryptor, options, &CancellationToken::default(), |_| {
            Ok(())
        })
    }

    /// Fetch up to one million inclusive heights per request. `page_size` limits
    /// changed heights per wallet commit. The indexed head bounds discovery,
    /// while a verified native checkpoint protects reversible observations.
    /// `COMPACT_HISTORY_PENDING` means no indexed overlap in any missing range.
    pub fn scan_compact_with_progress(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        options: ScanOptions,
        cancel: &CancellationToken,
        progress: impl FnMut(&RefreshResult) -> Result<()>,
    ) -> Result<RefreshResult> {
        self.scan_compact_with_behavior(
            decryptor,
            options,
            RefreshBehavior::default(),
            cancel,
            progress,
        )
    }

    /// Online clients may defer offline preparation without skipping discovery,
    /// receipt authentication, spent observations or reorg reconciliation.
    pub fn scan_compact_with_behavior(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        options: ScanOptions,
        behavior: RefreshBehavior,
        cancel: &CancellationToken,
        progress: impl FnMut(&RefreshResult) -> Result<()>,
    ) -> Result<RefreshResult> {
        self.sync_view()
            .scan_compact_inner(decryptor, options, Some(behavior), cancel, progress)
    }

    /// Background discovery only. Apply compact spends, check affected inputs
    /// against the live chain, and periodically reconcile the full inventory.
    /// Payment and explicit full refreshes must use their own live reads.
    pub fn scan_compact_incremental(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        options: ScanOptions,
        cancel: &CancellationToken,
        progress: impl FnMut(&RefreshResult) -> Result<()>,
    ) -> Result<RefreshResult> {
        self.sync_view()
            .scan_compact_inner(decryptor, options, None, cancel, progress)
    }

    fn scan_compact_inner(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        options: ScanOptions,
        full: Option<RefreshBehavior>,
        cancel: &CancellationToken,
        mut progress: impl FnMut(&RefreshResult) -> Result<()>,
    ) -> Result<RefreshResult> {
        cancel.check()?;
        self.check_reset_range(options.reset, options.from_block)?;
        if options.offline || !(1..=256).contains(&options.page_size) {
            return Err("compact scan requires online access and page size 1..256".into());
        }
        let state = self.snapshot()?;
        if state.invalidated && !options.reset {
            return Err("wallet requires canonical resync".into());
        }
        let deployment = self.source.deployment_start();
        let from = options.from_block.unwrap_or(deployment);
        let to = options.to_block.unwrap_or(rpc::MAX_SAFE_INTEGER);
        if from < deployment || to < from || to > rpc::MAX_SAFE_INTEGER {
            return Err("invalid compact wallet range".into());
        }
        if full.is_none() && !options.reset {
            if let Some(result) =
                self.try_increment(decryptor, &state, &options, cancel, &mut progress)?
            {
                return Ok(result);
            }
        }
        let known = if full.is_none() {
            self.invisi.chain.compact_snapshot()?
        } else {
            self.invisi.chain.canonical_snapshot()?
        };
        let limit = to.min(known.number);
        if limit < deployment {
            return Err(COMPACT_HISTORY_PENDING.into());
        }
        let (indexed, checkpoint) = self
            .source
            .compact_heads(known.number)?
            .ok_or(COMPACT_HISTORY_PENDING)?;
        if indexed.number > known.number
            || indexed.number < deployment
            || indexed.hash == B256::ZERO
            || (indexed.number == known.number && indexed != known)
        {
            return Err("invalid compact history target".into());
        }
        // The primary reader already checked the full snapshot above. A lower
        // index still needs an independent header. Reconciliation fences known.
        if indexed != known {
            self.invisi.chain.canonical(&indexed)?;
        }
        let (state, checkpoint, indexed_head) =
            self.reconcile_compact(state, &indexed, &known, checkpoint, options.reset, None)?;
        let generation = self.history_generation()?;
        if state.compact_history
            && !state.invalidated
            && state.public_history_generation != generation
        {
            return Err("public generation changed during compact planning".into());
        }
        let target = indexed.number.min(limit);
        if target < from {
            if !options.reset && state.compact_indexed_head.as_ref() != Some(&indexed_head) {
                let mut next = state;
                next.compact_indexed_head = Some(indexed_head);
                self.commit(next)?;
            }
            return Err(COMPACT_HISTORY_PENDING.into());
        }
        let ranges = if options.reset {
            vec![]
        } else {
            account_coverage(&state, deployment)
        };
        let highest = ranges.last().map(|r| r.block.number);
        let mut gaps = missing_ranges(&ranges, from, target);
        // A bounded historical request can cover many disjoint holes in one
        // public response. Never combine a forward tip with backward recovery.
        let joined = gaps.len() > 1
            && target - from < MAX_EVENT_BLOCKS
            && highest.is_some_and(|n| target <= n);
        if joined {
            let end = gaps.last().unwrap().to_block;
            gaps.truncate(1);
            gaps[0].to_block = end;
        }
        let mut scan = CompactScan {
            fenced_empty: false,
            full,
            session: self,
            retained: if joined { &ranges } else { &[] },
            cancel,
            decryptor,
            generation,
            reads: Arc::new(ScanReadSnapshot::new(known)),
            page_size: options.page_size as usize,
            reset: options.reset,
            revision: state.revision,
            result: None,
            indexed_head,
            checkpoint,
            unchanged: None,
            progress: &mut progress,
        };
        if gaps.is_empty() {
            // An up-to-date wallet still needs live consumption and revocation
            // checks. The observation itself must never create new coverage.
            let anchor = self.source.block(target)?;
            if anchor.number != target {
                return Err("wrong compact refresh height".into());
            }
            scan.commit(target, anchor, vec![], CompactMode::Inventory)?;
        } else {
            // Freeze this work list. An automatically trimmed tip is attempted
            // once and does not prevent recovery of older history.
            for gap in gaps.into_iter().rev() {
                let direction = if highest.is_some_and(|n| gap.from_block > n) {
                    EventDirection::Forward
                } else {
                    EventDirection::Backward
                };
                scan.walk(
                    gap.from_block,
                    gap.to_block,
                    direction,
                    CompactMode::Discover,
                )?;
            }
        }
        // A pending tip must not prevent replay of already discovered Credit
        // history. An unstarted reset, however, leaves the old account intact.
        if scan.reset {
            return Err(COMPACT_HISTORY_PENDING.into());
        }
        let latest = self.snapshot()?;
        if let (Some(start), Some(last)) = (
            latest.credit_replay_from,
            account_coverage(&latest, deployment).last(),
        ) {
            let start = latest
                .credit_replay_through
                .map_or(start, |n| n.saturating_add(1));
            let end = last.block.number;
            let required = latest.credit_replay_target.unwrap_or(end).max(end);
            scan.walk(
                start,
                target.min(end),
                EventDirection::Forward,
                CompactMode::Replay {
                    revision: latest.credit_replay_revision,
                    required,
                },
            )?;
        }
        if let Some(result) = scan.result {
            return Ok(result);
        }
        if let Some(block) = scan.unchanged {
            if options.to_block.is_none() && latest.revision == scan.revision {
                // A successful poll with no newly indexed blocks is a no-op.
                // Do not issue a discovery callback or update spendability.
                return Ok(RefreshResult {
                    block,
                    revision: scan.revision,
                    notes: 0,
                    credits: 0,
                });
            }
        }
        // A healthy first response may be empty even though the service
        // authenticated its target. Remember the obligation independently
        // of the public cache, without starting a reset or adding coverage.
        if !options.reset
            && !latest.compact_history
            && latest.discovery_ranges.is_empty()
            && latest.discovery_through.is_none()
            && latest.compact_indexed_head.as_ref() != Some(&scan.indexed_head)
            && latest.revision == scan.revision
        {
            let mut next = latest;
            next.compact_indexed_head = Some(scan.indexed_head);
            self.commit(next)?;
        }
        Err(COMPACT_HISTORY_PENDING.into())
    }
}

#[derive(Clone, Copy)]
enum CompactMode {
    Discover,
    Inventory,
    Replay { revision: u64, required: u64 },
}

struct CompactScan<'a> {
    fenced_empty: bool,
    full: Option<RefreshBehavior>,
    session: &'a WalletSession,
    retained: &'a [crate::public_history::CoverageRange],
    cancel: &'a CancellationToken,
    decryptor: &'a dyn crate::delivery::DeliveryDecryptor,
    generation: Option<u64>,
    reads: Arc<ScanReadSnapshot>,
    page_size: usize,
    reset: bool,
    revision: u64,
    result: Option<RefreshResult>,
    indexed_head: CanonicalBlock,
    checkpoint: Option<CanonicalBlock>,
    unchanged: Option<CanonicalBlock>,
    progress: &'a mut dyn FnMut(&RefreshResult) -> Result<()>,
}

impl CompactScan<'_> {
    fn walk(
        &mut self,
        mut lo: u64,
        mut hi: u64,
        direction: EventDirection,
        mode: CompactMode,
    ) -> Result<()> {
        let forward = direction == EventDirection::Forward;
        while lo <= hi {
            self.cancel.check()?;
            let range = EventRange {
                from_block: if forward {
                    lo
                } else {
                    lo.max(hi.saturating_sub(MAX_EVENT_BLOCKS - 1))
                },
                to_block: if forward {
                    hi.min(lo + MAX_EVENT_BLOCKS - 1)
                } else {
                    hi
                },
                direction,
                block_hash: None,
            };
            let mut scanner = self.session.source.compact_scanner(&range)?;
            validate_scanner(self.session, &scanner, &range)?;
            let mut reached_end = false;
            let mut covered = false;
            while !scanner.finished() {
                self.cancel.check()?;
                let page = scanner.next_page().map_err(|e| e.to_string())?;
                self.cancel.check()?;
                if let Some(batch) = page {
                    reached_end |= batch.block.number == range.to_block;
                    self.apply_batch(batch, forward, mode)?;
                    covered = true;
                }
            }
            if forward {
                if !reached_end {
                    if !covered && matches!(mode, CompactMode::Discover) {
                        self.check_unchanged_tip(lo)?;
                    }
                    break;
                }
                lo = range.to_block + 1;
            } else if range.from_block == lo {
                break;
            } else {
                hi = range.from_block - 1;
            }
        }
        Ok(())
    }

    fn check_unchanged_tip(&mut self, from: u64) -> Result<()> {
        let state = self.session.snapshot()?;
        if self.reset || !state.compact_history || state.revision != self.revision {
            return Ok(());
        }
        let ranges = account_coverage(&state, self.session.source.deployment_start());
        let Some(end) = ranges
            .last()
            .map(|r| &r.block)
            .filter(|b| b.number.checked_add(1) == Some(from))
        else {
            return Ok(());
        };
        if state.compact_verified_height == Some(end.number) {
            self.unchanged = Some(end.clone());
        }
        Ok(())
    }

    fn apply_batch(&mut self, batch: EventBatch, forward: bool, mode: CompactMode) -> Result<()> {
        let mut from = batch.from_block;
        let mut to = batch.block.number;
        // Filter against the immutable, branch-checked account snapshot, not
        // public cache coverage. A credit replay must still see every change.
        let retained = if matches!(mode, CompactMode::Discover) {
            self.retained
        } else {
            &[]
        };
        if !retained.is_empty() && missing_ranges(retained, from, to).is_empty() {
            return Ok(());
        }
        let mut changes = batch.blocks;
        if !retained.is_empty() {
            changes.retain(|block| {
                let i = retained.partition_point(|r| r.block.number < block.height);
                retained.get(i).is_none_or(|r| block.height < r.from_block)
            });
        }
        let mut blocks = changes.into_iter();
        loop {
            self.cancel.check()?;
            let mut chunk = blocks.by_ref().take(self.page_size).collect::<Vec<_>>();
            let done = blocks.len() == 0;
            let (start, end) = if done {
                (from, to)
            } else if forward {
                (from, chunk.last().unwrap().height)
            } else {
                (chunk.last().unwrap().height, to)
            };
            let anchor = if end == batch.block.number {
                batch.block.clone()
            } else {
                self.session.source.block(end)?
            };
            if anchor.number != end
                || anchor.hash == B256::ZERO
                || anchor.number > self.reads.block.number
            {
                return Err("invalid compact wallet anchor".into());
            }
            // No decryption can run on an empty page. Its endpoint was checked
            // by EventScanner and is independently fenced at commit.
            if !chunk.is_empty() {
                self.session.invisi.chain.canonical(&anchor)?;
            }
            if !forward {
                chunk.reverse();
            }
            let projections = projections(self.session, chunk, &anchor)?;
            self.commit(start, anchor, projections, mode)?;
            if done {
                break;
            }
            if forward {
                from = end + 1;
            } else {
                to = start - 1;
            }
        }
        Ok(())
    }

    fn commit(
        &mut self,
        start: u64,
        anchor: CanonicalBlock,
        projections: Vec<CanonicalReceipt>,
        mode: CompactMode,
    ) -> Result<()> {
        self.cancel.check()?;
        let state = self.session.snapshot()?;
        if state.revision != self.revision || state.invalidated && !self.reset {
            return Err("wallet changed during compact scan".into());
        }
        let replay_needed = !self.reset
            && account_coverage(&state, self.session.source.deployment_start())
                .last()
                .is_some_and(|r| r.block.number > anchor.number);
        let mut pending = self.session.stage_refresh(
            state,
            anchor.clone(),
            projections,
            RefreshOptions {
                from_block: start,
                to_block: Some(anchor.number),
                page_size: self.page_size as u64,
                reset: self.reset,
            },
            None,
        )?;
        if pending.public_generation != self.generation {
            return Err("public history changed during compact scan".into());
        }
        pending.compact = true;
        pending.fenced_empty = self.fenced_empty;
        pending.inventory_only = self.full.is_none_or(|b| b.inventory_only);
        if self.full.is_none() {
            pending.inventory_mode = inventory::Mode::Incremental;
        }
        pending.compact_indexed_head = Some(self.indexed_head.clone());
        pending.compact_checkpoint = self.checkpoint.clone();
        pending.session.source = Arc::new(CompactReads(self.session.source.clone()));
        pending.cancellation = Some(self.cancel.clone());
        pending.read_snapshot = Some(self.reads.clone());
        match mode {
            CompactMode::Discover => pending.queue_credit_replay = replay_needed,
            CompactMode::Inventory => pending.completion = Some(vec![]),
            CompactMode::Replay { revision, required } => {
                pending.candidates.clear();
                pending.completion = Some(vec![]);
                pending.replay_advance = Some((anchor.number, revision, required));
            }
        }
        let result = pending.decrypt(self.decryptor)?;
        self.reset = false;
        self.revision = result.revision;
        if matches!(mode, CompactMode::Discover) {
            (self.progress)(&result)?;
        }
        if let Some(total) = &mut self.result {
            if result.block.number > total.block.number
                && !matches!(mode, CompactMode::Replay { .. })
            {
                total.block = result.block;
            }
            total.notes += result.notes;
            total.credits += result.credits;
            total.revision = result.revision;
        } else {
            self.result = Some(result);
        }
        Ok(())
    }
}

// Scope bounded membership reads to this pending compact commit, including
// any path refresh required for its retained preparation snapshot. Other
// sessions and ordinary RPC membership calls keep their exact head checks.
struct CompactReads(Arc<dyn SessionSource>);
impl SessionSource for CompactReads {
    fn context(&self) -> ProtocolContext {
        self.0.context()
    }
    fn runtime_code_hash(&self) -> Option<B256> {
        self.0.runtime_code_hash()
    }
    fn deployment_start(&self) -> u64 {
        self.0.deployment_start()
    }
    fn indexed_head(&self) -> Result<CanonicalBlock> {
        self.0.indexed_head()
    }
    fn compact_audit_headers(&self, numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        self.0.compact_audit_headers(numbers)
    }
    fn trusts_compact_events(&self) -> bool {
        self.0.trusts_compact_events()
    }
    fn block(&self, n: u64) -> Result<CanonicalBlock> {
        self.0.block(n)
    }
    fn receipt(&self, hash: B256) -> Result<Option<CanonicalReceipt>> {
        self.0.receipt(hash)
    }
    fn transaction(&self, hash: B256) -> Result<Option<CanonicalTransaction>> {
        self.0.transaction(hash)
    }
    fn discover(&self, from: u64, to: u64) -> Result<Vec<B256>> {
        self.0.discover(from, to)
    }
    fn membership(&self, input: &MembershipInput, block: &CanonicalBlock) -> Result<Membership> {
        let mut paths = self.memberships(std::slice::from_ref(input), block)?;
        if paths.len() != 1 {
            return Err("invalid compact membership count".into());
        }
        Ok(paths.remove(0))
    }
    fn memberships(
        &self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
    ) -> Result<Vec<Membership>> {
        self.0.compact_memberships(inputs, block)
    }
}

pub(super) fn validate_scanner(
    session: &WalletSession,
    scanner: &rpc::EventScanner<'_>,
    range: &EventRange,
) -> Result<()> {
    let d = scanner.deployment();
    if scanner.range() != range
        || d.chain_id().map_err(|e| e.to_string())? != session.scope.context.chain_id
        || sdk::address_word(d.protocol.address) != session.scope.context.protocol_address
        || d.protocol.from_block != session.source.deployment_start()
        || session
            .source
            .runtime_code_hash()
            .is_some_and(|h| h != d.protocol.runtime_code_hash)
    {
        return Err("compact scanner range or deployment mismatch".into());
    }
    Ok(())
}

pub(super) fn projections(
    session: &WalletSession,
    chunk: Vec<rpc::EventBlock>,
    anchor: &CanonicalBlock,
) -> Result<Vec<CanonicalReceipt>> {
    let core = sdk::word_address(session.scope.context.protocol_address)?;
    let mut projections = Vec::new();
    for block in chunk {
        let header = block.header();
        if header.number == anchor.number && &header != anchor {
            return Err("compact event header disagrees with wallet anchor".into());
        }
        for tx in block.transactions {
            let logs = tx
                .logs
                .into_iter()
                .filter(|log| log.address == core)
                .collect::<Vec<_>>();
            if !logs.is_empty() {
                // Reuse the protocol decoder's transaction-local insertion,
                // operation ID and delivery checks. Never persist this projection.
                projections.push(CanonicalReceipt {
                    transaction_hash: tx.tx_hash,
                    block: header.clone(),
                    success: true,
                    logs,
                });
            }
        }
    }
    Ok(projections)
}
