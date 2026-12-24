//! Branch evidence belongs to the wallet, independently of its discovery method.
use super::*;

/// Reject inconsistent live reads before a checkpoint can cover an old
/// endpoint. A later matching height alone cannot authenticate its parent.
pub(super) fn remember_header(
    verified: &mut BTreeMap<u64, CanonicalBlock>,
    block: &CanonicalBlock,
) -> Result<()> {
    if conflicts(verified, block) {
        return Err("inconsistent canonical branch headers".into());
    }
    verified.insert(block.number, block.clone());
    Ok(())
}

fn conflicts(known: &BTreeMap<u64, CanonicalBlock>, block: &CanonicalBlock) -> bool {
    known.get(&block.number).is_some_and(|old| old != block)
        || block
            .number
            .checked_sub(1)
            .and_then(|n| known.get(&n))
            .is_some_and(|parent| parent.hash != block.parent_hash)
        || block
            .number
            .checked_add(1)
            .and_then(|n| known.get(&n))
            .is_some_and(|child| child.parent_hash != block.hash)
}

impl WalletState {
    pub(in crate::session) fn submission_anchors(
        &self,
        authorization: &CanonicalBlock,
    ) -> Result<BTreeMap<u64, CanonicalBlock>> {
        let mut anchors = BTreeMap::new();
        for block in std::iter::once(authorization)
            .chain(self.observed_through.iter())
            .chain(self.compact_indexed_head.iter())
            .chain(self.compact_checkpoint.iter())
            .chain(self.discovery_ranges.iter().map(|r| &r.block))
            .chain(self.discovery_through.iter())
        {
            remember_header(&mut anchors, block)?;
        }
        Ok(anchors)
    }
}

impl WalletSession {
    // Only metadata is needed here. A replacement page can start immediately
    // after the last private block and expose the fork through its parent.
    pub(in crate::session) fn public_branch_conflicts(
        &self,
        anchors: &BTreeMap<u64, CanonicalBlock>,
    ) -> Result<bool> {
        let Some(history) = &self.public_history else {
            return Ok(false);
        };
        let public = history.validation_snapshot()?;
        let mismatch = public
            .coverage
            .iter()
            .map(|r| &r.block)
            .chain(public.indexed_head.iter())
            .chain(public.known_head.iter())
            .chain(public.finalized_head.iter())
            .chain(public.pages.iter().map(|p| &p.block))
            .any(|block| conflicts(anchors, block));
        Ok(mismatch
            || public.pages.iter().any(|page| {
                page.from_block
                    .checked_sub(1)
                    .and_then(|n| anchors.get(&n))
                    .is_some_and(|parent| parent.hash != page.parent_hash)
            }))
    }

    pub(in crate::session) fn header_matches(
        &self,
        old: &CanonicalBlock,
        known: &CanonicalBlock,
    ) -> Result<bool> {
        if old.number > known.number {
            return Err("primary chain behind compact observation".into());
        }
        let current = if old.number == known.number {
            known.clone()
        } else {
            self.source.block(old.number)?
        };
        if current.number != old.number || current.hash == B256::ZERO {
            return Err("invalid compact reorg header".into());
        }
        // A failed or inconsistent read is not evidence of a reorg.
        self.invisi.chain.canonical(&current)?;
        Ok(current == *old)
    }

    /// Only a previously committed, freshly rechecked checkpoint of this
    /// store may cover old endpoints. Never use the incoming finalized tag:
    /// a fork in the old tail may already be below that new tag.
    pub(super) fn coverage_matches<'a>(
        &self,
        endpoints: impl Iterator<Item = &'a CanonicalBlock>,
        stable: Option<&CanonicalBlock>,
        conflict: &'static str,
        known: &CanonicalBlock,
        verified: &mut BTreeMap<u64, CanonicalBlock>,
    ) -> Result<bool> {
        let mut pending = BTreeMap::new();
        for old in endpoints {
            if stable.is_some_and(|s| old.number <= s.number) {
                // Keep same-height and adjacent-hash consistency checks local.
                remember_header(verified, old).map_err(|_| conflict)?;
            } else if old.number > known.number {
                return Err("primary chain behind compact observation".into());
            } else if verified.get(&old.number) != Some(old) {
                pending.entry(old.number).or_insert_with(Vec::new).push(old);
            }
        }
        let numbers = pending.keys().copied().collect::<Vec<_>>();
        let mut matches = true;
        for group in numbers.chunks(20) {
            let current = match self.source.canonical_blocks(group) {
                Some(blocks) => blocks?,
                None => group
                    .iter()
                    .map(|n| self.source.block(*n))
                    .collect::<Result<Vec<_>>>()?,
            };
            if current.len() != group.len()
                || current
                    .iter()
                    .zip(group)
                    .any(|(b, n)| b.number != *n || b.hash == B256::ZERO)
            {
                return Err("invalid compact reorg headers".into());
            }
            // A failed batch or inconsistent reader must never authorize a rewind.
            self.invisi.chain.canonical_batch(&current)?;
            for block in current {
                if pending[&block.number].iter().all(|old| **old == block) {
                    remember_header(verified, &block)?;
                } else {
                    matches = false;
                }
            }
        }
        Ok(matches)
    }

    // An expiration can release a Note before the next wallet scan. If the
    // tip has fallen back, a competing draft must not cross a handoff first.
    pub(in crate::session) fn verify_uncovered_outcomes(&self, state: &WalletState) -> Result<()> {
        if let Some(anchors) = state.uncovered_outcomes.as_ref().filter(|a| !a.is_empty()) {
            let known = self.invisi.chain.canonical_snapshot()?;
            for anchor in anchors {
                if anchor.number > known.number || !self.header_matches(anchor, &known)? {
                    return Err(
                        "payment outcome requires online reconciliation before submission".into(),
                    );
                }
            }
        }
        Ok(())
    }

    // A tracked transaction can expire or settle beyond the wallet's last
    // scanned block. Validate the distinct headers before accepting further
    // progress. Only a legacy wallet or a detached result needs cold rows.
    pub(super) fn reconcile_outcomes(
        &self,
        state: &mut WalletState,
        known: &CanonicalBlock,
    ) -> Result<bool> {
        let legacy = state.uncovered_outcomes.is_none();
        if legacy {
            self.restore_archive(state, true)?;
            state.uncovered_outcomes = Some(Vec::new());
            state.index_outcomes();
        }
        let mut detached = BTreeSet::new();
        for anchor in state.uncovered_outcomes.iter().flatten() {
            if anchor.number > known.number || !self.header_matches(anchor, known)? {
                detached.insert((anchor.number, anchor.hash));
            }
        }
        if detached.is_empty() {
            return Ok(legacy);
        }
        if !legacy {
            self.restore_archive(state, true)?;
        }
        self.invisi.chain.canonical(known)?;
        for op in state
            .operations
            .values_mut()
            .filter(|op| op.externalized && op.status.terminal())
        {
            let Some(anchor) = op.resolved_at.as_ref() else {
                continue;
            };
            if detached.contains(&(anchor.number, anchor.hash)) {
                // A lower tip does not prove a fork. Lock the input until a
                // live reader can verify or reject the old outcome.
                let pending = anchor.number > known.number;
                if pending {
                    op.pending_reset_check = Some((op.status, anchor.clone()));
                }
                op.mark_reorged(!pending)?;
            }
        }
        state.uncovered_outcomes = Some(Vec::new());
        state.preparation_snapshot = None;
        state.rebuild_reservations();
        Ok(true)
    }

    pub(super) fn check_receipt_branch(
        &self,
        state: &WalletState,
        known: &CanonicalBlock,
        reset: bool,
    ) -> Result<()> {
        let mut verified = BTreeMap::new();
        remember_header(&mut verified, known)?;
        if let Some(checkpoint) = &state.compact_checkpoint {
            if checkpoint.number < self.source.deployment_start()
                || !self.header_matches(checkpoint, known)?
            {
                return Err("compact finalized checkpoint conflict".into());
            }
            remember_header(&mut verified, checkpoint)?;
        }
        if reset {
            return Ok(());
        }
        // Post-submit receipt reconciliation shares the compact wallet's
        // durable floor. Legacy/offline receipt discovery keeps its own rules.
        if state.compact_history {
            let endpoints = state
                .discovery_ranges
                .iter()
                .map(|r| &r.block)
                .chain(state.discovery_through.iter())
                .chain(state.observed_through.iter());
            if !self.coverage_matches(
                endpoints,
                state.compact_checkpoint.as_ref(),
                "wallet coverage conflicts with finalized history",
                known,
                &mut verified,
            )? {
                self.invisi.chain.canonical(known)?;
                self.invalidate_receipt_branch(state)?;
                return Err("receipt history changed; rebuild required".into());
            }
            return Ok(());
        }
        // Offline discovery deliberately has no live inventory observation.
        // Check each previously committed endpoint before a merge can hide it.
        for block in state
            .discovery_ranges
            .iter()
            .map(|r| &r.block)
            .chain(state.discovery_through.iter())
            .chain(state.observed_through.iter())
        {
            if verified.get(&block.number) == Some(block) {
                continue;
            }
            if !self.header_matches(block, known)? {
                if state
                    .compact_checkpoint
                    .as_ref()
                    .is_some_and(|b| block.number <= b.number)
                {
                    return Err("wallet coverage conflicts with finalized history".into());
                }
                self.invisi.chain.canonical(known)?;
                self.invalidate_receipt_branch(state)?;
                return Err("receipt history changed; rebuild required".into());
            }
            remember_header(&mut verified, block)?;
        }
        Ok(())
    }

    pub(super) fn invalidate_receipt_branch(&self, state: &WalletState) -> Result<()> {
        let mut next = state.clone();
        next.preparation_snapshot = None;
        next.observed_through = None;
        next.invalidated = true;
        for op in next
            .operations
            .values_mut()
            .filter(|op| !op.status.terminal())
        {
            op.mark_reorged(true)?;
        }
        self.commit(next)
    }
}

impl PendingWalletRefresh {
    pub(super) fn check_offline_branch(&self) -> Result<()> {
        let history = self
            .session
            .public_history
            .as_ref()
            .ok_or("offline public history unavailable")?;
        let cached = |height| -> Result<Option<CanonicalBlock>> {
            Ok(history
                .store
                .page_at(&history.scope, height)?
                .and_then(|page| page.headers.into_iter().find(|b| b.number == height)))
        };
        if let Some(checkpoint) = &self.base.compact_checkpoint {
            if cached(checkpoint.number)?.is_some_and(|b| b != *checkpoint) {
                return Err("compact finalized checkpoint conflict".into());
            }
        }
        if self.options.reset || self.completion.is_some() {
            return Ok(());
        }
        // An appended offline page must not overwrite an older private hash if
        // its cache cannot prove the join. Leave that interval for a live scan.
        for range in account_coverage(&self.base, self.session.source.deployment_start()) {
            let old = &range.block;
            // A backfill can also be joined to a retained suffix. Keep its
            // endpoint independent unless the cache authenticates that suffix.
            if self.discovery_block.number.checked_add(1) == Some(range.from_block) {
                if cached(old.number)?.as_ref() != Some(old) {
                    return Err(
                        "offline history cannot verify retained suffix; online refresh required"
                            .into(),
                    );
                }
                continue;
            }
            if old.number >= self.discovery_block.number
                || old.number.saturating_add(1) < self.options.from_block
            {
                continue;
            }
            let linked = match cached(old.number)? {
                Some(block) => block == *old,
                None => cached(old.number + 1)?.is_some_and(|child| child.parent_hash == old.hash),
            };
            if !linked {
                return Err(
                    "offline history cannot verify previous coverage; online refresh required"
                        .into(),
                );
            }
        }
        Ok(())
    }
}
