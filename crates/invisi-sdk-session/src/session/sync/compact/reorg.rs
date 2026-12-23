//! A compact scan can include reversible blocks. Never promote a new checkpoint
//! until the previous branch has been checked and any detached tail removed.
use super::super::branch::remember_header;
use super::*;

impl WalletSession {
    pub(super) fn reconcile_compact(
        &self,
        mut state: WalletState,
        indexed: &CanonicalBlock,
        known: &CanonicalBlock,
        checkpoint: Option<CanonicalBlock>,
        reset: bool,
    ) -> Result<(WalletState, Option<CanonicalBlock>, CanonicalBlock)> {
        let deployment = self.source.deployment_start();
        let public = self
            .public_history
            .as_ref()
            .map(|h| h.validation_snapshot())
            .transpose()?;
        let stable = public.as_ref().and_then(|h| h.finalized_head.as_ref());
        let private = state.compact_checkpoint.as_ref();
        if !state.invalidated
            && state
                .public_history_generation
                .zip(public.as_ref())
                .is_some_and(|(generation, p)| generation != p.generation && p.generation != 1)
        {
            return Err("public generation changed during compact planning".into());
        }
        // The old public and private records can be at different heights after
        // a restart or when another account has already advanced the index.
        let mut verified = BTreeMap::new();
        remember_header(&mut verified, known)?;
        remember_header(&mut verified, indexed)?;
        for anchor in [private, stable, checkpoint.as_ref()].into_iter().flatten() {
            if verified.get(&anchor.number) == Some(anchor) {
                continue;
            }
            if anchor.number < deployment || !self.header_matches(anchor, known)? {
                return Err("compact finalized checkpoint conflict".into());
            }
            remember_header(&mut verified, anchor)?;
        }
        let mut public_fork = false;
        if let Some(history) = &public {
            for range in &history.coverage {
                if verified.get(&range.block.number) != Some(&range.block) {
                    if !self.header_matches(&range.block, known)? {
                        if stable.is_some_and(|a| range.block.number <= a.number) {
                            return Err("public coverage conflicts with finalized history".into());
                        }
                        public_fork = true;
                        break;
                    }
                    remember_header(&mut verified, &range.block)?;
                }
            }
        }
        // A reset replaces discoveries, not the obligation to reconcile an
        // earlier external handoff. A new public store can reuse generation 1.
        let mut wallet_fork = false;
        let ranges = account_coverage(&state, deployment);
        for endpoint in ranges
            .iter()
            .map(|r| &r.block)
            .chain(state.observed_through.iter())
            .chain(
                state
                    .compact_indexed_head
                    .iter()
                    .filter(|b| state.observed_through.is_some() && b.number <= known.number),
            )
        {
            if verified.get(&endpoint.number) != Some(endpoint)
                && !self.header_matches(endpoint, known)?
            {
                if private.is_some_and(|a| endpoint.number <= a.number) {
                    return Err("wallet coverage conflicts with finalized history".into());
                }
                wallet_fork = true;
            } else {
                remember_header(&mut verified, endpoint)?;
            }
        }
        // The authenticated goal survives a lagging index and eviction of
        // the public cache. Only the currently served index bounds requests.
        let mut target = indexed.clone();
        for previous in state.compact_indexed_head.iter().chain(
            public
                .as_ref()
                .and_then(|p| p.indexed_head.as_ref())
                .filter(|h| h.number <= known.number),
        ) {
            if previous.number > target.number
                && (previous.number > known.number
                    || verified.get(&previous.number) == Some(previous)
                    || self.header_matches(previous, known)?)
            {
                target = previous.clone();
            }
        }
        self.invisi.chain.canonical(known)?;
        let new_checkpoint = [stable, private, checkpoint.as_ref()]
            .into_iter()
            .flatten()
            .max_by_key(|b| b.number)
            .cloned();
        let mut revision = public.as_ref().map(|p| p.revision);
        let mut generation = public.as_ref().map(|p| p.generation);
        if public_fork {
            let history = self
                .public_history
                .as_ref()
                .ok_or("compact history unavailable")?;
            let rewound =
                history
                    .store
                    .rewind_if_unchanged(&history.scope, stable.cloned(), revision)?;
            revision = Some(rewound.revision);
            generation = Some(rewound.generation);
            if state.compact_history && !state.invalidated {
                // Only the wallet's own checkpoint can truncate its ranges.
                let checkpoint = private.cloned();
                self.rewind_compact_wallet(state.revision, checkpoint, generation)?;
            }
            state = self.snapshot()?;
        } else if wallet_fork && state.compact_history {
            self.rewind_compact_wallet(state.revision, private.cloned(), generation)?;
            state = self.snapshot()?;
        } else if wallet_fork && !reset {
            self.invalidate_receipt_branch(&state)?;
            return Err("receipt history changed; rebuild required".into());
        }
        if state.invalidated && !reset {
            return Err("wallet requires canonical resync".into());
        }
        if let (Some(history), Some(revision)) = (&self.public_history, revision) {
            history.store.note_compact_head(
                &history.scope,
                &target,
                known,
                revision,
                new_checkpoint.as_ref(),
            )?;
        }
        // An empty or interrupted poll still establishes a higher obligation
        // for an existing wallet. A fresh wallet has no coverage to misreport.
        let rebind = state.compact_history
            && generation.is_some()
            && state.public_history_generation != generation;
        let existing =
            state.compact_history || !ranges.is_empty() || state.compact_indexed_head.is_some();
        let restored = self.reconcile_outcomes(&mut state, known)?;
        if restored || rebind || (existing && state.compact_indexed_head.as_ref() != Some(&target))
        {
            if rebind {
                if !restored {
                    self.restore_archive(&mut state, true)?;
                }
                state.public_history_generation = generation;
                state.preparation_snapshot = None;
            }
            state.compact_indexed_head = Some(target.clone());
            let expected = state
                .revision
                .checked_add(1)
                .ok_or("wallet revision exhausted")?;
            self.commit(state)?;
            state = self.snapshot()?;
            if state.revision != expected {
                return Err("wallet changed during compact planning".into());
            }
        }
        if self.history_generation()? != generation {
            return Err("public history changed during compact planning".into());
        }
        Ok((state, new_checkpoint, target))
    }

    pub(crate) fn rewind_compact_wallet(
        &self,
        revision: u64,
        checkpoint: Option<CanonicalBlock>,
        generation: Option<u64>,
    ) -> Result<()> {
        let scope = self.scope.key();
        let _guard = self.store.begin_mutation(&scope)?;
        let mut state = self.store.snapshot(&scope)?;
        if state.revision != revision || !state.compact_history {
            return Err("wallet changed before compact rollback".into());
        }
        let deployment = self.source.deployment_start();
        let from = checkpoint
            .as_ref()
            .map_or(deployment, |b| b.number.saturating_add(1));
        self.restore_archive(&mut state, true)?;
        state.notes.retain(|_, n| n.block.number < from);
        state.credits.retain(|_, c| c.block.number < from);
        state
            .unresolved_deliveries
            .retain(|_, d| d.receipt.block.number < from);
        state.unresolved_delivery_count = Some(state.unresolved_deliveries.len());
        for op in state.operations.values_mut() {
            // An unacknowledged handoff could have landed on the detached
            // branch even if its authorization was made before the fork.
            if op.resolved_at.as_ref().is_some_and(|b| b.number >= from)
                || (!op.status.terminal()
                    && (op.snapshot.anchor().number >= from || op.externalized))
            {
                op.mark_reorged(true)?;
            }
        }
        state.uncovered_outcomes = Some(Vec::new());
        state.rebuild_reservations();
        // Clip each interval separately. A checkpoint inside a historical gap
        // cannot fill it, and a reorg does not discard earlier disjoint ranges.
        state.discovery_ranges = account_coverage(&state, deployment)
            .into_iter()
            .filter(|r| r.from_block < from)
            .map(|mut r| {
                if let Some(anchor) = checkpoint.as_ref().filter(|_| r.block.number >= from) {
                    r.block = anchor.clone();
                }
                r
            })
            .collect();
        state.discovery_through = state
            .discovery_ranges
            .first()
            .filter(|r| r.from_block == deployment)
            .map(|r| r.block.clone());
        let end = state.discovery_ranges.last().map(|r| r.block.number);
        state.compact_verified_height = end;
        state.recovery_boundary = state
            .recovery_boundary
            .filter(|n| *n >= deployment)
            .zip(checkpoint.as_ref())
            .map(|(boundary, _)| boundary.min(from));
        state.compact_checkpoint = checkpoint;
        state.public_history_generation = generation;
        // All retained inputs have unknown consumption until the next live
        // inventory read. Keep their history, but disable reservation and spend.
        state.observed_through = None;
        state.preparation_snapshot = None;
        for credit in state.credits.values_mut() {
            credit.status = 0;
        }
        let replay = state.credit_replay_from.take();
        state.credit_replay_target = None;
        state.credit_replay_through = None;
        if let (Some(start), Some(last)) = (replay, end) {
            if start <= last {
                schedule_credit_replay(&mut state, start, last)?;
            }
        }
        self.store
            .commit_compact_rewind(&scope, revision, state, from)
    }
}
