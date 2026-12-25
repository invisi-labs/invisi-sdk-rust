//! Per-wallet compact inventory. Indexed changes identify *which* inputs to
//! recheck. They never release a reservation or establish a payment outcome.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Full,
    Incremental,
    Review,
}

const REVIEW_SECONDS: u64 = 300;
// Unmatched spends are just hints. A later discovery always gets a live
// consumption check even if the hint has been pruned, evicted or never seen.
const MAX_UNMATCHED: usize = 4096;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompactInventory {
    // Last complete independent read. Never promote an indexed page into one.
    audit: CanonicalBlock,
    // Last contiguous projection extending that read, not the public chain tip.
    through: u64,
    unmatched: BTreeMap<B256, u64>,
}

impl WalletState {
    pub(in crate::session) fn inventory_review_due(&self) -> bool {
        self.compact_history
            && !self.invalidated
            && self
                .observed_through
                .as_ref()
                .zip(self.compact_inventory.as_ref())
                .is_some_and(|(live, index)| {
                    live.timestamp.saturating_sub(index.audit.timestamp) >= REVIEW_SECONDS
                })
    }

    pub(in crate::session) fn inventory_checked_through(&self) -> Option<&CanonicalBlock> {
        self.observed_through
            .as_ref()
            .map(|live| self.compact_inventory.as_ref().map_or(live, |i| &i.audit))
    }
}

#[derive(Default)]
pub(super) struct Changes {
    spent: BTreeMap<B256, u64>,
    revoked: BTreeSet<InventoryRead>,
}

impl Changes {
    pub(super) fn record(&mut self, outputs: &protocol::ReceiptOutputs, height: u64) {
        for &nf in outputs.nullifiers.iter().chain(&outputs.credit_nullifiers) {
            self.spent.insert(nf, height);
        }
        for (_, event) in &outputs.events {
            if let P::InvisiCoreEvents::CreditRevoked(v) = event {
                self.revoked
                    .insert(InventoryRead::GrantStatus(v.owner, v.token, v.grantId));
            }
        }
    }
}

fn grant(c: &StoredCredit) -> Result<InventoryRead> {
    let n = &c.delivery.note;
    Ok(InventoryRead::GrantStatus(
        sdk::word_address(n.owner_wallet_identity)?,
        sdk::word_address(n.token_address)?,
        n.grant_id,
    ))
}

impl WalletSession {
    /// Separate read-only chain audit after the last committed scan. A failed
    /// audit leaves coverage untouched. Never submit, re-sign or free a draft.
    pub fn review_compact_inventory(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        cancel: &CancellationToken,
    ) -> Result<bool> {
        self.sync_view()
            .review_compact_inventory_inner(decryptor, cancel)
    }

    fn review_compact_inventory_inner(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        cancel: &CancellationToken,
    ) -> Result<bool> {
        cancel.check()?;
        let state = self.snapshot()?;
        if !state.inventory_review_due() {
            return Ok(false);
        }
        let live = state
            .observed_through
            .clone()
            .ok_or("missing review observation")?;
        let mut pending = self.stage_refresh(
            state,
            live.clone(),
            vec![],
            RefreshOptions::from_block(live.number),
            Some(vec![]),
        )?;
        if pending.base.public_history_generation != pending.public_generation {
            return Err("public generation changed before review".into());
        }
        pending.compact = true;
        pending.inventory_mode = Mode::Review;
        pending.inventory_only = true;
        pending.compact_indexed_head = pending.base.compact_indexed_head.clone();
        pending.compact_checkpoint = pending.base.compact_checkpoint.clone();
        pending.read_snapshot = Some(Arc::new(ScanReadSnapshot::new(live)));
        pending.cancellation = Some(cancel.clone());
        pending.decrypt(decryptor)?;
        Ok(true)
    }
}

impl PendingWalletRefresh {
    pub(super) fn can_extend_inventory(&self, next: &WalletState, live: &CanonicalBlock) -> bool {
        let Some(prior) = &next.compact_inventory else {
            return false;
        };
        self.inventory_mode == Mode::Incremental && next.observed_through.is_some()
            && !self.options.reset && !next.invalidated
            && prior.through <= live.number
            && live.timestamp >= prior.audit.timestamp
            && self.options.from_block <= prior.through.saturating_add(1)
            // Receipt reconciliation can release a reservation. In this case
            // refresh every input at the receipt observation before committing.
            && !next.operations.values().any(|op| !op.status.terminal() && op.transaction_hash.is_some())
    }

    pub(super) fn update_inventory(
        &self,
        next: &mut WalletState,
        observation: &CanonicalBlock,
        changes: Changes,
        empty_compact: bool,
    ) -> Result<()> {
        let incremental = self.can_extend_inventory(next, observation);
        let mut prior = next.compact_inventory.take();
        let mut unmatched = prior
            .as_mut()
            .map(|p| std::mem::take(&mut p.unmatched))
            .unwrap_or_default();
        let mut matched_spends = BTreeSet::new();
        let mut requests = BTreeSet::new();
        for (id, note) in &next.notes {
            let matched = unmatched.remove(&note.nullifier).is_some()
                || changes.spent.contains_key(&note.nullifier);
            if matched {
                matched_spends.insert(note.nullifier);
            }
            if !incremental || matched || !self.base.notes.contains_key(id) {
                requests.insert(InventoryRead::Consumed(note.nullifier));
            }
        }
        for (id, credit) in &next.credits {
            let matched = unmatched.remove(&credit.nullifier).is_some()
                || changes.spent.contains_key(&credit.nullifier);
            if matched {
                matched_spends.insert(credit.nullifier);
            }
            let status = grant(credit)?;
            if !incremental
                || matched
                || changes.revoked.contains(&status)
                || !self.base.credits.contains_key(id)
            {
                requests.insert(InventoryRead::Consumed(credit.nullifier));
                requests.insert(status);
            }
        }
        // The endpoint is fenced again immediately before the atomic write.
        if !requests.is_empty() || (!incremental && !empty_compact) {
            self.session.invisi.chain.canonical(observation)?;
        }
        let local_reads = ScanReadSnapshot::new(observation.clone());
        let reads = self.read_snapshot.as_deref().unwrap_or(&local_reads);
        let values = reads.inventory(&self.session, &requests, self.cancellation.as_ref())?;
        // Includes a spend found before its output during reverse recovery.
        // An independent reader disagreeing with an indexed spend must not
        // resurrect funds or advance this page. Retry on a consistent view.
        if matched_spends
            .iter()
            .any(|nf| values.get(&InventoryRead::Consumed(*nf)) != Some(&1))
        {
            return Err("compact consumption conflicts with live inventory".into());
        }
        for note in next.notes.values_mut() {
            if let Some(&spent) = values.get(&InventoryRead::Consumed(note.nullifier)) {
                note.spent = spent != 0;
            } else {
                // Decoding an already known output constructs a fresh StoredNote.
                note.spent = self.base.notes[&note.commitment].spent;
            }
        }
        for (id, credit) in &mut next.credits {
            let status = grant(credit)?;
            if let Some(&value) = values.get(&status) {
                if value > 2 {
                    return Err("invalid Credit status".into());
                }
                credit.status = value;
                credit.revoked = value == 2;
            } else {
                let previous = &self.base.credits[id];
                credit.status = previous.status;
                credit.revoked = previous.revoked;
            }
            credit.consumed = values
                .get(&InventoryRead::Consumed(credit.nullifier))
                .map_or_else(|| self.base.credits[id].consumed, |&value| value != 0);
        }
        if self.inventory_mode != Mode::Full {
            let mut index = if incremental {
                let mut index = prior.ok_or("missing compact inventory baseline")?;
                if self.completion.is_none() {
                    index.through = index.through.max(self.discovery_block.number);
                }
                index
            } else {
                CompactInventory {
                    audit: observation.clone(),
                    through: observation.number,
                    unmatched: BTreeMap::new(),
                }
            };
            // Never accept a discontinuous event interval as complete. Keep
            // only unknown identifiers above contiguous account coverage.
            for (nf, height) in changes.spent {
                if unmatched.len() >= MAX_UNMATCHED {
                    break;
                }
                if !requests.contains(&InventoryRead::Consumed(nf)) {
                    unmatched.insert(nf, height);
                }
            }
            index.unmatched = unmatched;
            next.compact_inventory = Some(index);
        }
        Ok(())
    }
}

impl CompactInventory {
    pub(super) fn prune(&mut self, through: u64) {
        self.unmatched.retain(|_, h| *h > through);
    }
}
