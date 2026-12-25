//! A display index only. Never create operations, reserve notes or infer a payment outcome.
use super::*;
use rpc::{EventDirection, EventRange, MAX_EVENT_BLOCKS};

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpendIndex {
    // A spent input can already be in cold storage when its consuming page arrives.
    #[serde(default, alias = "waiting")]
    known_spent: BTreeSet<B256>,
    entries: BTreeMap<B256, Spend>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Spend {
    tx: B256,
    block: CanonicalBlock,
    token: Address,
    inputs: Vec<B256>,
    outputs: Vec<B256>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    terms: Option<SpendTerms>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SpendTerms {
    #[serde(default)]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    public_transfer: bool,
    fee: U256,
    recipient: Address,
    deposit: Option<(Address, U256)>,
    withdrawal: Option<(Address, U256)>,
}

#[derive(Clone, Debug, Default)]
pub struct SpendAmounts {
    pub fee: U256,
    pub funding: U256,
    pub fee_recipients: BTreeSet<Address>,
    pub withdrawals: Vec<(Address, U256)>,
    pub inputs: Vec<(B256, U256)>,
    pub payment: U256,
}

/// Wallet-local net movement. The sender's recipient list cannot be inferred.
#[derive(Clone, Debug)]
pub struct RecoveredSpend {
    pub transaction_hash: B256,
    pub block: CanonicalBlock,
    pub token: Address,
    pub debited: U256,
    pub returned: U256,
    /// Absent for legacy records or incomplete inputs. Never guess a principal.
    pub amounts: Option<SpendAmounts>,
    pub owned_outputs: Vec<B256>,
}

impl SpendIndex {
    // A relay may index the operation before the local submission has a hash.
    // Match its exact output commitments, never its amount or timestamp.
    pub(crate) fn pending_matches(&self, pending: &BTreeSet<B256>) -> BTreeSet<(B256, Address)> {
        if pending.is_empty() {
            return BTreeSet::new();
        }
        self.entries
            .values()
            .filter(|op| op.outputs.iter().any(|c| pending.contains(c)))
            .map(|op| (op.tx, op.token))
            .collect()
    }

    pub(crate) fn empty(&self) -> bool {
        self.entries.is_empty() && self.known_spent.is_empty()
    }

    pub(super) fn rewind(&mut self, from: u64) {
        self.entries.retain(|_, op| op.block.number < from);
        self.known_spent.clear();
    }

    pub(super) fn record(
        &mut self,
        receipt: &CanonicalReceipt,
        decoded: &protocol::ReceiptOutputs,
        known: &BTreeSet<B256>,
        retain_unknown: bool,
        owner: Address,
    ) -> Result<bool> {
        let mut relevant = false;
        for (_, event) in &decoded.events {
            // Public-only sends and shields have no NoteStateTransition.
            // The authenticated deposit payer is independent of the gas sender.
            let P::InvisiCoreEvents::NoteOperation(operation) = event else {
                continue;
            };
            let inputs = decoded
                .events
                .iter()
                .find_map(|(_, e)| match e {
                    P::InvisiCoreEvents::NoteStateTransition(t)
                        if t.operationId == operation.operationId =>
                    {
                        Some(t.nullifiers.as_slice())
                    }
                    _ => None,
                })
                .unwrap_or_default();
            let mut terms = SpendTerms {
                public_transfer: inputs.is_empty() && operation.kind == 1,
                fee: operation.feeAmount,
                recipient: operation.feeRecipient,
                deposit: None,
                withdrawal: None,
            };
            for (_, event) in &decoded.events {
                match event {
                    P::InvisiCoreEvents::PublicDeposit(d)
                        if d.operationId == operation.operationId =>
                    {
                        terms.deposit = Some((d.payer, d.amount))
                    }
                    P::InvisiCoreEvents::PublicWithdrawal(w)
                        if w.operationId == operation.operationId =>
                    {
                        terms.withdrawal = Some((w.recipient, w.amount))
                    }
                    _ => {}
                }
            }
            let owned = terms.deposit.is_some_and(|(payer, _)| payer == owner)
                || inputs
                    .iter()
                    .any(|nf| known.contains(nf) || self.known_spent.contains(nf));
            // Keep bounded reverse hints only for potentially owned spends.
            if !owned && (inputs.is_empty() || !retain_unknown || self.entries.len() >= 4096) {
                continue;
            }
            let outputs = decoded
                .notes
                .iter()
                .filter(|n| {
                    decoded.events.iter().any(|(i, event)| {
                        n.leaf.log_index == *i
                            && matches!(event,
                        P::InvisiCoreEvents::NoteOutputs(o) if o.operationId == operation.operationId)
                    })
                })
                .map(|n| n.leaf.commitment)
                .collect();
            let spend = Spend {
                tx: receipt.transaction_hash,
                block: receipt.block.clone(),
                token: operation.token,
                terms: Some(terms),
                inputs: inputs.to_vec(),
                outputs,
            };
            if let Some(old) = self.entries.get(&operation.operationId) {
                // An older encrypted index lacks terms. Only enrich the same operation.
                if old != &spend
                    && (old.terms.is_some()
                        || old
                            != &(Spend {
                                terms: None,
                                ..spend.clone()
                            }))
                {
                    return Err("conflicting compact spend history".into());
                }
            }
            self.entries.insert(operation.operationId, spend);
            relevant |= owned;
        }
        Ok(relevant)
    }

    pub(in crate::session) fn finish(
        &mut self,
        notes: &BTreeMap<B256, StoredNote>,
        through: Option<u64>,
        owner: Address,
    ) {
        self.known_spent
            .extend(notes.values().filter(|n| n.spent).map(|n| n.nullifier));
        self.entries.retain(|_, op| {
            if op
                .terms
                .as_ref()
                .and_then(|t| t.deposit)
                .is_some_and(|(payer, _)| payer == owner)
                || op.inputs.iter().any(|id| self.known_spent.contains(id))
            {
                // Only matched spends survive the closing of the discovery gap.
                true
            } else {
                through.is_none_or(|end| op.block.number > end)
            }
        });
    }

    pub(crate) fn project(
        &self,
        state: &WalletState,
        token: Option<Address>,
    ) -> Result<(Vec<RecoveredSpend>, Option<u64>)> {
        if state.invalidated || !state.compact_history || state.observed_through.is_none() {
            return Ok((vec![], None));
        }
        let inputs = state
            .notes
            .values()
            .filter(|n| n.spent)
            .map(|n| (n.nullifier, n))
            .collect::<BTreeMap<_, _>>();
        // A detected funds delivery may still belong to this wallet even when
        // authentication failed. Until it is resolved, its value cannot be
        // counted as an external payment or as known returned change.
        let mut uncertain = BTreeSet::new();
        if let Some(scope) = &state.scope {
            for unresolved in state.unresolved_deliveries.values() {
                if !unresolved.key.ends_with(":funds") {
                    continue;
                }
                let decoded = protocol::decode_receipt_outputs_with_context(
                    scope.context,
                    &unresolved.receipt,
                )?;
                for note in decoded.notes {
                    if unresolved.key
                        == format!(
                            "{}:{}:{}:funds",
                            unresolved.receipt.transaction_hash,
                            note.leaf.tree_id,
                            note.leaf.leaf_index
                        )
                    {
                        uncertain.insert(note.leaf.commitment);
                    }
                }
            }
        }
        let mut repair = None;
        let end = state.discovery_through.as_ref().map(|b| b.number);
        let mut used = BTreeSet::new();
        let mut result = BTreeMap::new();
        for op in self.entries.values() {
            if token.is_some_and(|t| t != op.token) {
                continue;
            }
            let matched = op
                .inputs
                .iter()
                .filter_map(|nf| inputs.get(nf))
                .collect::<Vec<_>>();
            let own_deposit =
                op.terms
                    .as_ref()
                    .and_then(|t| t.deposit)
                    .is_some_and(|(payer, _)| {
                        state
                            .scope
                            .as_ref()
                            .is_some_and(|s| s.owner_address == payer)
                    });
            if matched.is_empty() && !(own_deposit && op.inputs.is_empty()) {
                continue;
            }
            let row = result
                .entry((op.tx, op.token))
                .or_insert_with(|| RecoveredSpend {
                    transaction_hash: op.tx,
                    token: op.token,
                    block: op.block.clone(),
                    debited: U256::ZERO,
                    returned: U256::ZERO,
                    amounts: Some(SpendAmounts::default()),
                    owned_outputs: vec![],
                });
            if op.terms.is_none() && end.is_some_and(|h| op.block.number <= h) {
                repair = Some(repair.map_or(op.block.number, |n: u64| n.min(op.block.number)));
            }
            let before = (row.debited, row.returned);
            let complete = matched.len() == op.inputs.len();
            for note in matched {
                if let Some(a) = &mut row.amounts {
                    a.inputs.push((note.commitment, note.input.note.amount));
                }
                if !used.insert(note.nullifier)
                    || note.input.note.token_address != sdk::address_word(op.token)
                    || row.block != op.block
                {
                    return Err("inconsistent recovered spend".into());
                }
                row.debited = row
                    .debited
                    .checked_add(note.input.note.amount)
                    .ok_or("spend total overflow")?;
            }
            // A direct shield to ourselves credits the private account. A
            // transfer can return change even with purely public funding when
            // the sender hides the amount by funding more than the payment.
            let may_have_change =
                !op.inputs.is_empty() || op.terms.as_ref().is_some_and(|t| t.public_transfer);
            for id in op.outputs.iter().filter(|_| may_have_change) {
                if let Some(note) = state.notes.get(id).filter(|note| {
                    note.transaction_hash == op.tx
                        && note.block == op.block
                        && note.input.note.token_address == sdk::address_word(op.token)
                }) {
                    row.returned = row
                        .returned
                        .checked_add(note.input.note.amount)
                        .ok_or("change total overflow")?;
                    row.owned_outputs.push(*id);
                }
            }
            // Validate per operation before summing. One aggregate transaction can
            // include unrelated users, tokens and fee recipients.
            row.amounts = row.amounts.take().and_then(|mut a| {
                let terms = op
                    .terms
                    .as_ref()
                    .filter(|_| complete && !op.outputs.iter().any(|id| uncertain.contains(id)))?;
                let funding = match terms.deposit {
                    Some((payer, amount))
                        if Some(payer) == state.scope.as_ref().map(|s| s.owner_address) =>
                    {
                        amount
                    }
                    Some(_) => return None,
                    None => U256::ZERO,
                };
                let paid = (row.debited - before.0)
                    .checked_add(funding)?
                    .checked_sub(row.returned - before.1)?
                    .checked_sub(terms.fee)?;
                let withdrawal = terms.withdrawal.map(|w| w.1).unwrap_or_default();
                if paid < withdrawal {
                    return None;
                }
                if let Some(w) = terms.withdrawal {
                    a.withdrawals.push(w);
                }
                if !terms.fee.is_zero() {
                    a.fee_recipients.insert(terms.recipient);
                }
                a.payment = a.payment.checked_add(paid)?;
                a.funding = a.funding.checked_add(funding)?;
                a.fee = a.fee.checked_add(terms.fee)?;
                Some(a)
            });
        }
        // Incomplete public-only evidence has no private delta to display.
        result.retain(|_, row| !row.debited.is_zero() || row.amounts.is_some());
        // A receipt can consume a note before compact discovery reaches
        // the *spending* block. Replaying from the note's creation through
        // the old cursor cannot find that spend. Let normal discovery get
        // there first; a still-missing entry then takes the legacy repair path.
        let awaiting_page: BTreeSet<_> = state
            .operations
            .values()
            .filter(|op| {
                op.status == OperationStatus::Confirmed
                    && op.transaction_hash.is_some()
                    && op
                        .resolved_at
                        .as_ref()
                        .zip(end)
                        .is_some_and(|(block, scanned)| block.number > scanned)
            })
            .flat_map(|op| op.inputs.iter())
            .filter_map(|input| input.strip_prefix("note:")?.parse::<B256>().ok())
            .collect();
        let missing = inputs
            .values()
            .filter(|n| {
                !used.contains(&n.nullifier)
                    && !awaiting_page.contains(&n.commitment)
                    && n.transaction_hash != B256::ZERO
                    && token.is_none_or(|t| sdk::address_word(t) == n.input.note.token_address)
                    && end.is_some_and(|h| n.block.number <= h)
            })
            .map(|n| n.block.number)
            .chain(repair)
            .min();
        let mut rows = result.into_values().collect::<Vec<_>>();
        rows.sort_by_key(|row| std::cmp::Reverse(row.block.number));
        Ok((rows, missing))
    }
}

impl WalletSession {
    /// Repair a pre-index wallet in bounded, interruptible windows. A cursor is
    /// only a scheduling hint; never change discovery coverage or payment state.
    pub fn recover_spend_history(
        &self,
        from: Option<u64>,
        cancel: &CancellationToken,
    ) -> Result<Option<u64>> {
        self.sync_view().recover_spends_inner(from, cancel)
    }
    fn recover_spends_inner(
        &self,
        from: Option<u64>,
        cancel: &CancellationToken,
    ) -> Result<Option<u64>> {
        cancel.check()?;
        let mut state = self.snapshot()?;
        let generation = self.history_generation()?;
        let full = self.store.full_snapshot(&self.scope.key())?;
        if state.revision != full.revision || generation != state.public_history_generation {
            return Err("wallet changed before history repair".into());
        }
        let (_, Some(start)) = full.spend_index.project(&full, None)? else {
            return Ok(None);
        };
        let tip = state
            .discovery_through
            .as_ref()
            .ok_or("missing history checkpoint")?;
        let lo = from.unwrap_or(start).max(start);
        if lo > tip.number {
            return Ok(None);
        }
        let hi = tip.number.min(lo.saturating_add(MAX_EVENT_BLOCKS - 1));
        let range = EventRange {
            from_block: lo,
            to_block: hi,
            direction: EventDirection::Forward,
            block_hash: None,
        };
        let mut scanner = self.source.compact_scanner(&range)?;
        compact::validate_scanner(self, &scanner, &range)?;
        let known = full
            .notes
            .values()
            .filter(|n| n.spent)
            .map(|n| n.nullifier)
            .collect::<BTreeSet<_>>();
        self.invisi.chain.canonical(tip)?;
        let mut end = None;
        while !scanner.finished() {
            cancel.check()?;
            let Some(batch) = scanner.next_page().map_err(|e| e.to_string())? else {
                continue;
            };
            if batch.from_block != lo || batch.block.number > hi {
                return Err("unexpected history coverage".into());
            }
            let receipts = compact::projections(self, batch.blocks, &batch.block)?;
            let mut checks = CompactChecks::new(self, &receipts)?;
            for receipt in &receipts {
                let decoded =
                    protocol::decode_receipt_outputs_with_context(self.scope.context, receipt)?;
                if state.spend_index.record(
                    receipt,
                    &decoded,
                    &known,
                    false,
                    self.scope.owner_address,
                )? {
                    checks.relevant(receipt.transaction_hash)?;
                }
            }
            end = Some(batch.block.number);
            break;
        }
        let end = end.ok_or("missing compact history coverage")?;
        let more = (end < tip.number).then(|| end + 1);
        self.invisi.chain.canonical(tip)?;
        self.ensure_history_generation(generation, state.revision)?;
        cancel.check()?;
        // The hot snapshot may be missing every consumed note. Preserve the
        // archived matches across subsequent unrelated scans and restarts.
        state.spend_index.known_spent.extend(known);
        if state.spend_index.entries != full.spend_index.entries
            || state.spend_index.known_spent != full.spend_index.known_spent
        {
            self.commit(state)?;
        }
        Ok(more)
    }
}
