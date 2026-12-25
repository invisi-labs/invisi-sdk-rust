use super::*;
use crate::{
    prover::Prover,
    sdk::{
        CreditInput, Phase, ShieldPreparation, TransferPreparation, WalletRequest, WalletResponse,
    },
};
use std::collections::BTreeSet;

/// Read-only estimate. No operation, reservation or resumable signing state is created.
pub struct FeePreview {
    pub gas: invisi_sdk_protocol::gas::GasEstimate,
    pub proof_capacity: Option<usize>,
    pub intent: crate::protocol::TransactionCall,
}

impl FeePreview {
    fn from_prepared(prepared: ManagedPrepared) -> sdk::PreparationResult<Self> {
        let ManagedPrepared::Funds(funds) = prepared else {
            return Err("expected funds preview".into());
        };
        Ok(Self {
            gas: funds.estimate_gas()?,
            proof_capacity: funds.proof_capacity(),
            intent: funds.broadcaster_intent()?,
        })
    }
}

pub struct Operation {
    session: WalletSession,
    id: String,
    generation: u64,
    prepared: ManagedPrepared,
    requests: BTreeMap<String, WalletRequest>,
}
pub(super) fn record_matches_transaction_data(record: &OperationRecord, data: &[u8]) -> bool {
    let Some(call) = &record.call else {
        return false;
    };
    if record.broadcaster_id.is_some() {
        if record
            .snapshot
            .validate_broadcaster_submission(&call.data)
            .is_err()
        {
            return false;
        }
        if let Some(execution) = record.snapshot.broadcaster_execution() {
            return crate::broadcaster::matches_execution_transaction(&call.data, execution, data);
        }
    }
    data == call.data
}
fn bind_provenance_call(
    record: &OperationRecord,
    value: sdk::PreparedTransaction,
) -> Result<sdk::PreparedTransaction> {
    let saved = record.snapshot.provenance_calldata()?;
    let data = if let Some(call) = &record.call {
        if saved.as_ref().is_some_and(|data| data != &call.data) {
            return Err("saved provenance final calldata mismatch".into());
        }
        Some(call.data.clone())
    } else {
        saved
    };
    match data {
        Some(data) => value.with_provenance_calldata(data),
        None => Ok(value),
    }
}
impl std::fmt::Debug for Operation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Operation")
            .field("id", &self.id)
            .field("phase", &self.prepared.phase())
            .finish_non_exhaustive()
    }
}
impl Operation {
    fn preparation_chain(&self) -> Result<Arc<dyn sdk::ChainState>> {
        let state = self.current()?;
        match &state.operations[&self.id].preparation_snapshot {
            Some(snapshot) => {
                snapshot.facts.validate()?;
                if snapshot.facts.context != self.session.scope.context
                    || snapshot.facts.deployment
                        != self.session.invisi.chain.preparation_deployment()
                    || snapshot.runtime_code_hash != self.session.source.runtime_code_hash()
                    || snapshot.deployment_start != self.session.source.deployment_start()
                    || snapshot.facts.block != *state.operations[&self.id].snapshot.anchor()
                {
                    return Err("operation preparation snapshot mismatch".into());
                }
                Ok(Arc::new(snapshot.facts.clone()))
            }
            None => Ok(self.session.invisi.chain.clone()),
        }
    }
    /// Exported calldata remains pending until this live gate succeeds at send time.
    pub fn validate_submission(&self, caller: Address) -> Result<()> {
        let state = self.current()?;
        state.check_export(&self.id)?;
        self.session.verify_uncovered_outcomes(&state)?;
        match &self.prepared {
            ManagedPrepared::Funds(v) => v.validate_submission(&*self.session.invisi.chain, caller),
            ManagedPrepared::Credit(v) => {
                v.validate_submission(&*self.session.invisi.chain, caller)
            }
        }?;
        if self.current()?.revision != state.revision {
            return Err("wallet changed during submission validation".into());
        }
        Ok(())
    }
    pub fn submission_validation_pending(&self) -> bool {
        true
    }

    /// Observe the recorded transaction without releasing reservations or changing operation state.
    pub fn confirmation(&self) -> Result<crate::rpc::TransactionConfirmation> {
        let state = self.session.snapshot()?;
        if self.session.invisi.chain.context() != self.session.scope.context {
            return Err("chain deployment mismatch".into());
        }
        let record = state
            .operations
            .get(&self.id)
            .ok_or("operation not found")?;
        match record.transaction_hash {
            Some(hash) => {
                if hash == B256::ZERO {
                    return Err("nonzero transaction hash required".into());
                }
                self.session.invisi.chain.snapshot()?;
                self.session.invisi.chain.transaction_confirmation(hash)
            }
            None => Ok(crate::rpc::TransactionConfirmation {
                level: crate::rpc::ConfirmationLevel::Pending,
                status: crate::rpc::FinalityStatus::Available,
                block: None,
            }),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn phase(&self) -> Phase {
        self.prepared.phase()
    }
    fn current(&self) -> Result<WalletState> {
        let state = self.session.snapshot()?;
        let record = state
            .operations
            .get(&self.id)
            .ok_or("operation not found")?;
        if record.generation != self.generation {
            return Err("stale operation handle".into());
        }
        if record.status.terminal() {
            return Err("operation is terminal".into());
        }
        if state.invalidated {
            return Err("wallet requires canonical resync".into());
        }
        Ok(state)
    }
    fn persist(mut self, prepared: ManagedPrepared) -> Result<Self> {
        let mut state = self.current()?;
        let record = state
            .operations
            .get_mut(&self.id)
            .ok_or("operation not found")?;
        record.snapshot = prepared.snapshot()?;
        if !record.externalized {
            record.status = phase_status(prepared.phase());
        }
        record.generation = record
            .generation
            .checked_add(1)
            .ok_or("operation generation exhausted")?;
        self.generation = record.generation;
        self.session.commit(state)?;
        self.prepared = prepared;
        self.requests.clear();
        Ok(self)
    }
    pub fn broadcaster_state(&self) -> Option<&sdk::PreparedBroadcasterState> {
        match &self.prepared {
            ManagedPrepared::Funds(v) => v.broadcaster_state(),
            ManagedPrepared::Credit(v) => v.broadcaster_state(),
        }
    }
    pub(crate) fn quote_for_broadcaster(
        &mut self,
        relay: Arc<dyn sdk::PreparedBroadcaster>,
        options: &sdk::BroadcasterOptions,
    ) -> Result<()> {
        let mut state = self.current()?;
        if state.operations[&self.id].externalized {
            return Err("cannot reprice an externalized operation".into());
        }
        let prepared = match &self.prepared {
            ManagedPrepared::Funds(v) => ManagedPrepared::Funds({
                let mut quoted = v.clone();
                crate::broadcaster::BroadcasterQuoteTarget::apply_broadcaster_quote(
                    &mut quoted,
                    self.preparation_chain()?,
                    relay,
                    options,
                )?;
                quoted
            }),
            ManagedPrepared::Credit(v) => ManagedPrepared::Credit({
                let mut quoted = v.clone();
                crate::broadcaster::BroadcasterQuoteTarget::apply_broadcaster_quote(
                    &mut quoted,
                    self.preparation_chain()?,
                    relay,
                    options,
                )?;
                quoted
            }),
        };
        let record = state
            .operations
            .get_mut(&self.id)
            .ok_or("operation not found")?;
        record.snapshot = prepared.snapshot()?;
        record.generation = record
            .generation
            .checked_add(1)
            .ok_or("operation generation exhausted")?;
        let generation = record.generation;
        self.session.commit(state)?;
        self.generation = generation;
        self.prepared = prepared;
        self.requests.clear();
        Ok(())
    }
    pub(crate) fn cancel_for_broadcaster(
        &mut self,
        relay: &dyn sdk::PreparedBroadcaster,
    ) -> Result<invisi_sdk_rpc::broadcaster::Status> {
        let state = self.session.snapshot()?;
        let record = state
            .operations
            .get(&self.id)
            .ok_or("operation not found")?;
        let mut saved = self
            .broadcaster_state()
            .ok_or("saved broadcaster context required")?
            .clone();
        let submission_id = record.broadcaster_submission_id.as_deref().ok_or("submission ID unknown; recover the previously attempted submission before cancellation")?;
        if saved
            .submission_id
            .as_deref()
            .is_some_and(|id| id != submission_id)
        {
            return Err("saved broadcaster submission ID mismatch".into());
        }
        let config = relay.configuration();
        if config.endpoint != saved.endpoint
            || config.quote_signer != saved.signer
            || config.fee_recipient != saved.fee_recipient
        {
            return Err("saved cancellation relay scope mismatch".into());
        }
        // The durable acknowledgement permits canonical recovery while the relay is offline.
        if record.broadcaster_cancelled {
            let status = record.broadcaster_cancellation_status.clone().unwrap_or(
                invisi_sdk_rpc::broadcaster::Status {
                    reason_code: None,
                    publish_after: None,
                    execute_before: None,
                    id: submission_id.to_owned(),
                    state: invisi_sdk_rpc::broadcaster::StatusState::Cancelled,
                    transaction_hash: None,
                    confirmation: None,
                },
            );
            self.session.reconcile_cancelled_operation(&self.id)?;
            return Ok(status);
        }
        self.current()?;
        saved.submission_id = Some(submission_id.to_owned());
        let status = saved.cancel(relay, submission_id)?;
        if status.state == invisi_sdk_rpc::broadcaster::StatusState::Cancelled
            && status.transaction_hash.is_none()
        {
            let mut state = self.current()?;
            let record = state
                .operations
                .get_mut(&self.id)
                .ok_or("operation not found")?;
            record.broadcaster_cancelled = true;
            record.broadcaster_cancellation_status = Some(status.clone());
            self.session.commit(state)?;
            self.session.reconcile_cancelled_operation(&self.id)?;
        }
        Ok(status)
    }
    // A discovery reset cannot certify the branch of a lost handoff. An
    // explicitly offline standalone reader may recover only its original
    // frozen packet, without any shared-history or deferred branch checks.
    fn check_retry_branch(&self, state: &WalletState, record: &OperationRecord) -> Result<()> {
        // A standalone Shield with no private inputs or prior observations
        // has no wallet branch to reconcile. Keep exact recovery independent
        // of the retired initialization receipt in this case.
        let independent_shield = record.kind == "shield"
            && record.inputs.is_empty()
            && state.observed_through.is_none()
            && state.discovery_through.is_none()
            && state.discovery_ranges.is_empty();
        if (independent_shield || self.session.source.is_offline())
            && self.session.public_history.is_none()
            && state.public_history_generation.is_none()
            && !state.compact_history
            && state.compact_indexed_head.is_none()
            && state.compact_checkpoint.is_none()
            && state.uncovered_outcomes.as_ref().is_none_or(Vec::is_empty)
        {
            return Ok(());
        }
        self.session.verify_uncovered_outcomes(state)?;
        let chain = &self.session.invisi.chain;
        let anchors = state.submission_anchors(record.snapshot.anchor())?;
        for anchor in anchors.values() {
            if let Err(error) = chain.canonical(anchor) {
                // A failed read blocks this attempt. Only a verified fork
                // permanently disables transport for the frozen request.
                if let Ok(known) = chain.canonical_snapshot() {
                    if matches!(self.session.header_matches(anchor, &known), Ok(false)) {
                        self.restrict_handoff(state.revision)?;
                    }
                }
                return Err(error);
            }
        }
        if self.session.public_branch_conflicts(&anchors)? {
            self.restrict_handoff(state.revision)?;
            return Err(
                "public history conflicts with frozen payment; reconcile the original submission"
                    .into(),
            );
        }
        Ok(())
    }

    fn restrict_handoff(&self, revision: u64) -> Result<()> {
        let mut next = self.current()?;
        if next.revision != revision {
            return Err("wallet changed during handoff verification".into());
        }
        next.operations
            .get_mut(&self.id)
            .ok_or("operation not found")?
            .mark_reorged(true)?;
        self.session.commit(next)
    }

    pub(crate) fn submit_for_broadcaster(
        &mut self,
        relay: &dyn sdk::PreparedBroadcaster,
    ) -> Result<invisi_sdk_rpc::broadcaster::Status> {
        let local_id = self.id.clone();
        let id = local_id.as_str();
        let attempted = self
            .current()?
            .operations
            .get(&self.id)
            .ok_or("operation not found")?
            .broadcaster_id
            .is_some();
        if !attempted {
            match &mut self.prepared {
                ManagedPrepared::Funds(v) => v.validate_broadcaster_evidence()?,
                ManagedPrepared::Credit(v) => {
                    let saved = v
                        .broadcaster_state()
                        .ok_or("saved broadcaster context required")?;
                    if let Some(reason) = &saved.pre_send_refusal {
                        return Err(format!("{reason}: Broadcaster refused before acceptance; abandon and prepare a fresh request"));
                    }
                    if saved.submitted_data.is_empty() {
                        return Err(
                            "FINALIZATION_REQUIRED: finalize Credit packet before submission"
                                .into(),
                        );
                    }
                    let call = v.calldata(self.session.invisi.chain.as_ref(), Address::ZERO)?;
                    if call.data != saved.submitted_data {
                        return Err("frozen Credit relay intent mismatch".into());
                    }
                    let quote = crate::broadcaster::VerifiedQuote::authenticate(
                        saved.quote.clone(),
                        crate::broadcaster::Trust {
                            chain_id: self.session.scope.context.chain_id,
                            protocol: call.to,
                            signer: saved.signer,
                        },
                        &call.data,
                        0,
                        saved.provenance_mode(),
                    )
                    .map_err(|e| e.to_string())?;
                    relay.submission_requirements(&quote)?;
                }
            }
        }
        let mut state = self.current()?;
        let record = state
            .operations
            .get(&self.id)
            .ok_or("operation not found")?;
        let previously_externalized = record.externalized;
        let previous_status = record.status;
        let saved = self
            .broadcaster_state()
            .ok_or("saved broadcaster context required")?;
        let config = relay.configuration();
        if saved.endpoint != config.endpoint
            || saved.signer != config.quote_signer
            || saved.fee_recipient != config.fee_recipient
        {
            return Err("saved broadcaster configuration mismatch".into());
        }
        if record.transaction_hash.is_some() && record.broadcaster_submission_id.is_none() {
            return Err("tracked transaction requires reconciliation; retain reservation".into());
        }
        if record.compact_reconciliation_only && record.broadcaster_submission_id.is_none() {
            return Err("broadcaster submission ID unknown; reconcile the original payment and retain reservations".into());
        }
        if let Some(original) = &record.broadcaster_id {
            if original != id {
                return Err("broadcaster retry ID differs from frozen submission".into());
            }
            let call = record
                .call
                .as_ref()
                .ok_or("saved broadcaster calldata required")?;
            record
                .snapshot
                .validate_broadcaster_submission(&call.data)?;
            if crate::broadcaster::request_hash(&call.data).map_err(|e| e.to_string())?
                != saved.intent_hash
                || sdk::address_word(call.to) != self.session.scope.context.protocol_address
                || call.value != U256::ZERO
            {
                return Err("saved broadcaster calldata mismatch".into());
            }
            crate::broadcaster::verify_quote_for_provenance(
                &saved.quote,
                &crate::broadcaster::Trust {
                    chain_id: self.session.scope.context.chain_id,
                    protocol: call.to,
                    signer: saved.signer,
                },
                &call.data,
                0,
                saved.provenance_mode(),
            )
            .map_err(|e| e.to_string())?;
            if let Some(submission_id) = record.broadcaster_submission_id.as_deref() {
                let status = relay
                    .lookup_status(submission_id)?
                    .ok_or("broadcaster submission not found; retain reservation")?;
                if status.id != submission_id {
                    return Err("broadcaster status ID mismatch".into());
                }
                if let Some(hash) = status.transaction_hash {
                    self.track_transaction(hash)?;
                }
                return Ok(status);
            }
            let verified = crate::broadcaster::VerifiedQuote::authenticate(
                saved.quote.clone(),
                crate::broadcaster::Trust {
                    chain_id: self.session.scope.context.chain_id,
                    protocol: call.to,
                    signer: saved.signer,
                },
                &call.data,
                0,
                saved.provenance_mode(),
            )
            .map_err(|e| e.to_string())?;
            // Validation and quote checks above may overlap a rewind by a
            // different wallet sharing the public store. Fence the retry at
            // transport as well as at entry, just like a first submission.
            state.check_export(id)?;
            self.check_retry_branch(&state, record)?;
            let live = self.current()?;
            live.check_export(id)?;
            if live.revision != state.revision {
                return Err("wallet changed before broadcaster retry".into());
            }
            let status = relay.submit_member(
                &call.data,
                &verified,
                &saved.sidecars,
                saved.member_proof.as_ref(),
            )?;
            if record
                .broadcaster_submission_id
                .as_ref()
                .is_some_and(|id| id != &status.id)
            {
                return Err("broadcaster submission ID mismatch".into());
            }
            self.prepared
                .record_broadcaster_submission_id(&status.id, &call.data)?;
            let mut next = self.current()?;
            let record = next
                .operations
                .get_mut(&self.id)
                .ok_or("operation not found")?;
            record.broadcaster_submission_id = Some(status.id.clone());
            record.snapshot = self.prepared.snapshot()?;
            self.session.commit(next)?;
            if let Some(hash) = status.transaction_hash {
                self.track_transaction(hash)?;
            }
            return Ok(status);
        }
        state.check_export(id)?;
        let call = match &self.prepared {
            ManagedPrepared::Funds(_) => crate::protocol::TransactionCall {
                to: sdk::word_address(self.session.scope.context.protocol_address)?,
                value: U256::ZERO,
                data: saved.submitted_data.clone(),
            },
            ManagedPrepared::Credit(v) => {
                v.calldata(self.session.invisi.chain.as_ref(), Address::ZERO)?
            }
        };
        let stored = StoredCall::from(call);
        if crate::broadcaster::request_hash(&stored.data).map_err(|e| e.to_string())?
            != saved.intent_hash
            || sdk::address_word(stored.to) != self.session.scope.context.protocol_address
            || stored.value != U256::ZERO
        {
            return Err("frozen broadcaster intent mismatch".into());
        }
        crate::broadcaster::verify_quote_for_provenance(
            &saved.quote,
            &crate::broadcaster::Trust {
                chain_id: self.session.scope.context.chain_id,
                protocol: stored.to,
                signer: saved.signer,
            },
            &stored.data,
            0,
            saved.provenance_mode(),
        )
        .map_err(|e| e.to_string())?;

        let record = state
            .operations
            .get_mut(&self.id)
            .ok_or("operation not found")?;
        if record
            .call
            .as_ref()
            .is_some_and(|previous| previous != &stored)
        {
            return Err("recovered broadcaster calldata differs from frozen transaction".into());
        }
        let chain = self.session.invisi.chain.as_ref();
        let network = sdk::SubmissionNetworkBinding::capture(chain, self.session.scope.context)?;
        record.snapshot = self.prepared.snapshot()?;
        record.call = Some(stored);
        record.externalized = true;
        record.broadcaster_id = Some(id.into());
        if record.transaction_hash.is_none() {
            record.status = OperationStatus::Exported;
        }
        record.generation = record
            .generation
            .checked_add(1)
            .ok_or("operation generation exhausted")?;
        let generation = record.generation;
        let durable_revision = state
            .revision
            .checked_add(1)
            .ok_or("wallet revision exhausted")?;
        self.session.commit(state)?;
        self.generation = generation;
        network.check(chain)?;
        let final_fence_entered = std::cell::Cell::new(false);
        let fence = |check_network: &dyn Fn() -> Result<()>| {
            final_fence_entered.set(true);
            let writes = WalletWrites::shared(
                self.session.store.mutation_identity(),
                &self.session.scope.key(),
            );
            let before_read = writes.idle_epoch()?;
            let live = self.session.snapshot()?;
            let record = live
                .operations
                .get(id)
                .ok_or("operation removed before first submission")?;
            if live.revision != durable_revision
                || live.invalidated
                || record.generation != generation
                || record.status.terminal()
                || record.broadcaster_id.as_deref() != Some(id)
            {
                return Err("wallet authority changed before first submission".into());
            }
            self.session.verify_uncovered_outcomes(&live)?;
            check_network()?;
            network.check(chain)?;
            self.session.fence_public_history()?;
            if self
                .session
                .public_branch_conflicts(&live.submission_anchors(record.snapshot.anchor())?)?
            {
                return Err("public history conflicts with wallet before first submission".into());
            }
            if writes.idle_epoch()? != before_read {
                return Err("wallet changed during final submission network check".into());
            }
            Ok(())
        };
        let result = match &mut self.prepared {
            ManagedPrepared::Funds(v) => v.submit_broadcaster_with_fence(chain, relay, &fence),
            ManagedPrepared::Credit(v) => v.submit_broadcaster_with_fence(chain, relay, &fence),
        };
        // A definite execution refusal releases a fresh handoff. A final authority
        // fence failure keeps the durable obligation even if transport never ran.
        if !attempted
            && !previously_externalized
            && result.is_err()
            && self.broadcaster_state().is_some_and(|saved| {
                !saved.attempted
                    && saved.submission_id.is_none()
                    && (saved.pre_send_refusal.is_some()
                        || (!final_fence_entered.get()
                            && network.check(chain).is_ok()
                            && chain.validate_submission_network().is_ok()))
            })
        {
            let mut next = self.current()?;
            if next.revision != durable_revision {
                return result;
            }
            let record = next
                .operations
                .get_mut(&self.id)
                .ok_or("operation not found")?;
            if record.transaction_hash.is_none() && record.broadcaster_submission_id.is_none() {
                record.broadcaster_id = None;
                record.externalized = previously_externalized;
                record.status = previous_status;
                record.snapshot = self.prepared.snapshot()?;
                self.session.commit(next)?;
            }
        }
        let status = result?;
        let mut next = self.current()?;
        let call = next
            .operations
            .get(&self.id)
            .and_then(|record| record.call.as_ref())
            .ok_or("saved broadcaster calldata required")?;
        self.prepared
            .record_broadcaster_submission_id(&status.id, &call.data)?;
        let record = next
            .operations
            .get_mut(&self.id)
            .ok_or("operation not found")?;
        record.broadcaster_submission_id = Some(status.id.clone());
        record.snapshot = self.prepared.snapshot()?;
        self.session.commit(next)?;
        if let Some(hash) = status.transaction_hash {
            self.track_transaction(hash)?;
        }
        Ok(status)
    }
    pub fn export_wallet_authorization(&self) -> Result<sdk::EvmSigningRequest> {
        self.current()?;
        match &self.prepared {
            ManagedPrepared::Funds(v) => v.export_wallet_authorization(),
            ManagedPrepared::Credit(v) => v.export_wallet_authorization(),
        }
    }
    pub fn with_wallet_signature(self, signature: &[u8]) -> Result<Self> {
        self.current()?;
        let prepared = match self.prepared.clone_for_stage() {
            ManagedPrepared::Funds(v) => {
                ManagedPrepared::Funds(v.with_wallet_signature(signature)?)
            }
            ManagedPrepared::Credit(v) => {
                ManagedPrepared::Credit(v.with_wallet_signature(signature)?)
            }
        };
        self.persist(prepared)
    }
    pub fn export_wallet_request(&mut self, id: impl Into<String>) -> Result<WalletRequest> {
        self.current()?;
        let id = id.into();
        if self.requests.contains_key(&id) {
            return Err("wallet request id already exported".into());
        }
        let request = match &self.prepared {
            ManagedPrepared::Funds(v) => v.export_wallet_request(id)?,
            ManagedPrepared::Credit(v) => v.export_wallet_request(id)?,
        };
        self.requests.insert(request.id.clone(), request.clone());
        Ok(request)
    }
    pub fn with_wallet_response(self, response: &WalletResponse) -> Result<Self> {
        self.current()?;
        let request = self
            .requests
            .get(&response.id)
            .ok_or("unknown operation wallet response id")?
            .clone();
        let prepared = self
            .prepared
            .clone_for_stage()
            .with_wallet_response(&request, response)?;
        self.persist(prepared)
    }
    pub fn export_provenance_proof(&self) -> Result<Option<sdk::ProvenanceProof>> {
        self.session.recover_provenance_proof(&self.id)
    }
    pub fn prove_provenance(&mut self) -> Result<sdk::ProvenanceProof> {
        self.prove_provenance_inner(false)
    }
    pub fn reprove_provenance(&mut self) -> Result<sdk::ProvenanceProof> {
        self.prove_provenance_inner(true)
    }
    fn prove_provenance_inner(&mut self, reprove: bool) -> Result<sdk::ProvenanceProof> {
        if !reprove {
            if let Some(packet) = self.export_provenance_proof()? {
                return Ok(packet);
            }
        }
        let mut state = self.session.snapshot()?;
        let record = state
            .operations
            .get(&self.id)
            .ok_or("operation not found")?;
        if record.generation != self.generation {
            return Err("stale operation handle".into());
        }
        if state.invalidated {
            return Err("wallet requires canonical resync".into());
        }
        let staged = match self.prepared.clone_for_stage() {
            ManagedPrepared::Funds(value) => {
                let cap = self
                    .session
                    .provenance_capability()?
                    .ok_or("trusted provenance capability required")?;
                ManagedPrepared::Funds(
                    bind_provenance_call(record, value)?.reattach_provenance(cap)?,
                )
            }
            other => other,
        };
        let packet = match &staged {
            ManagedPrepared::Funds(v) => {
                if reprove {
                    v.reprove_provenance(&*self.session.invisi.chain)?
                } else {
                    v.prove_provenance(&*self.session.invisi.chain)?
                }
            }
            ManagedPrepared::Credit(_) => return Err("private Note transaction required".into()),
        };
        let record = state
            .operations
            .get_mut(&self.id)
            .ok_or("operation not found")?;
        record.snapshot.update_provenance_proof(&staged)?;
        self.session.commit(state)?;
        self.prepared = staged;
        Ok(packet)
    }
    pub fn prove(self, backend: &dyn Prover, recursive: impl Into<Option<bool>>) -> Result<Self> {
        self.current()?;
        let prepared = self.prepared.clone_for_stage().prove(backend, recursive)?;
        self.persist(prepared)
    }
    /// Complete a previously unfinalized packet, optionally renewing its same-intent relay quote.
    pub fn finalize_broadcaster(self, relay: &dyn sdk::PreparedBroadcaster) -> Result<Self> {
        let state = self.current()?;
        if state.operations[&self.id].externalized {
            return Err("cannot finalize an externalized operation".into());
        }
        let mut staged = self.prepared.clone_for_stage();
        match &mut staged {
            ManagedPrepared::Funds(v) => {
                v.freeze_broadcaster_evidence(self.session.invisi.chain.as_ref(), relay)?
            }
            ManagedPrepared::Credit(v) => v.finalize_broadcaster()?,
        }
        self.persist(staged)
    }
    pub fn ready(self) -> Result<Self> {
        if self.current()?.operations[&self.id].externalized {
            return Err("cannot finalize an externalized operation".into());
        }
        let prepared = match self.prepared.clone_for_stage() {
            ManagedPrepared::Funds(mut value) if value.broadcaster_state().is_some() => {
                value.finalize_broadcaster(self.session.invisi.chain.as_ref())?;
                ManagedPrepared::Funds(value)
            }
            ManagedPrepared::Credit(mut value) if value.broadcaster_state().is_some() => {
                value.finalize_broadcaster()?;
                ManagedPrepared::Credit(value)
            }
            other => other.ready()?,
        };
        self.persist(prepared)
    }
    pub fn with_broadcaster_fee_budget(self, gross_budget: U256) -> Result<Self> {
        self.current()?;
        let ManagedPrepared::Credit(value) = self.prepared.clone_for_stage() else {
            return Err("Credit fee budget required".into());
        };
        let prepared =
            value.with_broadcaster_fee_budget(self.session.invisi.chain.as_ref(), gross_budget)?;
        self.persist(ManagedPrepared::Credit(prepared))
    }
    pub fn with_revocation_signature(self, signature: Vec<u8>) -> Result<Self> {
        self.current()?;
        let prepared = self
            .prepared
            .clone_for_stage()
            .with_revocation_signature(&*self.preparation_chain()?, signature)?;
        self.persist(prepared)
    }
    pub fn export_revocation_signing_request(&self) -> Result<sdk::EvmSigningRequest> {
        self.current()?;
        match &self.prepared {
            ManagedPrepared::Credit(v) => v.export_revocation_signing_request(),
            _ => Err("Credit revocation operation required".into()),
        }
    }
    pub fn export_revocation_authorization(&self) -> Result<serde_json::Value> {
        self.current()?;
        match &self.prepared {
            ManagedPrepared::Credit(v) => v.export_revocation_authorization(),
            _ => Err("revocation operation required".into()),
        }
    }
    /// Attach the explicit fresh nonce prerequisite without another chain read.
    pub fn with_fresh_funding_nonce(
        self,
        fresh: sdk::FreshFundingNonce,
        deadline: u64,
    ) -> Result<Self> {
        self.current()?;
        let ManagedPrepared::Funds(value) = self.prepared.clone_for_stage() else {
            return Err("fresh Shield funding nonce required".into());
        };
        self.persist(ManagedPrepared::Funds(
            value.with_fresh_funding_nonce(fresh, deadline)?,
        ))
    }
    pub fn with_funding_terms(self, deadline: u64) -> Result<Self> {
        self.current()?;
        let prepared = self
            .prepared
            .clone_for_stage()
            .with_funding_terms(&*self.preparation_chain()?, deadline)?;
        self.persist(prepared)
    }
    pub fn export_funding_authorization(&self) -> Result<sdk::EvmSigningRequest> {
        self.current()?;
        self.prepared
            .export_funding_authorization(&*self.preparation_chain()?)
    }
    pub fn with_funding_signature(self, signature: Vec<u8>) -> Result<Self> {
        self.current()?;
        let prepared = self
            .prepared
            .clone_for_stage()
            .with_funding_signature(&*self.preparation_chain()?, signature)?;
        self.persist(prepared)
    }
    /// Exporting final calldata is irreversible from the journal's perspective until chain reconciliation.
    pub fn calldata(&mut self, caller: Address) -> Result<crate::protocol::TransactionCall> {
        let mut state = self.current()?;
        state.check_export(&self.id)?;
        self.session.verify_uncovered_outcomes(&state)?;
        let call = match &self.prepared {
            ManagedPrepared::Funds(v) => v.calldata(&*self.preparation_chain()?, caller)?,
            ManagedPrepared::Credit(v) => v.calldata(&*self.preparation_chain()?, caller)?,
        };
        let record = state
            .operations
            .get_mut(&self.id)
            .ok_or("operation not found")?;
        let stored = StoredCall::from(call.clone());
        if record
            .call
            .as_ref()
            .is_some_and(|previous| previous != &stored)
        {
            return Err("recovered calldata differs from exported transaction".into());
        }
        record.snapshot = self.prepared.snapshot()?;
        record.call = Some(stored);
        record.externalized = true;
        if record.transaction_hash.is_none() {
            record.status = OperationStatus::Exported;
        }
        record.generation = record
            .generation
            .checked_add(1)
            .ok_or("operation generation exhausted")?;
        self.generation = record.generation;
        self.session.commit(state)?;
        Ok(call)
    }

    /// Estimate the prepared workload locally without exporting or changing wallet state.
    pub fn estimate_gas(&self) -> Result<invisi_sdk_protocol::gas::GasEstimate> {
        match &self.prepared {
            ManagedPrepared::Funds(v) => v.estimate_gas(),
            ManagedPrepared::Credit(v) => v.estimate_gas(),
        }
    }
    pub fn track_transaction(&mut self, hash: B256) -> Result<()> {
        if hash == B256::ZERO {
            return Err("nonzero transaction hash required".into());
        }
        let mut state = self.current()?;
        let record = state
            .operations
            .get_mut(&self.id)
            .ok_or("operation not found")?;
        if !record.externalized || record.call.is_none() {
            return Err("export final calldata before tracking a transaction".into());
        }
        if record
            .transaction_hash
            .is_some_and(|previous| previous != hash)
        {
            return Err("operation already tracks another transaction".into());
        }
        record.transaction_hash = Some(hash);
        record.status = OperationStatus::Submitted;
        record.generation = record
            .generation
            .checked_add(1)
            .ok_or("operation generation exhausted")?;
        self.generation = record.generation;
        self.session.commit(state)
    }
    fn export_aggregate_member(&self) -> Result<crate::prover::AggregateMember> {
        self.current()?.check_export(&self.id)?;
        match &self.prepared {
            ManagedPrepared::Funds(v) => v.export_aggregate_member(),
            _ => Err("only recursive funds transfers can be aggregated".into()),
        }
    }
    fn recursive_transaction(&self) -> Result<sdk::PreparedTransaction> {
        self.export_aggregate_member()?;
        match self.prepared.clone_for_stage() {
            ManagedPrepared::Funds(v) => Ok(v),
            _ => Err("funds transfer required".into()),
        }
    }
    pub fn abandon(self) -> Result<()> {
        self.session
            .abandon_operation(&self.id, Some(self.generation))
    }
}
fn phase_status(phase: Phase) -> OperationStatus {
    match phase {
        Phase::Prepared => OperationStatus::Prepared,
        Phase::Authorized => OperationStatus::Authorized,
        Phase::Proved => OperationStatus::Proved,
        Phase::Ready => OperationStatus::Ready,
        Phase::Exported => OperationStatus::Exported,
    }
}
impl WalletSession {
    fn provenance_capability(&self) -> Result<Option<Arc<sdk::PreparedProvenance>>> {
        self.invisi
            .provenance
            .clone()
            .map(Ok)
            .or_else(|| {
                self.invisi
                    .provenance_factory
                    .as_ref()
                    .map(|factory| factory(self.scope.context))
            })
            .transpose()
    }
    pub fn register(&self, prepared: ManagedPrepared) -> Result<Operation> {
        self.register_with_preparation(prepared, None)
    }
    pub(crate) fn register_with_preparation(
        &self,
        prepared: ManagedPrepared,
        mut preparation_snapshot: Option<RetainedPreparation>,
    ) -> Result<Operation> {
        if prepared.owner_address() != self.wallet.owner_address()
            || prepared
                .wallet()
                .is_some_and(|wallet| wallet != &self.wallet)
        {
            return Err("operation wallet differs from session".into());
        }
        let snapshot = prepared.snapshot()?;
        if snapshot.context() != self.scope.context {
            return Err("operation deployment differs from session".into());
        }
        let mut state = self.snapshot()?;
        if state.invalidated {
            return Err("wallet requires canonical resync".into());
        }
        if let Some(cached) = &preparation_snapshot {
            if state.observed_through.as_ref() != Some(&cached.facts.block)
                || state.public_history_generation != cached.generation
            {
                return Err("wallet changed during cached preparation; prepare again".into());
            }
        }
        let id = uuid::Uuid::new_v4().to_string();
        let inputs = prepared.input_ids()?;
        let mut unique = BTreeSet::new();
        for input in &inputs {
            if !unique.insert(input) {
                return Err("duplicate reserved input".into());
            }
            reserve(&mut state, input, &id)?;
        }
        let (kind, deadline) = prepared.kind_deadline()?;
        if let Some(cached) = &mut preparation_snapshot {
            let mut trees = BTreeSet::new();
            let mut nullifiers = BTreeSet::new();
            let mut grants = BTreeSet::new();
            for note in state
                .notes
                .values()
                .filter(|n| inputs.contains(&format!("note:{}", n.commitment)))
            {
                trees.insert(note.input.tree_id);
                nullifiers.insert(note.nullifier);
            }
            for credit in state
                .credits
                .values()
                .filter(|c| inputs.contains(&format!("credit:{}", c.commitment)))
            {
                trees.insert(credit.tree_id);
                nullifiers.insert(credit.nullifier);
                let n = &credit.delivery.note;
                grants.insert((
                    sdk::word_address(n.owner_wallet_identity)?,
                    sdk::word_address(n.token_address)?,
                    n.grant_id,
                ));
            }
            if let ManagedPrepared::Credit(credit) = &prepared {
                for successor in credit.successor_states() {
                    let note = &successor.note;
                    grants.insert((
                        sdk::word_address(note.owner_wallet_identity)?,
                        sdk::word_address(note.token_address)?,
                        note.grant_id,
                    ));
                }
            }
            // Retain input and created-grant facts required to restore this operation.
            cached.facts.roots.retain(|(t, _, _)| trees.contains(t));
            cached.facts.spent.retain(|(n, _)| nullifiers.contains(n));
            cached.facts.credit_statuses.retain(|(o, t, id, _)| {
                grants.contains(&(*o, *t, *id))
                    || kind == "revoke-credit"
                        && *o == self.scope.owner_address
                        && *t == snapshot.token()
            });
        }
        state.operations.insert(
            id.clone(),
            OperationRecord {
                id: id.clone(),
                kind,
                status: phase_status(prepared.phase()),
                generation: 0,
                inputs,
                deadline,
                snapshot,
                preparation_snapshot,
                transaction_hash: None,
                call: None,
                externalized: false,
                broadcaster_id: None,
                broadcaster_submission_id: None,
                compact_reconciliation_only: false,
                pending_reset_check: None,
                broadcaster_cancelled: false,
                broadcaster_cancellation_status: None,
                resolved_at: None,
            },
        );
        self.commit(state)?;
        Ok(Operation {
            session: self.clone(),
            id,
            generation: 0,
            prepared,
            requests: BTreeMap::new(),
        })
    }
    pub fn prepare_transfer(
        &self,
        options: TransferPreparation,
    ) -> sdk::PreparationResult<Operation> {
        self.prepare_transfer_internal(options, None)
            .map_err(|error| error.with_operation("prepare_transfer"))
    }
    /// Prefer the pinned compact provider for a fee estimate only. Actual preparation
    /// uses the original readers and independently selects and reserves inputs.
    pub fn preview_transfer_fee(
        &self,
        options: TransferPreparation,
        signature_funding: bool,
    ) -> sdk::PreparationResult<FeePreview> {
        self.readonly_fee_preview(|view| {
            view.preview_transfer_fee_inner(options, signature_funding)
        })
    }
    fn preview_transfer_fee_inner(
        &self,
        mut options: TransferPreparation,
        signature_funding: bool,
    ) -> sdk::PreparationResult<FeePreview> {
        self.select_transfer_inputs(&mut options)?;
        let view = self.sync_view();
        let nonce = signature_funding.then_some(sdk::SignatureFundingNonce::Current);
        if let Some(trusted) = &self.trusted_sync {
            let state = self.snapshot()?;
            if state.invalidated {
                return Err("wallet requires canonical resync".into());
            }
            let mut roots = BTreeSet::new();
            let mut spent = BTreeSet::new();
            let mut newest = 0;
            for input in &mut options.inputs {
                let id = sdk::field_word(input.note.commitment().map_err(|e| e.to_string())?);
                let note = state.notes.get(&id).ok_or("unknown preview input")?;
                if note.spent
                    || note.reserved_by.is_some()
                    || note.input.note != input.note
                    || note.input.tree_id != input.tree_id
                    || note.input.leaf_index != input.leaf_index
                    || !spent.insert(note.nullifier)
                {
                    return Err("duplicate, unavailable or mismatched preview input".into());
                }
                // Use the locally validated opening and path. Query only the
                // dynamic facts for these inputs, deduplicating shared roots.
                *input = note.input.clone();
                newest = newest.max(note.block.number);
                roots.insert((input.tree_id, sdk::field_word(input.root)));
            }
            let roots = roots.into_iter().collect::<Vec<_>>();
            let spent = spent.into_iter().collect::<Vec<_>>();
            // A quote is an estimate of calldata cost only. Project the
            // checked inventory at its own observation, never write these
            // facts back or let a signing operation resume this preview.
            let local = state.observed_through.as_ref().filter(|block| {
                state.compact_history
                    && state.compact_inventory.is_some()
                    && !state.inventory_review_due()
                    && block.hash != B256::ZERO
                    && newest <= block.number
            });
            let facts = if let Some(block) = local {
                let mut facts = sdk::PreparationSnapshot::new(self.scope.context, block.clone());
                facts.deployment = view.invisi.chain.preparation_deployment();
                facts
                    .roots
                    .extend(roots.iter().map(|&(tree, root)| (tree, root, true)));
                facts.spent.extend(spent.iter().map(|&id| (id, false)));
                facts
            } else {
                (trusted.preview)(&roots, &spent)?
            };
            if facts.spent.iter().any(|(_, v)| *v) {
                return Err("spent preview input".into());
            }
            // Different paths in the same tree or an expired root require the
            // normal membership refresh. Never fall back after a read failure.
            if facts.roots.iter().all(|(_, _, valid)| *valid)
                && !roots.windows(2).any(|w| w[0].0 == w[1].0)
            {
                let current = self.snapshot()?;
                if current.invalidated
                    || current.revision != state.revision
                    || current.public_history_generation != state.public_history_generation
                {
                    return Err("wallet changed during fee preview".into());
                }
                let mut invisi = view.invisi.clone();
                invisi.chain = Arc::new(facts);
                let mut prepared = invisi.prepare_transfer(&self.wallet, options)?;
                if let Some(n) = nonce {
                    prepared = prepared.select_signature_funding(view.invisi.chain.as_ref(), n)?;
                }
                return FeePreview::from_prepared(ManagedPrepared::Funds(prepared));
            }
        }
        FeePreview::from_prepared(view.build_transfer(options, nonce)?.0)
    }
    fn prepare_transfer_internal(
        &self,
        options: TransferPreparation,
        nonce: Option<sdk::SignatureFundingNonce>,
    ) -> sdk::PreparationResult<Operation> {
        let (prepared, snapshot) = self.build_transfer(options, nonce)?;
        Ok(self.register_with_preparation(prepared, snapshot)?)
    }
    fn select_transfer_inputs(
        &self,
        options: &mut TransferPreparation,
    ) -> sdk::PreparationResult<()> {
        if options.inputs.is_empty() {
            let state = self.snapshot()?;
            if state.invalidated {
                return Err("wallet requires canonical resync".into());
            }
            let mut needed =
                options
                    .outputs
                    .iter()
                    .try_fold(options.fee.amount, |total, output| {
                        total
                            .checked_add(output.amount())
                            .ok_or("selection amount overflow")
                    })?;
            if let Some((_, amount)) = options.withdrawal {
                needed = needed
                    .checked_add(amount)
                    .ok_or("selection amount overflow")?;
            }
            needed = needed.saturating_sub(options.funding.amount);
            let mut candidates = state
                .notes
                .values()
                .filter(|v| {
                    !v.spent
                        && v.reserved_by.is_none()
                        && v.input.note.token_address == sdk::address_word(options.token)
                })
                .collect::<Vec<_>>();
            candidates.sort_by_key(|v| (v.input.note.amount, v.commitment));
            let mut selected = U256::ZERO;
            for note in candidates {
                if selected >= needed {
                    break;
                }
                selected = selected
                    .checked_add(note.input.note.amount)
                    .ok_or("selection overflow")?;
                options.inputs.push(note.input.clone());
            }
            if selected < needed {
                return Err("insufficient unreserved known Note balance".into());
            }
        }
        Ok(())
    }
    fn build_transfer(
        &self,
        mut options: TransferPreparation,
        nonce: Option<sdk::SignatureFundingNonce>,
    ) -> sdk::PreparationResult<(ManagedPrepared, Option<RetainedPreparation>)> {
        self.select_transfer_inputs(&mut options)?;
        self.prepare_note_paths(&mut options.inputs)?;
        self.build_cached(|invisi| {
            let prepared = invisi.prepare_transfer(&self.wallet, options.clone())?;
            Ok(ManagedPrepared::Funds(match &nonce {
                Some(n) => {
                    prepared.select_signature_funding(self.invisi.chain.as_ref(), n.clone())?
                }
                None => prepared,
            }))
        })
    }
    pub fn prepare_shield(&self, options: ShieldPreparation) -> sdk::PreparationResult<Operation> {
        self.prepare_shield_internal(options, None)
            .map_err(|error| error.with_operation("prepare_shield"))
    }
    pub fn prepare_shield_with_signature_funding(
        &self,
        options: ShieldPreparation,
        nonce: sdk::SignatureFundingNonce,
    ) -> sdk::PreparationResult<Operation> {
        self.prepare_shield_internal(options, Some(nonce))
            .map_err(|error| error.with_operation("prepare_shield"))
    }
    pub fn prepare_transfer_with_signature_funding(
        &self,
        options: TransferPreparation,
        nonce: sdk::SignatureFundingNonce,
    ) -> sdk::PreparationResult<Operation> {
        self.prepare_transfer_internal(options, Some(nonce))
            .map_err(|error| error.with_operation("prepare_transfer"))
    }
    /// Prefer the pinned compact provider for a fee estimate only. Actual preparation
    /// uses the original readers and independently selects and reserves inputs.
    pub fn preview_shield_fee(
        &self,
        options: ShieldPreparation,
        signature_funding: bool,
    ) -> sdk::PreparationResult<FeePreview> {
        self.readonly_fee_preview(|session| {
            let view = session.sync_view();
            let nonce = signature_funding.then_some(sdk::SignatureFundingNonce::Current);
            FeePreview::from_prepared(view.build_shield(options, nonce)?.0)
        })
    }
    fn readonly_fee_preview(
        &self,
        work: impl FnOnce(&Self) -> sdk::PreparationResult<FeePreview>,
    ) -> sdk::PreparationResult<FeePreview> {
        // Preview paths validate detached inventory, but must never invoke the
        // ordinary snapshot's persistent reorg reconciliation.
        let generation = self
            .public_history
            .as_ref()
            .map(|history| history.snapshot().map(|state| state.generation))
            .transpose()?;
        let mut view = self.clone();
        view.public_history = None;
        let state = view.snapshot()?;
        if state.invalidated
            || generation.is_some_and(|current| {
                state
                    .public_history_generation
                    .unwrap_or(if state.observed_through.is_some() {
                        1
                    } else {
                        current
                    })
                    != current
            })
        {
            return Err("wallet requires canonical resync".into());
        }
        let preview = work(&view)?;
        let current = view.store.read_summary(&view.scope.key())?;
        let current_generation = self
            .public_history
            .as_ref()
            .map(|history| history.snapshot().map(|state| state.generation))
            .transpose()?;
        if current.revision != state.revision || current_generation != generation {
            return Err("wallet changed during fee preview".into());
        }
        Ok(preview)
    }
    fn prepare_shield_internal(
        &self,
        options: ShieldPreparation,
        nonce: Option<sdk::SignatureFundingNonce>,
    ) -> sdk::PreparationResult<Operation> {
        let (prepared, snapshot) = self.build_shield(options, nonce)?;
        Ok(self.register_with_preparation(prepared, snapshot)?)
    }
    fn build_shield(
        &self,
        options: ShieldPreparation,
        nonce: Option<sdk::SignatureFundingNonce>,
    ) -> sdk::PreparationResult<(ManagedPrepared, Option<RetainedPreparation>)> {
        self.build_cached(|invisi| {
            let prepared = invisi.prepare_shield(&self.wallet, options.clone())?;
            Ok(ManagedPrepared::Funds(match &nonce {
                Some(n) => {
                    prepared.select_signature_funding(self.invisi.chain.as_ref(), n.clone())?
                }
                None => prepared,
            }))
        })
    }
    pub fn prepare_create_credit_explicit(
        &self,
        state: CreditDeliveryState,
        deadline: u64,
        fee: sdk::Fee,
    ) -> sdk::PreparationResult<Operation> {
        self.prepare_create_credit_explicit_internal(state, deadline, fee)
            .map_err(|error| error.with_operation("prepare_create_credit"))
    }
    fn prepare_create_credit_explicit_internal(
        &self,
        state: CreditDeliveryState,
        deadline: u64,
        fee: sdk::Fee,
    ) -> sdk::PreparationResult<Operation> {
        self.prepare_cached(|invisi| {
            Ok(ManagedPrepared::Credit(
                invisi.prepare_create_credit_explicit(
                    &self.wallet,
                    state.clone(),
                    deadline,
                    fee.clone(),
                )?,
            ))
        })
    }
    pub fn prepare_update_credit_explicit(
        &self,
        key: &str,
        changes: crate::credit::CreditUpdateChanges,
        deadline: u64,
        fee: sdk::Fee,
    ) -> sdk::PreparationResult<Operation> {
        self.prepare_update_credit_explicit_internal(key, changes, deadline, fee)
            .map_err(|error| error.with_operation("prepare_update_credit"))
    }
    fn prepare_update_credit_explicit_internal(
        &self,
        key: &str,
        changes: crate::credit::CreditUpdateChanges,
        deadline: u64,
        fee: sdk::Fee,
    ) -> sdk::PreparationResult<Operation> {
        let state = self.snapshot()?;
        let credit = state.credits.get(key).ok_or("Credit input not found")?;
        if credit.role != CreditRole::Owner
            || credit.consumed
            || credit.status != 1
            || credit.revoked
            || credit.reserved_by.is_some()
        {
            return Err("Credit input is unavailable for owner update".into());
        }
        let mut input = credit_input(credit, U256::ZERO);
        self.prepare_credit_paths(std::slice::from_mut(&mut input))?;
        self.prepare_cached(|invisi| {
            Ok(ManagedPrepared::Credit(
                invisi.prepare_update_credit_explicit(
                    &self.wallet,
                    input.clone(),
                    changes.clone(),
                    deadline,
                    fee.clone(),
                )?,
            ))
        })
    }
    pub fn prepare_draw_credit_explicit(
        &self,
        selections: &[(String, U256)],
        recipient: &Wallet,
        deadline: u64,
        fee: sdk::Fee,
        payload: Vec<u8>,
    ) -> sdk::PreparationResult<Operation> {
        self.prepare_draw_credit_explicit_internal(selections, recipient, deadline, fee, payload)
            .map_err(|error| error.with_operation("prepare_draw_credit"))
    }
    fn prepare_draw_credit_explicit_internal(
        &self,
        selections: &[(String, U256)],
        recipient: &Wallet,
        deadline: u64,
        fee: sdk::Fee,
        payload: Vec<u8>,
    ) -> sdk::PreparationResult<Operation> {
        let state = self.snapshot()?;
        let mut inputs = Vec::new();
        for (key, debit) in selections {
            let credit = state.credits.get(key).ok_or("Credit input not found")?;
            if credit.role != CreditRole::Spender
                || credit.consumed
                || credit.status != 1
                || credit.revoked
                || credit.reserved_by.is_some()
            {
                return Err("Credit input is unavailable for spender draw".into());
            }
            inputs.push(credit_input(credit, *debit));
        }
        self.prepare_credit_paths(&mut inputs)?;
        self.prepare_cached(|invisi| {
            Ok(ManagedPrepared::Credit(
                invisi.prepare_draw_credit_explicit(
                    &self.wallet,
                    inputs.clone(),
                    recipient,
                    deadline,
                    fee.clone(),
                    payload.clone(),
                )?,
            ))
        })
    }
    pub fn prepare_revoke_credit_explicit(
        &self,
        token: Address,
        grant_id: u128,
        deadline: u64,
        fee: sdk::Fee,
    ) -> sdk::PreparationResult<Operation> {
        self.prepare_revoke_credit_explicit_internal(token, grant_id, deadline, fee)
            .map_err(|error| error.with_operation("prepare_revoke_credit"))
    }
    fn prepare_revoke_credit_explicit_internal(
        &self,
        token: Address,
        grant_id: u128,
        deadline: u64,
        fee: sdk::Fee,
    ) -> sdk::PreparationResult<Operation> {
        self.prepare_cached(|invisi| {
            Ok(ManagedPrepared::Credit(
                invisi.prepare_revoke_credit_explicit(
                    self.wallet.owner_address(),
                    token,
                    grant_id,
                    deadline,
                    fee.clone(),
                )?,
            ))
        })
    }
    pub fn recover_provenance_proof(&self, id: &str) -> Result<Option<sdk::ProvenanceProof>> {
        let state = self.snapshot()?;
        let record = state.operations.get(id).ok_or("operation not found")?;
        let prepared = record.snapshot.restore(&self.wallet, None)?;
        match prepared {
            ManagedPrepared::Funds(v) => {
                let cap = self
                    .provenance_capability()?
                    .ok_or("trusted provenance capability required")?;
                bind_provenance_call(record, v)?
                    .reattach_provenance(cap)?
                    .export_provenance_proof()
            }
            ManagedPrepared::Credit(_) => Err("private Note transaction required".into()),
        }
    }
    pub fn reprove_provenance_proof(&self, id: &str) -> Result<sdk::ProvenanceProof> {
        let mut state = self.snapshot()?;
        if state.invalidated {
            return Err("wallet requires canonical resync".into());
        }
        let record = state.operations.get_mut(id).ok_or("operation not found")?;
        let prepared = record.snapshot.restore(&self.wallet, None)?;
        let ManagedPrepared::Funds(value) = prepared else {
            return Err("private Note transaction required".into());
        };
        let cap = self
            .provenance_capability()?
            .ok_or("trusted provenance capability required")?;
        let value = bind_provenance_call(record, value)?.reattach_provenance(cap)?;
        let packet = value.reprove_provenance(&*self.invisi.chain)?;
        record
            .snapshot
            .update_provenance_proof(&ManagedPrepared::Funds(value))?;
        self.commit(state)?;
        Ok(packet)
    }
    pub fn resume(&self, id: &str, backend: Option<&dyn Prover>) -> Result<Operation> {
        let mut state = self.snapshot()?;
        if state.invalidated {
            return Err("wallet requires canonical resync".into());
        }
        let record = state.operations.get_mut(id).ok_or("operation not found")?;
        if record.status.terminal() {
            return Err("cannot resume a terminal operation".into());
        }
        if record.snapshot.context() != self.scope.context {
            return Err("saved operation deployment mismatch".into());
        }
        // Recovery of an existing relay handoff authenticates its frozen public artifacts.
        let verify = if record.broadcaster_id.is_some() {
            None
        } else {
            backend
        };
        let mut prepared = record.snapshot.restore(&self.wallet, verify)?;
        let capability = if record.broadcaster_id.is_some() {
            None
        } else {
            self.provenance_capability()?
        };
        if let Some(cap) = capability {
            match &mut prepared {
                ManagedPrepared::Funds(v) => *v = v.clone().reattach_provenance(cap.clone())?,
                ManagedPrepared::Credit(v) => *v = v.clone().reattach_provenance(cap.clone())?,
            }
        }
        record.generation = record
            .generation
            .checked_add(1)
            .ok_or("operation generation exhausted")?;
        let generation = record.generation;
        if !record.externalized {
            record.status = phase_status(prepared.phase());
            record.snapshot = prepared.snapshot()?;
        }
        self.commit(state)?;
        Ok(Operation {
            session: self.clone(),
            id: id.into(),
            generation,
            prepared,
            requests: BTreeMap::new(),
        })
    }
    pub fn abandon_operation(&self, id: &str, generation: Option<u64>) -> Result<()> {
        let mut state = self.snapshot()?;
        let record = state.operations.get_mut(id).ok_or("operation not found")?;
        if generation.is_some_and(|v| v != record.generation) {
            return Err("stale operation handle".into());
        }
        if record.snapshot.broadcaster_pre_send_refusal().is_some() {
            return self.release_inactive_operation(id, false, true, Some(record.generation));
        }
        if record.externalized || record.transaction_hash.is_some() {
            return Err(
                "exported operation requires canonical reconciliation before release".into(),
            );
        }
        // A definite pre-transport refusal may leave frozen calldata in the
        // journal. Only an actual handoff or pending branch check needs a lock.
        if record.status.terminal()
            || record.broadcaster_id.is_some()
            || record.broadcaster_submission_id.is_some()
            || record.pending_reset_check.is_some()
        {
            return Err(
                "operation requires canonical reconciliation or is already terminal".into(),
            );
        }
        record.status = OperationStatus::Failed;
        record.generation = record
            .generation
            .checked_add(1)
            .ok_or("operation generation exhausted")?;
        self.commit(state)
    }
    pub fn reconcile(&self, id: &str) -> Result<Reconciliation> {
        let base = self.snapshot()?;
        let record = base.operations.get(id).ok_or("operation not found")?;
        if record.status.terminal() {
            return Err("operation is already terminal".into());
        }
        let hash = record
            .transaction_hash
            .ok_or("operation has no tracked transaction")?;
        let Some(receipt) = self.source.receipt(hash)? else {
            return Ok(Reconciliation::Pending);
        };
        let transaction = self
            .source
            .transaction(hash)?
            .ok_or("canonical transaction missing")?;
        let call = record
            .call
            .as_ref()
            .ok_or("exported calldata unavailable")?;
        if receipt.transaction_hash != hash
            || transaction.hash != hash
            || transaction.to != Some(call.to)
            || !record_matches_transaction_data(record, &transaction.input)
            || transaction.value != call.value
            || transaction.chain_id != self.scope.context.chain_id
            || transaction.block.as_ref() != Some(&receipt.block)
        {
            return Err("tracked transaction does not match exported operation".into());
        }
        self.invisi.chain.canonical(&receipt.block)?;
        let number = base
            .observed_through
            .as_ref()
            .map_or(receipt.block.number, |b| b.number.max(receipt.block.number));
        let anchor = self.source.block(number)?;
        let generation = record.generation;
        let success = receipt.success;
        use alloy_sol_types::SolCall;
        let aggregate = call.data.get(..4)
            == Some(crate::protocol::InvisiCore::transact_1Call::SELECTOR.as_slice());
        let completions = if aggregate {
            base.operations
                .values()
                .filter(|other| {
                    !other.status.terminal()
                        && other.transaction_hash == Some(hash)
                        && other.call.as_ref() == Some(call)
                })
                .map(|other| (other.id.clone(), other.generation, success))
                .collect()
        } else {
            vec![(id.into(), generation, success)]
        };
        Ok(Reconciliation::Ready(self.stage_refresh(
            base,
            anchor,
            vec![receipt],
            RefreshOptions {
                from_block: number,
                to_block: Some(number),
                page_size: 10000,
                reset: false,
            },
            Some(completions),
        )?))
    }
    /// Aggregate same-session members and atomically externalize every journal record before returning calldata.
    pub fn aggregate(
        &self,
        backend: &dyn Prover,
        operations: &mut [Operation],
        caller: Address,
    ) -> Result<crate::protocol::TransactionCall> {
        if operations.is_empty() {
            return Err("aggregate members required".into());
        }
        let mut ids = BTreeSet::new();
        let mut members = Vec::new();
        for operation in operations.iter() {
            if operation.session.scope != self.scope
                || !Arc::ptr_eq(&operation.session.store, &self.store)
                || !ids.insert(operation.id.clone())
            {
                return Err(
                    "aggregate requires unique operations in one wallet store scope".into(),
                );
            }
            members.push(operation.recursive_transaction()?);
        }
        let aggregate = self.invisi.aggregate(backend, members)?;
        let call = aggregate.calldata(&*self.invisi.chain, caller)?;
        let mut state = self.snapshot()?;
        if state.invalidated {
            return Err("wallet requires canonical resync".into());
        }
        self.verify_uncovered_outcomes(&state)?;
        let stored = StoredCall::from(call.clone());
        let mut generations = Vec::new();
        for (operation, member) in operations.iter().zip(aggregate.members()) {
            state.check_export(&operation.id)?;
            let record = state
                .operations
                .get_mut(&operation.id)
                .ok_or("aggregate operation missing")?;
            if record.generation != operation.generation || record.status.terminal() {
                return Err("stale aggregate operation".into());
            }
            let member_snapshot = ManagedPrepared::snapshot_funds(member).snapshot()?;
            if serde_json::to_vec(&record.snapshot).map_err(|_| "journal encoding failed")?
                != serde_json::to_vec(&member_snapshot).map_err(|_| "member encoding failed")?
            {
                return Err("aggregate member differs from durable frozen plan".into());
            }
            if record
                .call
                .as_ref()
                .is_some_and(|previous| previous != &stored)
            {
                return Err("aggregate differs from already exported transaction".into());
            }
            record.call = Some(stored.clone());
            record.externalized = true;
            record.status = OperationStatus::Exported;
            record.generation = record
                .generation
                .checked_add(1)
                .ok_or("operation generation exhausted")?;
            generations.push(record.generation);
        }
        self.commit(state)?;
        for (operation, generation) in operations.iter_mut().zip(generations) {
            operation.generation = generation;
        }
        Ok(call)
    }
    pub fn track_aggregate(&self, operations: &mut [Operation], hash: B256) -> Result<()> {
        if hash == B256::ZERO || operations.is_empty() {
            return Err("aggregate operations and nonzero transaction hash required".into());
        }
        let mut state = self.snapshot()?;
        let mut expected: Option<StoredCall> = None;
        let mut ids = BTreeSet::new();
        let mut generations = Vec::new();
        for operation in operations.iter() {
            if operation.session.scope != self.scope
                || !Arc::ptr_eq(&operation.session.store, &self.store)
                || !ids.insert(operation.id.clone())
            {
                return Err("aggregate scope or member mismatch".into());
            }
            let record = state
                .operations
                .get_mut(&operation.id)
                .ok_or("aggregate operation missing")?;
            if record.generation != operation.generation
                || record.status.terminal()
                || !record.externalized
            {
                return Err("aggregate member not awaiting tracking".into());
            }
            let call = record.call.as_ref().ok_or("aggregate calldata missing")?;
            use alloy_sol_types::SolCall;
            if call.data.get(..4)
                != Some(crate::protocol::InvisiCore::transact_1Call::SELECTOR.as_slice())
            {
                return Err("member does not reference an aggregate call".into());
            }
            if expected.as_ref().is_some_and(|previous| previous != call) {
                return Err("members do not share one aggregate transaction".into());
            }
            expected = Some(call.clone());
            if record
                .transaction_hash
                .is_some_and(|previous| previous != hash)
            {
                return Err("aggregate member already tracks another hash".into());
            }
            record.transaction_hash = Some(hash);
            record.status = OperationStatus::Submitted;
            record.generation = record
                .generation
                .checked_add(1)
                .ok_or("operation generation exhausted")?;
            generations.push(record.generation);
        }
        self.commit(state)?;
        for (operation, generation) in operations.iter_mut().zip(generations) {
            operation.generation = generation;
        }
        Ok(())
    }
    pub fn import_note(&self, input: NoteInput, transaction: B256) -> Result<()> {
        input.validate(
            self.wallet.owner_address(),
            self.scope.context,
            sdk::word_address(input.note.token_address)?,
        )?;
        let anchor = self.invisi.chain.snapshot()?;
        if !self
            .invisi
            .chain
            .known_root(input.tree_id, sdk::field_word(input.root), &anchor)?
        {
            return Err("imported Note root is not canonical".into());
        }
        let receipt = self
            .source
            .receipt(transaction)?
            .ok_or("imported Note canonical receipt missing")?;
        if receipt.transaction_hash != transaction {
            return Err("import transaction mismatch".into());
        }
        self.invisi.chain.canonical(&receipt.block)?;
        let decoded =
            crate::protocol::decode_receipt_outputs_with_context(self.scope.context, &receipt)?;
        let commitment = sdk::field_word(input.note.commitment().map_err(|e| e.to_string())?);
        if !decoded.notes.iter().any(|n| {
            n.leaf.commitment == commitment
                && n.leaf.tree_id == input.tree_id
                && n.leaf.leaf_index == input.leaf_index as u32
        }) {
            return Err("imported Note lacks canonical insertion".into());
        }
        let nullifier = sdk::field_word(input.note.nullifier().map_err(|e| e.to_string())?);
        let spent = self.invisi.chain.nullifier_spent(nullifier, &anchor)?;
        let mut state = self.snapshot()?;
        if state.invalidated {
            return Err("wallet requires canonical resync".into());
        }
        if state.notes.contains_key(&commitment) {
            return Err("Note already imported".into());
        }
        state.notes.insert(
            commitment,
            StoredNote {
                input,
                commitment,
                nullifier,
                block: receipt.block,
                transaction_hash: transaction,
                spent,
                reserved_by: None,
            },
        );
        state.observed_through = None;
        self.invisi.chain.canonical(&anchor)?;
        self.commit(state)
    }
    /// Release only when canonical post-deadline facts prove the exported input spend cannot execute.
    pub fn expire_operation(&self, id: &str) -> Result<()> {
        self.release_inactive_operation(id, false, false, None)
    }
    /// Cancellation acknowledges relay custody only; independently reconcile canonical consumption.
    pub(crate) fn reconcile_cancelled_operation(&self, id: &str) -> Result<()> {
        self.release_inactive_operation(id, true, false, None)
    }
    fn release_inactive_operation(
        &self,
        id: &str,
        cancelled: bool,
        no_send: bool,
        generation: Option<u64>,
    ) -> Result<()> {
        let mut state = self.snapshot()?;
        if state.invalidated {
            return Err("wallet requires canonical resync".into());
        }
        let record = state.operations.get(id).ok_or("operation not found")?;
        if generation.is_some_and(|expected| expected != record.generation) {
            return Err("stale operation handle".into());
        }
        if record.status.terminal() {
            if cancelled
                && record.broadcaster_cancelled
                && record.status == OperationStatus::Failed
                && record.resolved_at.is_some()
                && record.transaction_hash.is_none()
            {
                return Ok(());
            }
            return Err("operation is already terminal".into());
        }
        if record.pending_reset_check.is_some() {
            return Err("online branch verification required before release".into());
        }
        if no_send
            && (record.snapshot.broadcaster_pre_send_refusal().is_none()
                || record.status == OperationStatus::Reorged
                || record.externalized
                || record.broadcaster_id.is_some()
                || record.broadcaster_submission_id.is_some()
                || record.transaction_hash.is_some())
        {
            return Err("unaccepted pre-send refusal required before release".into());
        }
        let block = self.invisi.chain.snapshot()?;
        if no_send
            && (self.invisi.chain.context() != self.scope.context
                || record.snapshot.context() != self.scope.context
                || self.invisi.chain.historical_preparation())
        {
            return Err("live operation deployment mismatch".into());
        }
        if cancelled {
            if !record.broadcaster_cancelled || record.transaction_hash.is_some() {
                return Err("confirmed cancellation without a transaction hash required".into());
            }
        } else if !no_send && block.timestamp <= record.deadline {
            return Err("operation has not expired on chain".into());
        }
        if record.externalized && !record.broadcaster_cancelled {
            let hash = record
                .transaction_hash
                .ok_or("exported operation needs a tracked hash before expiry reconciliation")?;
            if self.source.receipt(hash)?.is_some() {
                return Err("mined transaction requires receipt reconciliation".into());
            }
        }
        for input in &record.inputs {
            if let Some(raw) = input.strip_prefix("note:") {
                let commitment: B256 = raw.parse().map_err(|_| "invalid input reference")?;
                let note = state
                    .notes
                    .get(&commitment)
                    .ok_or("reserved Note disappeared")?;
                if self.invisi.chain.nullifier_spent(note.nullifier, &block)? {
                    return Err("spent input has uncertain execution; reconcile first".into());
                }
            }
            if let Some(raw) = input.strip_prefix("credit:") {
                let commitment: B256 = raw.parse().map_err(|_| "invalid input reference")?;
                let credit = state
                    .credits
                    .values()
                    .find(|c| c.commitment == commitment)
                    .ok_or("reserved Credit disappeared")?;
                if self
                    .invisi
                    .chain
                    .nullifier_spent(credit.nullifier, &block)?
                {
                    return Err("consumed Credit has uncertain execution; reconcile first".into());
                }
            }
        }
        self.invisi.chain.canonical(&block)?;
        let record = state.operations.get_mut(id).ok_or("operation not found")?;
        record.status = if cancelled || no_send {
            OperationStatus::Failed
        } else {
            OperationStatus::Expired
        };
        record.resolved_at = Some(block);
        record.generation = record
            .generation
            .checked_add(1)
            .ok_or("operation generation exhausted")?;
        self.commit(state)
    }
}
pub enum Reconciliation {
    Pending,
    Ready(PendingWalletRefresh),
}
fn credit_input(value: &StoredCredit, debit: U256) -> CreditInput {
    CreditInput {
        payload: None,
        delivery: value.delivery.clone(),
        tree_id: value.tree_id,
        leaf_index: value.leaf_index,
        path: value.path,
        root: value.root,
        debit,
    }
}
fn reserve(state: &mut WalletState, input: &str, id: &str) -> Result<()> {
    if state.compact_history && state.observed_through.is_none() {
        return Err("compact inventory requires a canonical refresh".into());
    }
    if let Some(hash) = input.strip_prefix("note:") {
        let hash: B256 = hash.parse().map_err(|_| "invalid Note input reference")?;
        let note = state
            .notes
            .get_mut(&hash)
            .ok_or("Note input is not in session inventory")?;
        if note.spent || note.reserved_by.is_some() {
            return Err("Note input already spent or reserved".into());
        }
        note.reserved_by = Some(id.into());
        return Ok(());
    }
    if let Some(hash) = input.strip_prefix("credit:") {
        let hash: B256 = hash.parse().map_err(|_| "invalid Credit input reference")?;
        let matching = state
            .credits
            .values()
            .filter(|v| v.commitment == hash)
            .collect::<Vec<_>>();
        if matching.is_empty()
            || matching
                .iter()
                .any(|v| v.consumed || v.status != 1 || v.revoked || v.reserved_by.is_some())
        {
            return Err("Credit input already consumed, revoked or reserved".into());
        }
        for credit in state.credits.values_mut().filter(|v| v.commitment == hash) {
            credit.reserved_by = Some(id.into());
        }
        return Ok(());
    }
    Err("unknown operation input reference".into())
}

impl WalletSession {
    pub fn prepare_create_credit(
        &self,
        mut request: sdk::CreateCreditRequest,
        resolver: Option<&dyn sdk::ReceivingKeyResolver>,
    ) -> sdk::PreparationResult<Operation> {
        request.grant_id.get_or_insert_with(sdk::random_grant_id);
        request
            .credit_shared_key
            .get_or_insert_with(crate::note::generate_credit_shared_key);
        self.prepare_cached(|invisi| {
            invisi
                .prepare_create_credit(&self.wallet, request.clone(), resolver)
                .map(ManagedPrepared::Credit)
        })
        .map_err(|e| e.with_operation("prepare_create_credit"))
    }
    pub fn prepare_update_credit(
        &self,
        request: sdk::UpdateCreditRequest,
    ) -> sdk::PreparationResult<Operation> {
        self.prepare_cached(|invisi| {
            invisi
                .prepare_update_credit(&self.wallet, request.clone())
                .map(ManagedPrepared::Credit)
        })
        .map_err(|e| e.with_operation("prepare_update_credit"))
    }
    pub fn prepare_draw_credit(
        &self,
        request: sdk::DrawCreditRequest,
        resolver: Option<&dyn sdk::ReceivingKeyResolver>,
    ) -> sdk::PreparationResult<Operation> {
        self.prepare_cached(|invisi| {
            invisi
                .prepare_draw_credit(&self.wallet, request.clone(), resolver)
                .map(ManagedPrepared::Credit)
        })
        .map_err(|e| e.with_operation("prepare_draw_credit"))
    }
    pub fn prepare_revoke_credit(
        &self,
        request: sdk::RevokeCreditRequest,
    ) -> sdk::PreparationResult<Operation> {
        self.prepare_cached(|invisi| {
            invisi
                .prepare_revoke_credit(&self.wallet, request.clone())
                .map(ManagedPrepared::Credit)
        })
        .map_err(|e| e.with_operation("prepare_revoke_credit"))
    }
}

impl crate::broadcaster::BroadcasterQuoteTarget for Operation {
    fn initialization_token(&self) -> Option<Address> {
        self.prepared
            .snapshot()
            .ok()
            .map(|snapshot| snapshot.token())
    }
    fn apply_broadcaster_quote(
        &mut self,
        chain: std::sync::Arc<dyn sdk::ChainState>,
        relay: std::sync::Arc<dyn sdk::PreparedBroadcaster>,
        options: &sdk::BroadcasterOptions,
    ) -> Result<()> {
        if chain.context() != self.session.scope.context {
            return Err("broadcaster chain differs from managed operation".into());
        }
        self.quote_for_broadcaster(relay, options)
    }
}

impl crate::broadcaster::BroadcasterSubmitTarget for Operation {
    fn frozen_broadcaster_authority(
        &self,
    ) -> Result<Option<crate::broadcaster::FrozenBroadcasterAuthority>> {
        let state = self.current()?;
        let record = state
            .operations
            .get(&self.id)
            .ok_or("operation not found")?;
        let Some(local_id) = &record.broadcaster_id else {
            return Ok(None);
        };
        if local_id != &self.id || !record.externalized {
            return Err("invalid frozen broadcaster journal authority".into());
        }
        let call = record
            .call
            .as_ref()
            .ok_or("saved broadcaster calldata required")?;
        if sdk::address_word(call.to) != self.session.scope.context.protocol_address
            || call.value != U256::ZERO
        {
            return Err("frozen broadcaster destination mismatch".into());
        }
        record
            .snapshot
            .authenticate_frozen_broadcaster_authority(&call.data)
            .map(Some)
    }
    fn initialization_token(&self) -> Option<Address> {
        self.prepared
            .snapshot()
            .ok()
            .map(|snapshot| snapshot.token())
    }
    fn submit_for_client(
        &mut self,
        _chain: &dyn sdk::ChainState,
        relay: &dyn sdk::PreparedBroadcaster,
    ) -> Result<crate::broadcaster::Status> {
        self.submit_for_broadcaster(relay)
    }
}
impl crate::broadcaster::BroadcasterCancelTarget for Operation {
    fn cancel_for_client(
        &mut self,
        relay: &dyn sdk::PreparedBroadcaster,
    ) -> Result<crate::broadcaster::Status> {
        self.cancel_for_broadcaster(relay)
    }
}

impl super::SessionTransactionTarget for Operation {
    fn prepare_send(
        &mut self,
        session: &WalletSession,
        caller: Address,
    ) -> Result<crate::protocol::TransactionCall> {
        if self.session.scope != session.scope
            || !Arc::ptr_eq(&self.session.store, &session.store)
            || !Arc::ptr_eq(
                &self.session.validated_snapshot,
                &session.validated_snapshot,
            )
        {
            return Err("operation belongs to another session scope, store or worker".into());
        }
        let state = self.current()?;
        let record = &state.operations[&self.id];
        if record.externalized || record.transaction_hash.is_some() {
            return Err(
                "operation was already externalized; recover and reconcile instead of resending"
                    .into(),
            );
        }
        self.validate_submission(caller)?;
        let call = self.calldata(caller)?;
        let live = self.current()?;
        live.check_export(&self.id)?;
        if state.revision.checked_add(1) != Some(live.revision)
            || session
                .public_branch_conflicts(&live.submission_anchors(record.snapshot.anchor())?)?
        {
            return Err("wallet changed before transaction handoff".into());
        }
        Ok(call)
    }
    fn record_sent(&mut self, hash: B256) -> Result<()> {
        self.track_transaction(hash)
    }
}
