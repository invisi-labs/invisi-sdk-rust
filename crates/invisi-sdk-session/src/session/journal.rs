use super::*;
pub use crate::sdk::journal::{ManagedPrepared, PreparedSnapshot};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    Prepared,
    Authorized,
    Proved,
    Ready,
    Exported,
    Submitted,
    Confirmed,
    Reverted,
    Failed,
    Expired,
    Uncertain,
    Reorged,
}
impl OperationStatus {
    pub fn terminal(self) -> bool {
        matches!(
            self,
            Self::Confirmed | Self::Reverted | Self::Failed | Self::Expired
        )
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperationRecord {
    pub id: String,
    pub kind: String,
    pub status: OperationStatus,
    pub generation: u64,
    pub inputs: Vec<String>,
    pub deadline: u64,
    pub snapshot: PreparedSnapshot,
    #[serde(default)]
    pub preparation_snapshot: Option<RetainedPreparation>,
    pub transaction_hash: Option<B256>,
    pub call: Option<StoredCall>,
    pub externalized: bool,
    pub broadcaster_id: Option<String>,
    #[serde(default)]
    pub broadcaster_submission_id: Option<String>,
    /// An external handoff survived a compact fork. Recovery may look up
    /// the original submission, but must never send it to a relay again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub compact_reconciliation_only: bool,
    /// A reset performed offline may lack the header needed to authenticate
    /// the old outcome. Keep its prior status and branch until a live refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_reset_check: Option<(OperationStatus, CanonicalBlock)>,
    #[serde(default)]
    pub broadcaster_cancelled: bool,
    #[serde(default)]
    pub broadcaster_cancellation_status: Option<crate::broadcaster::Status>,
    pub resolved_at: Option<CanonicalBlock>,
}
impl OperationRecord {
    pub(super) fn mark_reorged(&mut self, detached: bool) -> Result<()> {
        if detached {
            self.pending_reset_check = None;
        }
        self.compact_reconciliation_only |= detached && self.externalized;
        self.status = OperationStatus::Reorged;
        self.resolved_at = None;
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or("operation generation exhausted")?;
        Ok(())
    }
}
impl WalletState {
    // Store only distinct headers outside the live-verified scan range, even
    // when the record store archives the last operation at that height.
    pub(super) fn index_outcomes(&mut self) {
        let Some(anchors) = &mut self.uncovered_outcomes else {
            return;
        };
        let endpoint = self
            .discovery_ranges
            .last()
            .map(|r| &r.block)
            .or(self.discovery_through.as_ref())
            .filter(|_| self.observed_through.is_some());
        let uncovered = |b: &CanonicalBlock| {
            ![endpoint, self.compact_checkpoint.as_ref()]
                .into_iter()
                .flatten()
                .any(|head| b.number < head.number || b == head)
        };
        anchors.retain(uncovered);
        anchors.extend(
            self.operations
                .values()
                .filter(|op| op.externalized && op.status.terminal())
                .filter_map(|op| op.resolved_at.as_ref())
                .filter(|b| uncovered(b))
                .cloned(),
        );
        anchors.sort_unstable_by_key(|b| (b.number, b.hash));
        anchors.dedup();
    }

    /// A single visible owner represents every live journal claim. Keep it
    /// while valid, then transfer the lock instead of freeing a shared input.
    pub(super) fn rebuild_reservations(&mut self) {
        if self.operations.is_empty() {
            return;
        }
        let mut claims = BTreeMap::new();
        for op in self.operations.values().filter(|op| !op.status.terminal()) {
            for input in &op.inputs {
                claims
                    .entry(input.as_str())
                    .or_insert_with(Vec::new)
                    .push(op);
            }
        }
        let assign = |owner: &mut Option<String>, input: String| {
            let Some(active) = claims.get(input.as_str()) else {
                *owner = None;
                return;
            };
            if !active.iter().any(|op| owner.as_ref() == Some(&op.id)) {
                *owner = active
                    .iter()
                    .max_by_key(|op| op.externalized)
                    .map(|op| op.id.clone());
            }
        };
        for note in self.notes.values_mut() {
            assign(&mut note.reserved_by, format!("note:{}", note.commitment));
        }
        for credit in self.credits.values_mut() {
            assign(
                &mut credit.reserved_by,
                format!("credit:{}", credit.commitment),
            );
        }
    }

    pub(super) fn check_export(&self, id: &str) -> Result<()> {
        let op = self.operations.get(id).ok_or("operation not found")?;
        if op.transaction_hash.is_some() || op.broadcaster_submission_id.is_some() {
            return Err("tracked payment requires reconciliation before any new submission".into());
        }
        if op.pending_reset_check.is_some() {
            return Err("online branch verification required before submission".into());
        }
        if op.compact_reconciliation_only {
            return Err("reconcile the original payment before any new submission".into());
        }
        if self.operations.values().any(|other| {
            other.id != id
                && !other.status.terminal()
                && other.inputs.iter().any(|input| op.inputs.contains(input))
        }) {
            return Err("input reserved by another outstanding operation".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoredCall {
    pub to: Address,
    #[serde(with = "crate::note::bytes_hex")]
    pub data: Vec<u8>,
    pub value: U256,
}
impl From<crate::protocol::TransactionCall> for StoredCall {
    fn from(v: crate::protocol::TransactionCall) -> Self {
        Self {
            to: v.to,
            data: v.data,
            value: v.value,
        }
    }
}
