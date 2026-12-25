use super::*;
use crate::public_history::{CoverageRange, PublicHistoryScope, PublicHistorySnapshot};
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanRange {
    pub from_block: u64,
    pub to_block: u64,
    pub direction: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockProgress {
    pub from_block: u64,
    pub to_block: Option<u64>,
    pub total_blocks: u64,
    pub scanned_blocks: u64,
    pub complete: bool,
    pub ratio: Option<f64>,
    pub unit: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanProgress {
    pub recent: BlockProgress,
    pub recovery: BlockProgress,
    pub overall: BlockProgress,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanStatus {
    /// True while account progress includes compact discovery.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub compact_history: bool,
    /// A separate inventory audit can run after publishing the scan result.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inventory_review_due: bool,
    pub public_through: Option<CanonicalBlock>,
    pub account_through: Option<CanonicalBlock>,
    pub unresolved_count: usize,
    pub asset_completeness: String,
    pub invalidated: bool,
    pub recovery_start_height: u64,
    pub recovery_boundary: u64,
    pub chain_height: Option<u64>,
    pub indexed_height: Option<u64>,
    /// Last verified rollback checkpoint. Never a discovery target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalized_height: Option<u64>,
    pub max_scanned_height: Option<u64>,
    pub fully_scanned_height: Option<u64>,
    pub scan_complete: bool,
    pub is_synced: bool,
    pub unscanned_ranges: Vec<ScanRange>,
    pub suggested_scan_ranges: Vec<ScanRange>,
    pub next_action: String,
    pub credit_recovery_pending: bool,
    pub progress: Option<ScanProgress>,
}
pub fn account_coverage(state: &WalletState, deployment: u64) -> Vec<CoverageRange> {
    if !state.discovery_ranges.is_empty() {
        state.discovery_ranges.clone()
    } else {
        state
            .discovery_through
            .as_ref()
            .map(|b| {
                vec![CoverageRange {
                    from_block: deployment,
                    block: b.clone(),
                }]
            })
            .unwrap_or_default()
    }
}
pub fn missing_ranges(ranges: &[CoverageRange], from: u64, to: u64) -> Vec<ScanRange> {
    if from > to {
        return vec![];
    }
    let mut gaps = vec![];
    let mut next = from;
    for range in ranges {
        if range.block.number < next {
            continue;
        }
        if range.from_block > to {
            break;
        }
        if range.from_block > next {
            gaps.push(ScanRange {
                from_block: next,
                to_block: (range.from_block - 1).min(to),
                direction: "backward".into(),
            })
        }
        if range.block.number >= to {
            return gaps;
        }
        next = range.block.number + 1
    }
    if next <= to {
        gaps.push(ScanRange {
            from_block: next,
            to_block: to,
            direction: "backward".into(),
        })
    }
    gaps
}
fn progress(ranges: &[CoverageRange], from: u64, to: Option<u64>) -> BlockProgress {
    let total = to.filter(|to| *to >= from).map_or(0, |to| to - from + 1);
    let scanned = to.map_or(0, |to| {
        ranges
            .iter()
            .map(|r| {
                let start = from.max(r.from_block);
                let end = to.min(r.block.number);
                if end >= start {
                    end - start + 1
                } else {
                    0
                }
            })
            .sum::<u64>()
    });
    BlockProgress {
        from_block: from,
        to_block: to,
        total_blocks: total,
        scanned_blocks: scanned,
        complete: total == scanned,
        ratio: if total == 0 {
            None
        } else {
            Some(((scanned as u128 * 10000 / total as u128) as f64) / 10000.0)
        },
        unit: "blocks".into(),
    }
}
pub fn first_scan_range(
    state: &WalletState,
    history: &PublicHistorySnapshot,
    deployment: u64,
    lower: u64,
    target: u64,
    size: u64,
    reset: bool,
) -> Option<ScanRange> {
    if lower > target || size == 0 {
        return None;
    }
    let ranges = if reset {
        vec![]
    } else {
        account_coverage(state, deployment)
    };
    let highest = ranges.last().map(|r| r.block.number);
    if highest.is_some_and(|n| n >= target) {
        let (from, to) = crate::public_history::highest_gap(&ranges, lower, target)?;
        return Some(ScanRange {
            from_block: from.max(to.saturating_sub(size - 1)),
            to_block: to,
            direction: "backward".into(),
        });
    }
    let cached = history
        .pages
        .iter()
        .filter(|p| p.from_block <= target && p.block.number >= lower)
        .next_back();
    let from = highest
        .map_or_else(
            || cached.map_or(target.saturating_sub(size - 1), |p| p.from_block),
            |n| n.saturating_add(1),
        )
        .max(lower);
    Some(ScanRange {
        from_block: from,
        to_block: from.saturating_add(size - 1).min(target),
        direction: "forward".into(),
    })
}
// A public cache can be replaced between reading its fence and reading the
// wallet summary. Do not certify the old coverage until the next branch check.
fn status_invalidated(state: &WalletState, public: Option<&PublicHistorySnapshot>) -> bool {
    state.invalidated
        || (state.compact_history
            && state
                .public_history_generation
                .zip(public)
                .is_some_and(|(generation, snapshot)| generation != snapshot.generation))
}

pub fn scan_status(
    state: &WalletState,
    history: &PublicHistorySnapshot,
    scope: &PublicHistoryScope,
    unresolved_count: usize,
) -> ScanStatus {
    let invalidated = status_invalidated(state, Some(history));
    let ranges = if invalidated {
        vec![]
    } else {
        account_coverage(state, scope.deployment_block)
    };
    let indexed = if state.compact_history || state.compact_indexed_head.is_some() {
        // A cached historical page cannot tell us how far the RPC indexed.
        state
            .compact_indexed_head
            .iter()
            .filter(|_| !invalidated)
            .chain(history.indexed_head.iter())
            .max_by_key(|head| head.number)
    } else {
        history
            .indexed_head
            .as_ref()
            .or_else(|| history.coverage.last().map(|r| &r.block))
            .or(history.through.as_ref())
    };
    let known = if state.compact_history || state.compact_indexed_head.is_some() {
        history
            .known_head
            .iter()
            .chain(indexed)
            .max_by_key(|h| h.number)
    } else {
        history.known_head.as_ref().or(indexed)
    };
    let fully = if invalidated {
        None
    } else {
        state.discovery_through.clone()
    };
    let max = ranges.last().map(|r| r.block.number);
    // Discovery follows the authenticated index even when the tail can reorg.
    // Receipt-backed scans still measure progress against the primary head.
    let finalized = history
        .finalized_head
        .as_ref()
        .filter(|_| state.compact_history && !invalidated);
    let available = indexed;
    let goal = if state.compact_history {
        indexed
    } else {
        known
    };
    let gaps = goal.map_or_else(Vec::new, |h| {
        missing_ranges(&ranges, scope.deployment_block, h.number)
    });
    let complete = !invalidated
        && (!state.compact_history || gaps.is_empty())
        && fully
            .as_ref()
            .zip(goal)
            .is_some_and(|(a, b)| a.number == b.number && a.hash == b.hash);
    let synced = complete && state.credit_replay_from.is_none();
    let first = available.and_then(|h| {
        if state.compact_history {
            // Match CompactScan::walk: catch up an existing tail forward,
            // otherwise start at the newest outstanding backward window.
            let mut window = gaps.last()?.clone();
            if max.is_some_and(|n| n < h.number) {
                window.direction = "forward".into();
            } else {
                window.from_block = window.from_block.max(
                    window
                        .to_block
                        .saturating_sub(crate::rpc::MAX_EVENT_BLOCKS - 1),
                );
            }
            return Some(window);
        }
        first_scan_range(
            state,
            history,
            scope.deployment_block,
            scope.deployment_block,
            h.number,
            100,
            false,
        )
    });
    let saved = state
        .recovery_boundary
        .filter(|_| !state.compact_history || !invalidated);
    let boundary = saved.unwrap_or_else(|| {
        first.as_ref().map_or_else(
            || {
                fully
                    .as_ref()
                    .map_or(scope.deployment_block, |b| b.number.saturating_add(1))
            },
            |r| r.from_block,
        )
    });
    let boundary = available
        .filter(|_| state.compact_history)
        .map_or(boundary, |h| {
            boundary
                .max(scope.deployment_block)
                .min(h.number.saturating_add(1))
        });
    let mut suggestions = vec![];
    if let Some(first) = &first {
        if first.direction == "forward" {
            suggestions.push(ScanRange {
                from_block: first.from_block,
                to_block: available.unwrap().number,
                direction: "forward".into(),
            })
        }
    }
    let older = if first.as_ref().is_some_and(|r| r.direction == "forward") {
        first.as_ref().unwrap().from_block.checked_sub(1)
    } else {
        available.map(|b| b.number)
    };
    if let Some(to) = older {
        suggestions.extend(
            missing_ranges(&ranges, scope.deployment_block, to)
                .into_iter()
                .rev(),
        )
    }
    let action = if invalidated {
        "rebuild"
    } else if available.is_none() {
        "discover-head"
    } else if max.is_none_or(|n| n < available.unwrap().number) {
        "update-head"
    } else if !suggestions.is_empty() {
        "recover-history"
    } else if state.credit_replay_from.is_some() {
        "recover-credit"
    } else if unresolved_count > 0 {
        "retry-unresolved"
    } else if !synced {
        "wait-for-indexer"
    } else {
        "none"
    };
    ScanStatus {
        compact_history: state.compact_history,
        inventory_review_due: !invalidated && state.inventory_review_due(),
        public_through: history.through.clone(),
        account_through: fully.clone(),
        unresolved_count,
        asset_completeness: if synced && unresolved_count == 0 {
            "complete"
        } else {
            "unknown"
        }
        .into(),
        invalidated,
        recovery_start_height: scope.deployment_block,
        recovery_boundary: boundary,
        chain_height: known.map(|b| b.number),
        indexed_height: indexed.map(|b| b.number),
        finalized_height: finalized.map(|b| b.number),
        max_scanned_height: max,
        fully_scanned_height: fully.map(|b| b.number),
        scan_complete: complete,
        is_synced: synced,
        unscanned_ranges: gaps,
        suggested_scan_ranges: suggestions,
        next_action: action.into(),
        credit_recovery_pending: state.credit_replay_from.is_some(),
        progress: goal.map(|h| ScanProgress {
            recent: progress(&ranges, boundary, Some(h.number)),
            recovery: progress(&ranges, scope.deployment_block, boundary.checked_sub(1)),
            overall: progress(&ranges, scope.deployment_block, Some(h.number)),
        }),
    }
}
#[derive(Clone, Debug)]
pub struct FundsStatus {
    pub token_address: Address,
    pub spendable_known: U256,
    pub reserved_known: U256,
    pub checked_through: Option<CanonicalBlock>,
    pub are_funds_spendable: bool,
    pub requires_preparation_validation: bool,
    pub invalidated: bool,
}
impl WalletSession {
    pub fn scan_status(&self) -> Result<ScanStatus> {
        self.scan_status_for(false)
    }
    /// Report receipt-backed progress only. A compact account needs an explicit
    /// reset before receipt or offline discovery can replace its inventory.
    pub fn scan_status_with_receipts(&self) -> Result<ScanStatus> {
        self.scan_status_for(true)
    }
    fn scan_status_for(&self, receipts: bool) -> Result<ScanStatus> {
        self.fence_public_history()?;
        let mut state = self.store.read_summary(&self.scope.key())?;
        let history = self
            .public_history
            .as_ref()
            .ok_or("scan status requires shared public history")?;
        let public = if receipts {
            if state.compact_history {
                state.compact_indexed_head = None;
                state.invalidated = true;
                state.discovery_through = None;
                state.discovery_ranges.clear();
            }
            history.store.receipt_snapshot(&history.scope)?
        } else {
            if (self.trusted_sync.is_some() || self.source.trusts_compact_events())
                && !state.invalidated
                && state.discovery_ranges.is_empty()
                && state.discovery_through.is_none()
            {
                state.compact_history = true;
            }
            history.snapshot()?
        };
        Ok(scan_status(
            &state,
            &public,
            &history.scope,
            state
                .unresolved_delivery_count
                .unwrap_or(state.unresolved_deliveries.len()),
        ))
    }
    pub fn funds_status(&self, token: Address) -> Result<FundsStatus> {
        self.fence_public_history()?;
        let state = self.snapshot()?;
        let public = self
            .public_history
            .as_ref()
            .map(|h| h.snapshot())
            .transpose()?;
        let invalidated = status_invalidated(&state, public.as_ref());
        let head = public
            .as_ref()
            .and_then(|h| h.known_head.clone().or(h.indexed_head.clone()))
            .or_else(|| state.observed_through.clone());
        let mut spendable = U256::ZERO;
        let mut reserved = U256::ZERO;
        let fresh = state
            .inventory_checked_through()
            .zip(head.as_ref())
            .is_some_and(|(checked, head)| checked == head);
        for note in state
            .notes
            .values()
            .filter(|n| n.input.note.token_address == sdk::address_word(token) && !n.spent)
        {
            if note.reserved_by.is_some() {
                reserved = reserved
                    .checked_add(note.input.note.amount)
                    .ok_or("funds balance overflow")?
            } else if fresh && !invalidated {
                spendable = spendable
                    .checked_add(note.input.note.amount)
                    .ok_or("funds balance overflow")?
            }
        }
        Ok(FundsStatus {
            token_address: token,
            spendable_known: spendable,
            reserved_known: reserved,
            checked_through: if fresh && !invalidated { head } else { None },
            are_funds_spendable: !invalidated && spendable > U256::ZERO,
            requires_preparation_validation: true,
            invalidated,
        })
    }
}
