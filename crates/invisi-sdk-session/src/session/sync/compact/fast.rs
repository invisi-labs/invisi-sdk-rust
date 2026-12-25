//! Single complete pages on an unchanged branch. Fragment assembly, cursor
//! recovery, reorgs and payment submission stay on the full reader.
use super::*;
use crate::public_history::PublicHistoryScope;
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

struct CachedPage {
    scope: PublicHistoryScope,
    start: u64,
    end: CanonicalBlock,
    page: Arc<rpc::EventPage>,
}

/// Host-owned, scoped to one protocol endpoint. Contains only public logs,
/// never wallet cursors, availability, drafts or decrypted deliveries.
#[derive(Default)]
pub struct CompactPageCache(Mutex<VecDeque<CachedPage>>);

impl CompactPageCache {
    fn lookup(
        &self,
        scope: &PublicHistoryScope,
        range: &EventRange,
    ) -> Option<Arc<rpc::EventPage>> {
        let cache = self.0.lock().ok()?;
        cache
            .iter()
            .rev()
            .find(|e| {
                &e.scope == scope
                    && e.start <= range.from_block
                    && e.end.number == range.to_block
                    && range.block_hash.is_none_or(|h| h == e.end.hash)
                    && e.page.direction == range.direction
            })
            .map(|e| e.page.clone())
    }
    fn insert(&self, entry: CachedPage) {
        let Ok(mut pages) = self.0.lock() else { return };
        pages.retain(|e| {
            e.scope != entry.scope
                || e.end.number != entry.end.number
                || e.page.direction != entry.page.direction
        });
        pages.push_back(entry);
        let mut size = pages.iter().map(|p| p.page.encoded_bytes()).sum::<usize>();
        while pages.len() > 32 || size > 8 << 20 {
            if let Some(old) = pages.pop_front() {
                size -= old.page.encoded_bytes()
            } else {
                break;
            }
        }
    }
}

#[derive(Default)]
struct Recent {
    plan: Option<(Instant, rpc::ProtocolStatus)>,
    code: Option<Instant>,
    checked: Option<(Instant, CanonicalBlock)>,
}
pub(in crate::session) struct Discovery {
    pages: Arc<CompactPageCache>,
    recent: Mutex<Recent>,
}

impl WalletSession {
    /// Opt in when the session's primary and the source's live chain use
    /// the same EVM endpoint set. Each account retains its own commit state.
    pub fn with_compact_cache(mut self, pages: Arc<CompactPageCache>) -> Self {
        self.discovery = Some(Arc::new(Discovery {
            pages,
            recent: Mutex::default(),
        }));
        self
    }

    /// For scheduling only. Consume this hint once; never publish coverage from it.
    pub fn plan_compact_height(&self) -> Result<Option<u64>> {
        let Some(d) = &self.discovery else {
            return Ok(None);
        };
        let Some(status) = self.sync_view().source.discovery_status()? else {
            return Ok(None);
        };
        let height = status.indexed_head.as_ref().map(|h| h.number);
        d.recent.lock().unwrap().plan = Some((Instant::now(), status));
        Ok(height)
    }

    pub(super) fn try_increment(
        &self,
        decryptor: &dyn crate::delivery::DeliveryDecryptor,
        state: &WalletState,
        options: &ScanOptions,
        cancel: &CancellationToken,
        progress: &mut dyn FnMut(&RefreshResult) -> Result<()>,
    ) -> Result<Option<RefreshResult>> {
        let (Some(d), Some(history)) = (&self.discovery, &self.public_history) else {
            return Ok(None);
        };
        let planned = d.recent.lock().unwrap().plan.take();
        let tracking = state
            .operations
            .values()
            .any(|op| !op.status.terminal() && op.transaction_hash.is_some());
        if state.credit_replay_from.is_some()
            || !state.compact_history
                && (state.discovery_through.is_some() || !state.discovery_ranges.is_empty())
            || tracking && !self.source.trusts_compact_events()
        {
            return Ok(None);
        }
        let status = match planned {
            Some((at, status)) if at.elapsed() < Duration::from_secs(2) => status,
            _ => match self.source.discovery_status()? {
                Some(s) => s,
                None => return Ok(None),
            },
        };
        let Some(head) = status.indexed_head else {
            return Err(COMPACT_HISTORY_PENDING.into());
        };
        let deployment = self.source.deployment_start();
        let from = options.from_block.unwrap_or(deployment);
        let to = options.to_block.unwrap_or(head.number).min(head.number);
        if head.hash == B256::ZERO
            || head.number < deployment
            || head.number > rpc::MAX_SAFE_INTEGER
            || from > to
        {
            return Ok(None);
        }
        let public = history.validation_snapshot()?;
        if state.compact_history && state.public_history_generation != Some(public.generation) {
            return Ok(None);
        }
        let ranges = account_coverage(state, deployment);
        let gaps = missing_ranges(&ranges, from, to);
        let (check_code, recent) = {
            let r = d.recent.lock().unwrap();
            (
                r.code
                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(300)),
                r.checked
                    .as_ref()
                    .is_some_and(|(at, h)| at.elapsed() < Duration::from_secs(60) && h == &head),
            )
        };
        if gaps.is_empty() {
            if !tracking
                && recent
                && !check_code
                && state.discovery_through.as_ref() == Some(&head)
                && state.compact_indexed_head.as_ref() == Some(&head)
                && public.indexed_head.as_ref() == Some(&head)
                && state.observed_through.as_ref() == Some(&head)
                && !state.inventory_review_due()
                && state.uncovered_outcomes.as_ref().is_some_and(Vec::is_empty)
                && state.unresolved_deliveries.is_empty()
            {
                cancel.check()?;
                return Ok(Some(RefreshResult {
                    block: head,
                    revision: state.revision,
                    notes: 0,
                    credits: 0,
                }));
            }
            return Ok(None);
        }
        if gaps.len() != 1 {
            return Ok(None);
        }
        let gap = &gaps[0];
        if gap.to_block - gap.from_block >= MAX_EVENT_BLOCKS {
            return Ok(None);
        }
        let forward = ranges
            .last()
            .is_some_and(|last| gap.from_block > last.block.number);
        if tracking && (!forward || gap.to_block != head.number) {
            return Ok(None);
        }
        let range = EventRange {
            from_block: gap.from_block,
            to_block: gap.to_block,
            direction: if forward {
                EventDirection::Forward
            } else {
                EventDirection::Backward
            },
            block_hash: (gap.to_block == head.number).then_some(head.hash),
        };
        // Never trust a new checkpoint to vouch for existing reversible data.
        let mut expected = BTreeMap::new();
        for b in std::iter::once(&head)
            .chain(state.compact_checkpoint.iter())
            .chain(public.finalized_head.iter())
            .chain(state.observed_through.iter())
            .chain(state.compact_indexed_head.iter())
            .chain(public.indexed_head.iter())
            .chain(ranges.iter().map(|r| &r.block).filter(|b| {
                state
                    .compact_checkpoint
                    .as_ref()
                    .is_none_or(|s| s.number < b.number)
            }))
            .chain(public.coverage.iter().map(|r| &r.block).filter(|b| {
                public
                    .finalized_head
                    .as_ref()
                    .is_none_or(|s| s.number < b.number)
            }))
        {
            if b.number > head.number || branch::remember_header(&mut expected, b).is_err() {
                return Ok(None);
            }
        }
        // An outstanding payment needs a current deployment-checked observation
        // even when the index lags. Only accelerate the single-page planner.
        // The commit still reads all input states, verifies the receipt and
        // exported calldata, and fences the live tip independently.
        let observation = if tracking {
            cancel.check()?;
            let latest = self.invisi.chain.compact_snapshot()?;
            if latest.number < head.number
                || branch::remember_header(&mut expected, &latest).is_err()
            {
                return Ok(None);
            }
            latest
        } else {
            head.clone()
        };
        let candidate = status
            .finality
            .and_then(|f| f.finalized.block)
            .filter(|b| b.number >= deployment && b.hash != B256::ZERO);
        let mut numbers: BTreeSet<_> = expected.keys().copied().collect();
        numbers.insert(range.to_block);
        if let Some(b) = &candidate {
            numbers.insert(b.number.min(head.number));
        }
        if numbers.len() > 17 {
            return Ok(None);
        }
        cancel.check()?;
        let cached = d.pages.lookup(&history.scope, &range);
        let hit = cached.is_some();
        let page = match cached {
            Some(p) => p,
            None => {
                let page = self.source.discovery_page(&range)?;
                if !page.complete_interval(range.from_block, range.to_block) {
                    return Ok(None);
                }
                Arc::new(page)
            }
        };
        if page.blocks.len() > options.page_size as usize {
            return Ok(None);
        }
        cancel.check()?;
        let numbers = numbers.into_iter().collect::<Vec<_>>();
        let Some(live) = self
            .invisi
            .chain
            .discovery_headers(&numbers, check_code && !tracking)?
        else {
            return Ok(None);
        };
        if numbers.len() != live.blocks.len() {
            return Err("incomplete compact header batch".into());
        }
        let mut verified = BTreeMap::new();
        for (n, b) in numbers.iter().zip(&live.blocks) {
            if b.number != *n || b.hash == B256::ZERO {
                return Err("invalid compact anchor".into());
            }
            branch::remember_header(&mut verified, b)?;
        }
        let end = verified[&range.to_block].clone();
        if expected.iter().any(|(n, b)| verified.get(n) != Some(b))
            || page.covered.as_ref().is_none_or(|c| c.end_hash != end.hash)
        {
            // Run the ordinary fork resolver with fresh independent evidence.
            d.pages
                .0
                .lock()
                .unwrap()
                .retain(|p| p.scope != history.scope);
            *d.recent.lock().unwrap() = Recent::default();
            return Ok(None);
        }
        let checkpoint = candidate.zip(live.finalized).and_then(|(b, f)| {
            if f.hash == B256::ZERO || f.number < b.number || (f.number == b.number && f != b) {
                return None;
            }
            if b.number <= head.number && verified.get(&b.number) != Some(&b) {
                return None;
            }
            if branch::remember_header(&mut verified, &f).is_err() {
                return None;
            }
            Some(if b.number > head.number {
                head.clone()
            } else {
                b
            })
        });
        let blocks = page
            .blocks
            .iter()
            .filter(|b| b.height >= range.from_block)
            .cloned()
            .collect::<Vec<_>>();
        let mut edges = verified.clone();
        for b in &blocks {
            branch::remember_header(&mut edges, &b.header())?;
        }
        cancel.check()?;
        if history.validation_snapshot()?.revision != public.revision {
            return Err("public history changed during compact scan".into());
        }
        let (current, checkpoint, indexed_head) = self.reconcile_compact(
            state.clone(),
            &head,
            &observation,
            checkpoint,
            false,
            Some(verified),
        )?;
        if !hit {
            d.pages.insert(CachedPage {
                scope: history.scope.clone(),
                start: range.from_block,
                end: end.clone(),
                page,
            });
        }
        let empty = !tracking
            && blocks.is_empty()
            && current.revision <= state.revision.saturating_add(1)
            && current
                .uncovered_outcomes
                .as_ref()
                .is_some_and(Vec::is_empty);
        let mut scan = CompactScan {
            session: self,
            full: None,
            retained: &[],
            cancel,
            decryptor,
            generation: Some(public.generation),
            reads: Arc::new(ScanReadSnapshot::new(observation)),
            page_size: options.page_size as usize,
            reset: false,
            revision: current.revision,
            result: None,
            indexed_head,
            checkpoint,
            unchanged: None,
            progress,
            fenced_empty: empty,
        };
        scan.apply_batch(
            EventBatch {
                from_block: range.from_block,
                block: end,
                blocks,
            },
            forward,
            CompactMode::Discover,
        )?;
        let mut recent = d.recent.lock().unwrap();
        if check_code {
            recent.code = Some(Instant::now())
        }
        recent.checked = Some((Instant::now(), head));
        Ok(scan.result)
    }
}
