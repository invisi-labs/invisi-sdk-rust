//! Sparse indexed discovery. A coverage interval is an index assertion, not a
//! proof of completeness. An independent audit must also compare omitted logs.
use super::*;
use alloy_primitives::{Address, B256};
use serde::{de::Error as _, Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;

mod abi;

pub const MAX_EVENT_BLOCKS: u64 = 1_000_000;
const MAX_CURSOR_RESTARTS: u8 = 2;
const MAX_PAGE_BYTES: usize = 8 << 20;
const MAX_FRAGMENTS: usize = 2048;
const MAX_CHANGES: usize = 9999;
// A malicious sequence of distinct cursors must not grow an unfinished block indefinitely.
const MAX_BUFFERED_BYTES: usize = 64 << 20;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EventDirection {
    Forward,
    Backward,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EventRange {
    pub from_block: u64,
    pub to_block: u64,
    pub direction: EventDirection,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<B256>,
}

impl EventRange {
    fn validate(&self, deployment: &ProtocolDeployment) -> Result<()> {
        let start = [
            Some(&deployment.protocol),
            deployment.registry.as_ref(),
            deployment.broadcaster_registry.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(|c| c.from_block)
        .min()
        .unwrap();
        if self.from_block < start
            || self.to_block > MAX_SAFE_INTEGER
            || self.to_block < self.from_block
            || self.to_block - self.from_block >= MAX_EVENT_BLOCKS
            || self.block_hash == Some(B256::ZERO)
        {
            return Err(Error::Invalid("invalid compact event range"));
        }
        Ok(())
    }
}

fn wire_hash<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<B256, D::Error> {
    hash(&Value::deserialize(d)?).map_err(D::Error::custom)
}
fn wire_address<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Address, D::Error> {
    address(&Value::deserialize(d)?).map_err(D::Error::custom)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventChange {
    pub log_index: u32,
    #[serde(deserialize_with = "wire_address")]
    pub emitter: Address,
    pub name: String,
    pub args: Value,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventTransaction {
    pub tx_index: u64,
    #[serde(deserialize_with = "wire_hash")]
    pub tx_hash: B256,
    pub changes: Vec<EventChange>,
    /// The same changes encoded with the pinned contract ABIs, in log order.
    /// These logs are discovery material, not an authenticated receipt.
    #[serde(skip)]
    pub logs: Vec<CanonicalLog>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventBlock {
    pub height: u64,
    #[serde(deserialize_with = "wire_hash")]
    pub hash: B256,
    #[serde(deserialize_with = "wire_hash")]
    pub parent_hash: B256,
    pub timestamp: u64,
    pub part: u32,
    pub parts: u32,
    pub transactions: Vec<EventTransaction>,
}
impl EventBlock {
    pub fn header(&self) -> CanonicalBlock {
        CanonicalBlock {
            number: self.height,
            hash: self.hash,
            parent_hash: self.parent_hash,
            timestamp: self.timestamp,
        }
    }
    fn complete(&self) -> bool {
        self.part + 1 == self.parts
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventCoverage {
    pub from: u64,
    pub through: u64,
    #[serde(deserialize_with = "wire_hash")]
    pub end_hash: B256,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventPage {
    pub compact_version: u32,
    pub chain_id: String,
    #[serde(deserialize_with = "wire_address")]
    pub protocol_address: Address,
    pub direction: EventDirection,
    pub covered: Option<EventCoverage>,
    pub blocks: Vec<EventBlock>,
    pub next_cursor: Option<String>,
    #[serde(skip)]
    encoded_bytes: usize,
}

/// A fully assembled interval. Blocks are sparse and in scan order. The endpoint
/// has been checked against the configured chain reader, including empty ranges.
#[derive(Debug)]
pub struct EventBatch {
    pub from_block: u64,
    pub block: CanonicalBlock,
    pub blocks: Vec<EventBlock>,
}

fn valid_cursor(cursor: &str) -> bool {
    !cursor.is_empty() && cursor.len() <= 4096
}

fn check_neighbors(first: &CanonicalBlock, second: &CanonicalBlock) -> Result<()> {
    if first.number == second.number {
        if first != second {
            return Err(Error::Invalid("conflicting compact headers"));
        }
    } else {
        let (lo, hi) = if first.number < second.number {
            (first, second)
        } else {
            (second, first)
        };
        if lo.hash == hi.hash || lo.number + 1 == hi.number && lo.hash != hi.parent_hash {
            return Err(Error::Invalid("conflicting compact parent hash"));
        }
    }
    Ok(())
}

fn check_next_part(last: &EventBlock, next: &EventBlock) -> Result<()> {
    let prev_tx = last.transactions.last().unwrap();
    let next_tx = &next.transactions[0];
    if last.header() != next.header()
        || last.parts != next.parts
        || last.part + 1 != next.part
        || prev_tx.tx_index >= next_tx.tx_index
        || prev_tx.changes.last().unwrap().log_index >= next_tx.changes[0].log_index
    {
        return Err(Error::Invalid("inconsistent compact fragments"));
    }
    Ok(())
}

impl EventPage {
    pub fn encoded_bytes(&self) -> usize {
        self.encoded_bytes
    }

    /// Multi-page blocks must always be handled by EventScanner.
    pub fn complete_interval(&self, start: u64, end: u64) -> bool {
        self.next_cursor.is_none()
            && self
                .covered
                .as_ref()
                .is_some_and(|c| c.from == start && c.through == end)
            && self.blocks.iter().all(|b| b.part == 0 && b.parts == 1)
    }

    fn parse(
        value: Value,
        deployment: &ProtocolDeployment,
        range: &EventRange,
        cursor: Option<&str>,
    ) -> Result<Self> {
        let size = serde_json::to_vec(&value)
            .map_err(Error::ResponseJson)?
            .len();
        if size > MAX_PAGE_BYTES
            || value.get("covered").is_none()
            || value.get("nextCursor").is_none()
        {
            return Err(Error::Invalid("invalid compact page envelope"));
        }
        let mut page: Self =
            serde_json::from_value(value).map_err(|_| Error::Invalid("malformed compact page"))?;
        page.encoded_bytes = size;
        if page.compact_version != 1
            || page.chain_id != deployment.chain_id
            || page.protocol_address != deployment.protocol.address
            || page.direction != range.direction
            || page.blocks.len() > MAX_FRAGMENTS
            || page
                .next_cursor
                .as_deref()
                .is_some_and(|s| !valid_cursor(s) || Some(s) == cursor)
        {
            return Err(Error::Invalid(
                "compact page scope, version or cursor mismatch",
            ));
        }
        let forward = range.direction == EventDirection::Forward;
        let more = page.next_cursor.is_some();
        if let Some(c) = &page.covered {
            if c.from > c.through
                || c.from < range.from_block
                || c.through > range.to_block
                || c.end_hash == B256::ZERO
                || forward && cursor.is_none() && c.from != range.from_block
                || forward && more && c.through == range.to_block
                || !forward && more != (c.from > range.from_block)
                || range.block_hash.is_some_and(|hash| {
                    (c.through == range.to_block && c.end_hash != hash)
                        || (forward && !more || !forward && cursor.is_none())
                            && c.through != range.to_block
                })
            {
                return Err(Error::Invalid("invalid compact coverage"));
            }
        } else if !more {
            if !page.blocks.is_empty() || cursor.is_some() || range.block_hash.is_some() {
                return Err(Error::Invalid("missing compact coverage"));
            }
        } else if page.blocks.is_empty() {
            return Err(Error::Invalid("compact cursor without progress"));
        }
        let mut changes = 0usize;
        let mut hashes = HashSet::new();
        let mut previous: Option<&EventBlock> = None;
        for b in &mut page.blocks {
            if b.height < range.from_block
                || b.height > range.to_block
                || b.timestamp > MAX_SAFE_INTEGER
                || b.hash == B256::ZERO
                || b.part >= b.parts
                || b.transactions.is_empty()
                || b.height == range.to_block && range.block_hash.is_some_and(|h| h != b.hash)
            {
                return Err(Error::Invalid("invalid compact block"));
            }
            let mut tx_index = None;
            let mut log_index = None;
            for tx in &mut b.transactions {
                if tx.tx_hash == B256::ZERO
                    || !hashes.insert(tx.tx_hash)
                    || tx.tx_index > MAX_SAFE_INTEGER
                    || tx_index.is_some_and(|i| i >= tx.tx_index)
                    || tx.changes.is_empty()
                {
                    return Err(Error::Invalid("invalid compact transaction order"));
                }
                tx_index = Some(tx.tx_index);
                changes += tx.changes.len();
                if changes > MAX_CHANGES {
                    return Err(Error::Invalid("too many compact changes"));
                }
                for change in &tx.changes {
                    if log_index.is_some_and(|i| i >= change.log_index) {
                        return Err(Error::Invalid("invalid compact log order"));
                    }
                    log_index = Some(change.log_index);
                    tx.logs.push(abi::decode(deployment, b.height, change)?);
                }
            }
            if let Some(last) = previous {
                if !last.complete() {
                    check_next_part(last, b)?;
                } else {
                    if b.part != 0 || last.height == b.height || forward != (last.height < b.height)
                    {
                        return Err(Error::Invalid("invalid compact height order"));
                    }
                    check_neighbors(&last.header(), &b.header())?;
                }
            } else if cursor.is_none() && b.part != 0 {
                return Err(Error::Invalid("missing initial compact fragment"));
            }
            if b.complete() {
                let c = page
                    .covered
                    .as_ref()
                    .ok_or(Error::Invalid("uncovered complete block"))?;
                if b.height < c.from
                    || b.height > c.through
                    || b.height == c.through && b.hash != c.end_hash
                {
                    return Err(Error::Invalid("compact block outside coverage"));
                }
            }
            previous = Some(b);
        }
        if let Some(last) = previous.filter(|b| !b.complete()) {
            let expected = match (&page.covered, forward) {
                (Some(c), true) => Some(c.through + 1),
                (Some(c), false) => c.from.checked_sub(1),
                (None, true) if cursor.is_none() => Some(range.from_block),
                (None, false) if cursor.is_none() && range.block_hash.is_some() => {
                    Some(range.to_block)
                }
                _ => Some(last.height),
            };
            if !more || expected != Some(last.height) {
                return Err(Error::Invalid(
                    "unfinished compact height outside continuation",
                ));
            }
        }
        Ok(page)
    }
}

impl<T: RpcTransport, C: CanonicalChain> ProtocolRpcClient<T, C> {
    /// Read a single indexed page, including partial heights. For verified
    /// coverage, use `scan_events` or `event_scanner` to bind continuations.
    pub fn get_events(&self, range: &EventRange, cursor: Option<&str>) -> Result<EventPage> {
        range.validate(self.deployment())?;
        let mut params = json!(range);
        if let Some(token) = cursor {
            if !valid_cursor(token) {
                return Err(Error::Invalid("invalid compact cursor"));
            }
            params["cursor"] = json!(token);
        }
        let result = self.rpc.call("invisi_getEvents", json!([params]))?;
        EventPage::parse(result, self.deployment(), range, cursor)
    }

    pub fn event_scanner(&self, range: &EventRange) -> Result<EventScanner<'_>> {
        range.validate(self.deployment())?;
        if self.chain.chain_id()? != self.deployment().chain_id()? {
            return Err(Error::Invalid("compact chain mismatch"));
        }
        if let Some(hash) = range.block_hash {
            let end = self.chain.block(range.to_block)?;
            if end.number != range.to_block || end.hash != hash {
                return Err(Error::Invalid("compact requested endpoint mismatch"));
            }
        }
        Ok(EventScanner {
            deployment: self.deployment(),
            fetch: Box::new(|range, cursor| self.get_events(range, cursor)),
            chain: &self.chain,
            range: range.clone(),
            active: range.clone(),
            restarts: 0,
            highest: None,
            recheck: false,
            replay: None,
            cursor: None,
            cursors: HashSet::new(),
            transactions: HashSet::new(),
            pending: None,
            buffered: 0,
            expected_height: None,
            previous_anchor: None,
            previous_edge: None,
            finished: false,
        })
    }

    /// The callback may commit only the supplied interval. Automatic requests
    /// can end below `to_block` or return no intervals at all.
    pub fn scan_events(
        &self,
        range: &EventRange,
        mut visit: impl FnMut(EventBatch) -> Result<()>,
    ) -> Result<()> {
        let mut scan = self.event_scanner(range)?;
        while !scan.finished() {
            if let Some(batch) = scan.next_page()? {
                visit(batch)?;
            }
        }
        Ok(())
    }
}

type FetchPage<'a> = dyn Fn(&EventRange, Option<&str>) -> Result<EventPage> + Send + Sync + 'a;

/// Keeps each exact request and its opaque cursor together. An unusable
/// continuation triggers a bounded restart from the first unprocessed height.
/// Any error returned to the caller terminates the scanner.
pub struct EventScanner<'a> {
    deployment: &'a ProtocolDeployment,
    fetch: Box<FetchPage<'a>>,
    chain: &'a dyn CanonicalChain,
    range: EventRange,
    active: EventRange,
    restarts: u8,
    highest: Option<CanonicalBlock>,
    recheck: bool,
    replay: Option<B256>,
    cursor: Option<String>,
    cursors: HashSet<String>,
    transactions: HashSet<B256>,
    pending: Option<EventBlock>,
    buffered: usize,
    expected_height: Option<u64>,
    previous_anchor: Option<CanonicalBlock>,
    previous_edge: Option<CanonicalBlock>,
    finished: bool,
}

impl EventScanner<'_> {
    pub fn deployment(&self) -> &ProtocolDeployment {
        self.deployment
    }

    pub fn range(&self) -> &EventRange {
        &self.range
    }

    pub fn finished(&self) -> bool {
        self.finished
    }

    fn restart(&mut self) -> Result<()> {
        let next = self
            .expected_height
            .or_else(|| self.pending.as_ref().map(|b| b.height))
            .ok_or(Error::Invalid("missing compact recovery height"))?;
        self.expected_height = Some(next);
        self.restarts += 1;
        self.recheck = self.highest.is_some();
        self.cursor = None;
        self.cursors.clear();
        // Preserve duplicate detection across delivered batches, but allow
        // the in-flight block to start again at fragment zero.
        if let Some(block) = self.pending.take() {
            for tx in block.transactions {
                self.transactions.remove(&tx.tx_hash);
            }
            self.replay = Some(block.hash);
            self.buffered = 0;
        }
        match self.range.direction {
            EventDirection::Forward => self.active.from_block = next,
            EventDirection::Backward => {
                self.active.to_block = next;
                self.active.block_hash = self.replay;
            }
        }
        Ok(())
    }

    /// Fetch at most one page, allowing callers to check cancellation even
    /// during a split block. None does not imply completion; check `finished`.
    pub fn next_page(&mut self) -> Result<Option<EventBatch>> {
        if self.finished {
            return Err(Error::Invalid("compact scan already ended"));
        }
        self.finished = true;
        if self.recheck {
            // -32102 also means a changed endpoint. Check both the chain
            // reader and the index before accepting another gap.
            let anchor = self
                .highest
                .as_ref()
                .ok_or(Error::Invalid("missing compact recovery anchor"))?;
            if self.chain.chain_id()? != self.deployment.chain_id()?
                || self.chain.block(anchor.number)? != *anchor
            {
                return Err(Error::Invalid("compact recovery anchor changed"));
            }
            (self.fetch)(
                &EventRange {
                    from_block: anchor.number,
                    to_block: anchor.number,
                    block_hash: Some(anchor.hash),
                    direction: self.range.direction,
                },
                None,
            )?;
            self.recheck = false;
            self.finished = false;
            return Ok(None);
        }
        let page = match (self.fetch)(&self.active, self.cursor.as_deref()) {
            Err(Error::Remote {
                code: -32102,
                ref data,
                ..
            }) if self.cursor.is_some()
                && self.restarts < MAX_CURSOR_RESTARTS
                && data.as_ref().is_none_or(|v| {
                    v.is_null() || v.get("reason").and_then(Value::as_str) == Some("CURSOR_INVALID")
                }) =>
            {
                self.restart()?;
                self.finished = false;
                return Ok(None);
            }
            other => other?,
        };
        if let Some(hash) = self.replay.take() {
            if page.blocks.first().map(|b| b.hash) != Some(hash) {
                return Err(Error::Invalid("compact replay lost unfinished block"));
            }
        }
        if let Some(token) = &page.next_cursor {
            if !self.cursors.insert(token.clone()) {
                return Err(Error::Invalid("compact cursor cycle"));
            }
        }
        let forward = self.range.direction == EventDirection::Forward;
        if let Some(start) = self
            .expected_height
            .or_else(|| self.pending.as_ref().map(|b| b.height))
        {
            let actual = page
                .covered
                .as_ref()
                .map(|c| if forward { c.from } else { c.through })
                .or_else(|| page.blocks.first().map(|b| b.height));
            if actual != Some(start) {
                return Err(Error::Invalid("discontinuous compact coverage"));
            }
        }
        if self.pending.is_some() && page.blocks.is_empty() {
            return Err(Error::Invalid("missing compact continuation"));
        }
        let mut blocks = Vec::new();
        for b in page.blocks {
            if b.transactions
                .iter()
                .any(|tx| !self.transactions.insert(tx.tx_hash))
            {
                return Err(Error::Invalid("repeated compact transaction"));
            }
            let mut full = if let Some(mut last) = self.pending.take() {
                check_next_part(&last, &b)?;
                last.part = b.part;
                last.transactions.extend(b.transactions);
                last
            } else {
                if b.part != 0 {
                    return Err(Error::Invalid("unexpected compact continuation"));
                }
                b
            };
            if full.complete() {
                full.part = 0;
                full.parts = 1;
                blocks.push(full);
                self.buffered = 0;
            } else {
                self.pending = Some(full);
            }
        }
        if self.pending.is_some() {
            self.buffered += page.encoded_bytes;
            if self.buffered > MAX_BUFFERED_BYTES {
                return Err(Error::Invalid("compact block exceeds assembly budget"));
            }
        }
        let batch = if let Some(covered) = page.covered {
            let (anchor, chain_id) = self.chain.compact_header(covered.through)?;
            if anchor.hash != covered.end_hash
                || anchor.number != covered.through
                || chain_id != self.deployment.chain_id()?
            {
                return Err(Error::Invalid("compact canonical endpoint mismatch"));
            }
            if let Some(previous) = &self.previous_anchor {
                if self.chain.block(previous.number)? != *previous {
                    return Err(Error::Invalid("compact anchor changed during scan"));
                }
            }
            if let Some(first) = blocks.first() {
                if let Some(previous) = &self.previous_edge {
                    check_neighbors(previous, &first.header())?;
                }
                check_neighbors(
                    &anchor,
                    &if forward {
                        blocks.last().unwrap().header()
                    } else {
                        first.header()
                    },
                )?;
            }
            if let Some(part) = &self.pending {
                check_neighbors(&anchor, &part.header())?;
            }
            if let Some(edge) = &self.previous_edge {
                check_neighbors(edge, &anchor)?;
            }
            if forward || self.highest.is_none() {
                self.highest = Some(anchor.clone());
            }
            self.previous_anchor = Some(anchor.clone());
            self.expected_height = if forward {
                Some(covered.through + 1)
            } else {
                covered.from.checked_sub(1)
            };
            self.previous_edge = Some(if forward {
                anchor.clone()
            } else {
                blocks
                    .last()
                    .map(EventBlock::header)
                    .unwrap_or_else(|| anchor.clone())
            });
            Some(EventBatch {
                from_block: covered.from,
                block: anchor,
                blocks,
            })
        } else {
            None
        };
        self.cursor = page.next_cursor;
        self.finished = self.cursor.is_none();
        Ok(batch)
    }
}
