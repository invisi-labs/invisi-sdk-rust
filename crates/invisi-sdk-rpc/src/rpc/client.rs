use super::*;
use crate::protocol::InvisiCore;
use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_sol_types::SolCall;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};

pub trait CanonicalChain: Send + Sync {
    /// Optional unpinned latest-state read; custom readers preserve legacy snapshots.
    fn latest_call(&self, _address: Address, _data: &[u8]) -> Option<Result<Vec<u8>>> {
        None
    }

    /// Optional bounded bulk header capability. None preserves the existing single-header path.
    fn blocks(&self, _numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        None
    }
    /// Optional live canonical headers for reorg fences; must not use indexed history.
    fn canonical_blocks(&self, _numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        None
    }
    /// Opt in to trusting compact log projections for discovery only. Headers
    /// must be deployment-bound, ordered and complete. None keeps receipt audits.
    fn compact_audit_headers(
        &self,
        _deployment: &ProtocolDeployment,
        _numbers: &[u64],
    ) -> Option<Result<Vec<CanonicalBlock>>> {
        None
    }

    /// Explicit trust in indexed discovery from this service. Independent readers
    /// default to full receipt discovery unless the caller requests a compact scan.
    fn trusts_compact_events(&self, _deployment: &ProtocolDeployment) -> bool {
        false
    }

    /// Grouping paths reveals their association. Only opt in for trusted compact discovery.
    fn batch_compact_memberships(&self, _deployment: &ProtocolDeployment) -> bool {
        false
    }

    /// Whether live block reads authenticate these exact deployment pins.
    fn validates_deployment_on_block_read(&self, _deployment: &ProtocolDeployment) -> bool {
        false
    }

    /// Optional ordered batch bound to the full canonical anchor before and after the reads.
    fn calls(
        &self,
        _address: Address,
        _inputs: &[Vec<u8>],
        _block: &CanonicalBlock,
    ) -> Option<Result<Vec<Vec<u8>>>> {
        None
    }
    fn block_by_tag(&self, _tag: FinalityTag) -> Result<Option<CanonicalBlock>> {
        Err(Error::FinalityUnsupported)
    }
    fn confirmation_receipt(&self, _hash: B256) -> Result<Option<CanonicalReceipt>> {
        Err(Error::FinalityUnsupported)
    }
    /// Read an indexed discovery endpoint and its network identity together.
    fn compact_header(&self, number: u64) -> Result<(CanonicalBlock, u64)> {
        Ok((self.block(number)?, self.chain_id()?))
    }
    fn chain_id(&self) -> Result<u64>;
    fn block(&self, number: u64) -> Result<CanonicalBlock>;
    fn code_at(&self, address: Address, block: Option<u64>) -> Result<Vec<u8>>;
    fn call(&self, address: Address, data: &[u8], block: u64) -> Result<Vec<u8>>;
}
pub struct EthereumChain<T: RpcTransport> {
    pub(crate) rpc: JsonRpc<T>,
}
impl<T: RpcTransport> EthereumChain<T> {
    pub fn new(transport: T) -> Self {
        Self {
            rpc: JsonRpc::new(transport),
        }
    }
}
impl<T: RpcTransport> EthereumChain<T> {
    /// Only explicitly unsupported batch transports may fall back to singles.
    fn compact_batch(&self, requests: &[(&str, Value)]) -> Result<Option<Vec<Value>>> {
        match self.rpc.batch(requests) {
            Err(Error::Remote {
                code: -32601 | -32602 | -32004,
                ..
            })
            | Err(Error::Http {
                status: 400 | 405 | 413 | 501,
                ..
            }) => Ok(None),
            other => other.map(Some),
        }
    }

    pub fn batched_compact_header(&self, number: u64) -> Result<(CanonicalBlock, u64)> {
        let Some(rows) = self.compact_batch(&[
            (
                "eth_getBlockByNumber",
                json!([format!("0x{number:x}"), false]),
            ),
            ("eth_chainId", json!([])),
        ])?
        else {
            return Ok((self.block(number)?, self.chain_id()?));
        };
        Ok((parse_numbered_block(&rows[0], number)?, quantity(&rows[1])?))
    }
}

pub(super) fn quantity(v: &Value) -> Result<u64> {
    let s = v
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .ok_or(Error::Invalid("Ethereum quantity required"))?;
    if s.is_empty()
        || s.len() > 1 && s.starts_with('0')
        || !s.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::Invalid("noncanonical Ethereum quantity"));
    }
    u64::from_str_radix(s, 16).map_err(|_| Error::Invalid("Ethereum quantity overflow"))
}
impl<T: RpcTransport> CanonicalChain for EthereumChain<T> {
    fn latest_call(&self, address: Address, data: &[u8]) -> Option<Result<Vec<u8>>> {
        Some((|| {
            Ok(bytes(
                &self.rpc.call(
                    "eth_call",
                    json!([{"to":address,"data":format!("0x{}",hex::encode(data))},"latest"]),
                )?,
                0,
                32 << 20,
            )?)
        })())
    }

    fn confirmation_receipt(&self, hash: B256) -> Result<Option<CanonicalReceipt>> {
        ChainReceipts::receipt(self, hash)
    }
    fn block_by_tag(&self, tag: FinalityTag) -> Result<Option<CanonicalBlock>> {
        let value = match self
            .rpc
            .call("eth_getBlockByNumber", json!([tag.as_str(), false]))
        {
            Ok(v) => v,
            Err(Error::Remote {
                code: -32601 | -32602,
                ..
            }) => return Err(Error::FinalityUnsupported),
            Err(e) => return Err(e),
        };
        if value.is_null() {
            return Ok(None);
        }
        let parse = || -> Result<CanonicalBlock> {
            Ok(CanonicalBlock {
                number: quantity(&value["number"])?,
                timestamp: quantity(&value["timestamp"])?,
                hash: hash(&value["hash"])?,
                parent_hash: hash(&value["parentHash"])?,
            })
        };
        parse().map(Some).map_err(|_| Error::FinalityInconsistent)
    }

    fn chain_id(&self) -> Result<u64> {
        quantity(&self.rpc.call("eth_chainId", json!([]))?)
    }
    fn block(&self, number: u64) -> Result<CanonicalBlock> {
        let value = self.rpc.call(
            "eth_getBlockByNumber",
            json!([format!("0x{number:x}"), false]),
        )?;
        parse_numbered_block(&value, number)
    }
    fn blocks(&self, numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        if numbers.len() <= 1 {
            return None;
        }
        let mut output = Vec::with_capacity(numbers.len());
        for chunk in numbers.chunks(20) {
            let requests = chunk
                .iter()
                .map(|number| {
                    (
                        "eth_getBlockByNumber",
                        json!([format!("0x{number:x}"), false]),
                    )
                })
                .collect::<Vec<_>>();
            let rows = match self.rpc.batch(&requests) {
                Ok(rows) => rows,
                Err(Error::Remote {
                    code: -32601 | -32602 | -32004,
                    ..
                })
                | Err(Error::Http {
                    status: 400 | 405 | 413 | 501,
                    ..
                }) => return None,
                Err(error) => return Some(Err(error)),
            };
            for (row, number) in rows.iter().zip(chunk) {
                match parse_numbered_block(row, *number) {
                    Ok(block) => output.push(block),
                    Err(error) => return Some(Err(error)),
                }
            }
        }
        Some(Ok(output))
    }
    fn canonical_blocks(&self, numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        self.blocks(numbers)
    }
    fn calls(
        &self,
        address: Address,
        inputs: &[Vec<u8>],
        block: &CanonicalBlock,
    ) -> Option<Result<Vec<Vec<u8>>>> {
        if inputs.len() <= 1 {
            return None;
        }
        if inputs.len() > 20 {
            return Some(Err(Error::Invalid("Ethereum call batch exceeds 20")));
        }
        // Pin every read to one height and reject the whole result if its branch changes.
        let check_anchor = || {
            if self.block(block.number)? != *block {
                return Err(Error::Invalid("Ethereum call batch anchor changed"));
            }
            Ok(())
        };
        if let Err(error) = check_anchor() {
            return Some(Err(error));
        }
        let tag = format!("0x{:x}", block.number);
        let requests = inputs
            .iter()
            .map(|input| {
                (
                    "eth_call",
                    json!([{"to":address,"data":format!("0x{}",hex::encode(input))},tag]),
                )
            })
            .collect::<Vec<_>>();
        match self.rpc.batch(&requests) {
            Err(Error::Http {
                status: 405 | 415 | 501,
                ..
            })
            | Err(Error::Remote {
                code: -32601 | -32004,
                ..
            }) => None,
            result => Some(result.and_then(|rows| {
                check_anchor()?;
                rows.iter()
                    .map(|row| Ok(bytes(row, 0, 32 << 20)?))
                    .collect()
            })),
        }
    }
    fn code_at(&self, address: Address, block: Option<u64>) -> Result<Vec<u8>> {
        bytes(
            &self.rpc.call(
                "eth_getCode",
                json!([
                    address,
                    block
                        .map(|n| format!("0x{n:x}"))
                        .unwrap_or_else(|| "latest".into())
                ]),
            )?,
            0,
            32 << 20,
        )
        .map_err(Error::from)
    }
    fn call(&self, address: Address, data: &[u8], block: u64) -> Result<Vec<u8>> {
        Ok(bytes(&self.rpc.call("eth_call",json!([{"to":address,"data":format!("0x{}",hex::encode(data))},format!("0x{block:x}")]))?,0,32<<20)?)
    }
}
fn parse_numbered_block(value: &Value, number: u64) -> Result<CanonicalBlock> {
    let block = CanonicalBlock {
        number: quantity(&value["number"])?,
        timestamp: quantity(&value["timestamp"])?,
        hash: hash(&value["hash"])?,
        parent_hash: hash(&value["parentHash"])?,
    };
    if block.number != number {
        return Err(Error::Invalid("incorrect canonical block number"));
    }
    Ok(block)
}

pub struct ProtocolRpcClient<T: RpcTransport, C: CanonicalChain> {
    pub(super) rpc: JsonRpc<T>,
    pub chain: C,
    deployment: ProtocolDeployment,
}
pub struct PublicHistoryDiscovery<'a, T: RpcTransport, C: CanonicalChain> {
    client: &'a ProtocolRpcClient<T, C>,
    transactions: Vec<B256>,
    block: CanonicalBlock,
    indexed_head: Option<CanonicalBlock>,
}

impl<T: RpcTransport, C: CanonicalChain> PublicHistoryDiscovery<'_, T, C> {
    pub fn transaction_hashes(&self) -> &[B256] {
        &self.transactions
    }

    pub fn memberships(
        self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
    ) -> Result<Vec<Membership>> {
        if self.block != *block {
            return Err(Error::Invalid("public history discovery block mismatch"));
        }
        self.client
            .public_memberships_at(inputs, block, self.indexed_head, false)
    }
}

impl<T: RpcTransport, C: CanonicalChain> ProtocolRpcClient<T, C> {
    pub fn new(transport: T, chain: C, deployment: ProtocolDeployment) -> Result<Self> {
        deployment.validate()?;
        Ok(Self {
            rpc: JsonRpc::new(transport),
            chain,
            deployment,
        })
    }
    pub fn deployment(&self) -> &ProtocolDeployment {
        &self.deployment
    }
    pub fn get_deployment(&self) -> Result<ProtocolDeployment> {
        let value = self.rpc.call("invisi_getDeployment", json!([]))?;
        self.versions(&value)?;
        let d = ProtocolDeployment::parse(&value["deployment"])?;
        if d != self.deployment {
            return Err(Error::Invalid("deployment pins mismatch"));
        }
        Ok(d)
    }
    fn versions(&self, v: &Value) -> Result<()> {
        if v["apiVersion"] != "v1" || v["protocolVersion"] != "1" {
            return Err(Error::Invalid("unsupported service version"));
        }
        Ok(())
    }
    fn check_chain_id(&self) -> Result<()> {
        if self.chain.chain_id()? != self.deployment.chain_id()? {
            return Err(Error::Invalid("provider chain mismatch"));
        }
        Ok(())
    }
    fn check_canonical_block(&self, block: &CanonicalBlock) -> Result<()> {
        if block.number > MAX_SAFE_INTEGER || self.chain.block(block.number)? != *block {
            return Err(Error::Invalid("canonical block mismatch"));
        }
        Ok(())
    }
    fn canonical(&self, block: &CanonicalBlock) -> Result<()> {
        self.check_chain_id()?;
        self.check_canonical_block(block)
    }
    fn observe_block(
        &self,
        observed: &mut BTreeMap<u64, CanonicalBlock>,
        block: &CanonicalBlock,
    ) -> Result<()> {
        match observed.entry(block.number) {
            Entry::Occupied(previous) if previous.get() != block => {
                Err(Error::Invalid("conflicting canonical block observations"))
            }
            Entry::Occupied(_) => Ok(()),
            Entry::Vacant(entry) => {
                self.check_canonical_block(block)?;
                entry.insert(block.clone());
                Ok(())
            }
        }
    }
    fn fence_observed(&self, observed: &BTreeMap<u64, CanonicalBlock>) -> Result<()> {
        self.check_chain_id()?;
        for block in observed.values() {
            self.check_canonical_block(block)?;
        }
        Ok(())
    }
    pub fn validate_deployment(&self) -> Result<()> {
        if self.chain.chain_id()? != self.deployment.chain_id()? {
            return Err(Error::Invalid("provider chain mismatch"));
        }
        for contract in [
            Some(&self.deployment.protocol),
            self.deployment.registry.as_ref(),
            self.deployment.broadcaster_registry.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if keccak256(self.chain.code_at(contract.address, None)?) != contract.runtime_code_hash
            {
                return Err(Error::Invalid("deployment runtime code mismatch"));
            }
        }
        Ok(())
    }
    pub fn get_status(&self) -> Result<ProtocolStatus> {
        let mut status = self.read_status_metadata(true)?;
        status.finality = status
            .finality
            .map(|claim| authenticate_claim(&self.chain, claim));
        if let Some(head) = &status.indexed_head {
            self.canonical(head)?;
        }
        Ok(status)
    }
    pub fn get_indexed_head(&self) -> Result<Option<CanonicalBlock>> {
        let head = self.read_status_metadata(false)?.indexed_head;
        if let Some(block) = &head {
            if !self
                .chain
                .validates_deployment_on_block_read(&self.deployment)
            {
                self.check_chain_id()?;
            }
            self.check_canonical_block(block)?;
        }
        Ok(head)
    }

    /// Authenticate the indexed prefix available to a compact scan. When the
    /// service is ahead, read only the requested local upper bound. This is a
    /// planning limit. Only getEvents establishes processed coverage.
    pub fn get_events_target(&self, through: u64) -> Result<Option<CanonicalBlock>> {
        Ok(self.event_heads(through, false)?.map(|(target, _)| target))
    }

    /// Return the discovery target and a separate authenticated rollback checkpoint.
    /// An unavailable finality tag does not prevent indexed discovery.
    pub fn get_event_heads(
        &self,
        through: u64,
    ) -> Result<Option<(CanonicalBlock, Option<CanonicalBlock>)>> {
        self.event_heads(through, true)
    }

    fn event_heads(
        &self,
        through: u64,
        authenticate_finality: bool,
    ) -> Result<Option<(CanonicalBlock, Option<CanonicalBlock>)>> {
        if through > MAX_SAFE_INTEGER || through < self.deployment.protocol.from_block {
            return Err(Error::Invalid("invalid compact target"));
        }
        let status = self.read_status_metadata(authenticate_finality)?;
        let Some(head) = status.indexed_head else {
            return Ok(None);
        };
        if head.hash == B256::ZERO {
            return Err(Error::Invalid("invalid compact index hash"));
        }
        let number = through.min(head.number);
        let (block, chain_id) = self.chain.compact_header(number)?;
        if chain_id != self.deployment.chain_id()? {
            return Err(Error::Invalid("chain deployment mismatch"));
        }
        if block.number != number
            || block.hash == B256::ZERO
            || (number == head.number && block != head)
        {
            return Err(Error::Invalid("compact indexed target mismatch"));
        }
        let checkpoint = status
            .finality
            .and_then(|f| f.finalized.block)
            .filter(|b| b.number >= self.deployment.protocol.from_block)
            // Compact discovery needs only a rollback checkpoint. Other callers
            // still authenticate all three tags through get_status().
            .filter(|candidate| {
                let Ok(Some(native)) = self.chain.block_by_tag(FinalityTag::Finalized) else {
                    return false;
                };
                if native.number < candidate.number
                    || (native.number == candidate.number && native != *candidate)
                {
                    return false;
                }
                if native.number != candidate.number
                    && self.chain.block(native.number).ok().as_ref() != Some(&native)
                {
                    return false;
                }
                if candidate.number == block.number {
                    candidate == &block
                } else {
                    self.chain.block(candidate.number).ok().as_ref() == Some(candidate)
                }
            })
            .map(|b| {
                if b.number > block.number {
                    block.clone()
                } else {
                    b
                }
            });
        if checkpoint
            .as_ref()
            .is_some_and(|b| b.number == block.number && b != &block)
        {
            return Err(Error::Invalid(
                "compact finality conflicts with indexed head",
            ));
        }
        Ok(Some((block, checkpoint)))
    }

    /// Select roots no later than either the index or the caller's observation.
    /// Authenticate root acceptance at the observation even if the index lags.
    /// Neither the proof nor the observed head establishes event coverage.
    pub fn get_event_memberships(
        &self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
    ) -> Result<Vec<Membership>> {
        if inputs.len() > 256 {
            return Err(Error::Invalid("membership batch exceeds 256"));
        }
        let batch = self.chain.batch_compact_memberships(&self.deployment);
        let head = if batch
            && !inputs.is_empty()
            && self
                .chain
                .validates_deployment_on_block_read(&self.deployment)
        {
            // public_memberships_at authenticates both the bounded index
            // and the observation immediately below. Each live header binds
            // the full deployment, including the chain ID. Avoid two latest
            // reads and a duplicate numbered header before that check.
            if block.number > MAX_SAFE_INTEGER || block.number < self.deployment.protocol.from_block
            {
                return Err(Error::Invalid("invalid compact target"));
            }
            let indexed = self
                .discovery_status(false)?
                .indexed_head
                .ok_or(Error::Invalid("compact membership anchor unavailable"))?;
            if indexed.hash == B256::ZERO || block.hash == B256::ZERO {
                return Err(Error::Invalid("invalid compact index hash"));
            }
            if indexed.number > block.number {
                block.clone()
            } else {
                indexed
            }
        } else {
            self.get_events_target(block.number)?
                .ok_or(Error::Invalid("compact membership anchor unavailable"))?
        };
        if head.number == block.number && head != *block {
            return Err(Error::Invalid("compact membership anchor mismatch"));
        }
        self.public_memberships_at(inputs, block, Some(head), batch)
    }

    fn read_status_metadata(&self, include_finality: bool) -> Result<ProtocolStatus> {
        self.check_chain_id()?;
        self.discovery_status(include_finality)
    }

    /// Scheduling metadata only. The compact reader independently checks
    /// the chain identity and all reversible anchors after the page arrives.
    pub fn discovery_status(&self, include_finality: bool) -> Result<ProtocolStatus> {
        let v = self.rpc.call("invisi_getStatus", json!([]))?;
        self.versions(&v)?;
        if ProtocolDeployment::parse(&v["deployment"])? != self.deployment {
            return Err(Error::Invalid("indexed deployment mismatch"));
        }
        if v.get("indexedHead").is_none() {
            return Err(Error::Invalid("indexed head required"));
        }
        let head = if v["indexedHead"].is_null() {
            None
        } else {
            Some(CanonicalBlock::parse(&v["indexedHead"])?)
        };
        if let Some(block) = &head {
            if block.number < self.deployment.protocol.from_block {
                return Err(Error::Invalid("index predates deployment"));
            }
        }
        let finality = v
            .get("finality")
            .map(ChainFinality::parse)
            .transpose()?
            .filter(|_| include_finality);
        Ok(ProtocolStatus {
            indexed_head: head,
            finality,
        })
    }
    fn read_at(&self, block: &CanonicalBlock) -> Result<()> {
        self.read_status_metadata(false)?;
        if block.number < self.deployment.protocol.from_block {
            return Err(Error::Invalid("query predates deployment"));
        }
        self.canonical(block)
    }
    pub fn contract_read<S: SolCall>(
        &self,
        address: Address,
        call: &S,
        block: &CanonicalBlock,
    ) -> Result<S::Return> {
        self.canonical(block)?;
        let bytes = self.chain.call(address, &call.abi_encode(), block.number)?;
        let result = S::abi_decode_returns_validate(&bytes)
            .map_err(|_| Error::Invalid("invalid ABI return"))?;
        self.canonical(block)?;
        Ok(result)
    }
    pub fn get_membership(
        &self,
        input: &MembershipInput,
        block: &CanonicalBlock,
    ) -> Result<Membership> {
        self.get_memberships(std::slice::from_ref(input), block)?
            .pop()
            .ok_or(Error::Invalid("missing membership"))
    }
    /// Authenticate up to 256 ordered paths with operation-scoped shared root evidence.
    /// No evidence survives this call; all canonical anchors are fenced before return.
    pub fn get_memberships(
        &self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
    ) -> Result<Vec<Membership>> {
        if inputs.len() > 256 {
            return Err(Error::Invalid("membership batch exceeds 256"));
        }
        self.get_public_history_memberships(inputs, block)
    }
    pub fn get_public_history_memberships(
        &self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
    ) -> Result<Vec<Membership>> {
        self.public_memberships_at(inputs, block, None, false)
    }

    fn public_memberships_at(
        &self,
        inputs: &[MembershipInput],
        block: &CanonicalBlock,
        indexed_head: Option<CanonicalBlock>,
        batch_paths: bool,
    ) -> Result<Vec<Membership>> {
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        let mut constraints = HashMap::<u64, (u32, Option<B256>)>::new();
        for input in inputs {
            let constraint = constraints
                .entry(input.tree_id)
                .or_insert((input.leaf_index, input.root));
            constraint.0 = constraint.0.max(input.leaf_index);
            if let Some(root) = input.root {
                if constraint.1.is_some_and(|r| r != root) {
                    return Err(Error::Invalid("conflicting membership roots"));
                }
                constraint.1 = Some(root);
            }
            if input.tree_id == 0
                || input.tree_id > MAX_SAFE_INTEGER
                || input.leaf_index >= 1 << TREE_DEPTH
            {
                return Err(Error::Invalid("invalid membership position"));
            }
            field(input.commitment)?;
            if let Some(root) = input.root {
                field(root)?;
            }
        }
        if block.number < self.deployment.protocol.from_block {
            return Err(Error::Invalid("membership predates deployment"));
        }
        let indexed_head = match indexed_head {
            Some(head) => Some(head),
            None => self.read_status_metadata(false)?.indexed_head,
        };
        let mut anchors = BTreeMap::new();
        if let Some(head) = &indexed_head {
            self.observe_block(&mut anchors, head)?;
        }
        self.observe_block(&mut anchors, block)?;
        let through = indexed_head
            .as_ref()
            .map_or(block.number, |h| h.number.min(block.number));
        let mut roots = HashMap::new();
        let mut proofs = Vec::with_capacity(inputs.len());
        let limit = if batch_paths {
            transport::MAX_BATCH_CALLS
        } else {
            1
        };
        for chunk in inputs.chunks(limit) {
            let mut calls = Vec::with_capacity(chunk.len());
            for input in chunk {
                let tree = input.tree_id;
                // Pin one root covering the highest leaf across *all* chunks.
                if let std::collections::hash_map::Entry::Vacant(entry) = roots.entry(tree) {
                    let (highest, required) = constraints[&tree];
                    entry.insert(self.membership_root(
                        tree,
                        highest,
                        required,
                        through,
                        block,
                        &mut anchors,
                    )?);
                }
                calls.push((
                    "invisi_getMembership",
                    json!([tree, input.leaf_index, roots[&tree].root]),
                ));
            }
            let rows = if calls.len() == 1 {
                let (method, params) = calls.pop().unwrap();
                vec![self.rpc.call(method, params)?]
            } else {
                self.rpc.batch(&calls)?
            };
            for (input, row) in chunk.iter().zip(rows) {
                proofs.push(Self::verify_membership(
                    input,
                    block,
                    &roots[&input.tree_id],
                    &row,
                )?);
            }
        }
        if batch_paths
            && self
                .chain
                .validates_deployment_on_block_read(&self.deployment)
        {
            // Always re-read every anchor after verifying all paths. Never
            // substitute stored headers for this live canonical fence.
            let numbers = anchors.keys().copied().collect::<Vec<_>>();
            if let Some(result) = self.chain.canonical_blocks(&numbers) {
                if result?.iter().ne(anchors.values()) {
                    return Err(Error::Invalid("canonical block mismatch"));
                }
            } else {
                for b in anchors.values() {
                    self.check_canonical_block(b)?;
                }
            }
        } else {
            self.fence_observed(&anchors)?;
        }
        Ok(proofs)
    }

    fn membership_root(
        &self,
        tree: u64,
        highest_leaf: u32,
        required: Option<B256>,
        through: u64,
        block: &CanonicalBlock,
        anchors: &mut BTreeMap<u64, CanonicalBlock>,
    ) -> Result<RootAnchor> {
        let roots = self.rpc.call("invisi_getRoots", json!([tree]))?;
        let mut roots = roots
            .as_array()
            .ok_or(Error::Invalid("root list required"))?
            .iter()
            .map(RootAnchor::parse)
            .collect::<Result<Vec<_>>>()?;
        roots.sort_by_key(|r| std::cmp::Reverse((r.block.number, r.leaf_count)));
        let mut checked = BTreeSet::new();
        for root in roots {
            if root.tree_id != tree || root.leaf_count > 1 << TREE_DEPTH {
                return Err(Error::Invalid("invalid root metadata"));
            }
            if root.block.number > through
                || root.block.number < self.deployment.protocol.from_block
                || root.leaf_count <= highest_leaf
                || required.is_some_and(|r| r != root.root)
            {
                continue;
            }
            self.observe_block(anchors, &root.block)?;
            if !checked.insert(root.root) {
                continue;
            }
            let bytes = self.chain.call(
                self.deployment.protocol.address,
                &InvisiCore::rootHistoryCall {
                    _0: U256::from(tree),
                    _1: root.root,
                }
                .abi_encode(),
                block.number,
            )?;
            if bytes.len() != 32 {
                return Err(Error::Invalid("invalid canonical root response"));
            }
            if InvisiCore::rootHistoryCall::abi_decode_returns_validate(&bytes)
                .map_err(|_| Error::Invalid("invalid ABI return"))?
            {
                return Ok(root);
            }
        }
        Err(Error::Invalid("no chain-known indexed root"))
    }

    fn verify_membership(
        input: &MembershipInput,
        block: &CanonicalBlock,
        root: &RootAnchor,
        v: &Value,
    ) -> Result<Membership> {
        if RootAnchor::parse(&v["anchor"])? != *root
            || uint(&v["leafIndex"], 32)? != input.leaf_index as u64
            || hash(&v["commitment"])? != input.commitment
        {
            return Err(Error::Invalid("membership binding mismatch"));
        }
        let path = v["siblings"]
            .as_array()
            .ok_or(Error::Invalid("membership siblings required"))?
            .iter()
            .map(|value| hash(value).map_err(Error::from))
            .collect::<Result<Vec<_>>>()?;
        if path.len() != TREE_DEPTH {
            return Err(Error::Invalid("invalid Merkle depth"));
        }
        let mut current = crate::field::bytes_to_field(input.commitment.as_slice());
        for (level, sibling) in path.iter().enumerate() {
            field(*sibling)?;
            let sibling = crate::field::bytes_to_field(sibling.as_slice());
            current = if input.leaf_index >> level & 1 == 0 {
                crate::poseidon::hash(&[current, sibling])
            } else {
                crate::poseidon::hash(&[sibling, current])
            };
        }
        if crate::field::field_to_bytes_be(current).as_slice() != root.root.as_slice() {
            return Err(Error::Invalid("invalid Merkle path"));
        }
        Ok(Membership {
            tree_id: input.tree_id,
            leaf_index: input.leaf_index,
            leaf: input.commitment,
            root: root.root,
            path,
            block: block.clone(),
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct RootAnchor {
    tree_id: u64,
    root: B256,
    leaf_count: u32,
    block: CanonicalBlock,
}
impl RootAnchor {
    fn parse(v: &Value) -> Result<Self> {
        let root = hash(&v["root"])?;
        field(root)?;
        Ok(Self {
            tree_id: uint(&v["treeId"], 64)?,
            root,
            leaf_count: uint(&v["leafCount"], 32)? as u32,
            block: CanonicalBlock::parse(&v["block"])?,
        })
    }
}
impl<T: RpcTransport, C: CanonicalChain> ProtocolRpcClient<T, C> {
    fn validate_update_range(&self, from: u64, to: u64) -> Result<()> {
        if from < self.deployment.protocol.from_block
            || to < from
            || to - from >= MAX_UPDATE_BLOCKS
            || to > MAX_SAFE_INTEGER
        {
            return Err(Error::Invalid(
                "updates require at most 10000 deployment blocks",
            ));
        }
        Ok(())
    }
    fn update_page(&self, from: u64, to: u64, method: &str) -> Result<(CanonicalBlock, Value)> {
        self.validate_update_range(from, to)?;
        let status = self.read_status_metadata(false)?;
        let block = self.update_block(to, &status)?;
        let result = self.updates_at(from, &block, method)?;
        self.canonical(&block)?;
        Ok((block, result))
    }
    fn update_block(&self, to: u64, status: &ProtocolStatus) -> Result<CanonicalBlock> {
        let head = status
            .indexed_head
            .as_ref()
            .ok_or(Error::Invalid("index has no head"))?;
        if head.number < to {
            return Err(Error::Invalid("index is behind requested range"));
        }
        let block = self.chain.block(to)?;
        if block.number != to {
            return Err(Error::Invalid("incorrect update anchor number"));
        }
        if head.number == block.number && *head != block {
            return Err(Error::Invalid(
                "indexed head disagrees with requested canonical block",
            ));
        }
        Ok(block)
    }
    fn updates_at(&self, from: u64, block: &CanonicalBlock, method: &str) -> Result<Value> {
        let params = vec![json!({"fromBlock":from,"toBlock":block.number,"blockHash":block.hash})];
        let v = self.rpc.call(method, Value::Array(params))?;
        if method != "invisi_getCreditTransitions" {
            if hash(&v["blockHash"])? != block.hash {
                return Err(Error::Invalid("update anchor mismatch"));
            }
        }
        Ok(v)
    }
    fn leaf_rows<A: Clone + PartialEq>(
        &self,
        rows: &[Value],
        from: u64,
        to: u64,
        parse: fn(&Value) -> invisi_sdk_protocol::Result<A>,
        mut check: impl FnMut(&CanonicalBlock) -> Result<()>,
    ) -> Result<Vec<A>> {
        let mut positions = HashMap::new();
        let mut commitments = HashMap::new();
        let mut out = Vec::new();
        for row in rows {
            let leaf = LeafMetadata::parse(row)?;
            if leaf.block.number < from || leaf.block.number > to {
                return Err(Error::Invalid("output outside requested range"));
            }
            check(&leaf.block)?;
            let position = (leaf.tree_id, leaf.leaf_index);
            let fingerprint = parse(row)?;
            if positions.get(&position).is_some_and(|s| s != &fingerprint)
                || commitments
                    .get(&leaf.commitment)
                    .is_some_and(|s| s != &fingerprint)
            {
                return Err(Error::Invalid("conflicting indexed output"));
            }
            if !positions.contains_key(&position) {
                out.push(fingerprint.clone());
            }
            positions.insert(position, fingerprint.clone());
            commitments.insert(leaf.commitment, fingerprint);
        }
        Ok(out)
    }
    fn transitions(
        &self,
        rows: &[Value],
        from: u64,
        to: u64,
        mut check: impl FnMut(&CanonicalBlock) -> Result<()>,
    ) -> Result<Vec<CreditTransition>> {
        let mut seen = HashMap::new();
        let mut out = Vec::new();
        for row in rows {
            let item = CreditTransition::parse(row)?;
            if item.block.number < from || item.block.number > to {
                return Err(Error::Invalid("transition outside requested range"));
            }
            check(&item.block)?;
            let key = (item.block.number, item.log_index);
            if let Some(previous) = seen.get(&key) {
                if previous != &item {
                    return Err(Error::Invalid("conflicting Credit transition"));
                }
            } else {
                out.push(item.clone());
                seen.insert(key, item);
            }
        }
        Ok(out)
    }
    /// Discover both public histories against one call-local authenticated status.
    /// Every response and row still receives the normal canonical/binding checks;
    /// status is never shared across operations or used as a mutable-state cache.
    pub fn get_history_updates(
        &self,
        from: u64,
        to: u64,
    ) -> Result<(UpdatePage<NoteOutput>, UpdatePage<CreditTransition>)> {
        self.validate_update_range(from, to)?;
        let status = self.read_status_metadata(false)?;
        self.history_updates_at(from, to, &status)
    }

    pub fn discover_public_history(
        &self,
        from: u64,
        to: u64,
    ) -> Result<PublicHistoryDiscovery<'_, T, C>> {
        self.validate_update_range(from, to)?;
        let status = self.read_status_metadata(false)?;
        let (notes, credits) = self.history_updates_at(from, to, &status)?;
        let transactions = notes
            .items
            .into_iter()
            .map(|v| v.leaf.transaction_hash)
            .chain(credits.items.into_iter().map(|v| v.transaction_hash))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let indexed_head = if self
            .chain
            .validates_deployment_on_block_read(&self.deployment)
        {
            status.indexed_head
        } else {
            None
        };
        Ok(PublicHistoryDiscovery {
            client: self,
            transactions,
            block: notes.block,
            indexed_head,
        })
    }

    fn history_updates_at(
        &self,
        from: u64,
        to: u64,
        status: &ProtocolStatus,
    ) -> Result<(UpdatePage<NoteOutput>, UpdatePage<CreditTransition>)> {
        let block = self.update_block(to, status)?;
        let mut observed = BTreeMap::from([(to, block.clone())]);
        let notes = self.updates_at(from, &block, "invisi_getNoteUpdates")?;
        let credits = self.updates_at(from, &block, "invisi_getCreditTransitions")?;
        let note_rows = list_or_null(
            notes
                .get("notes")
                .ok_or(Error::Invalid("Note list required"))?,
        )?;
        let note_items = self.leaf_rows(note_rows, from, to, NoteOutput::parse, |anchor| {
            self.observe_block(&mut observed, anchor)
        })?;
        let credit_items = self.transitions(list_or_null(&credits)?, from, to, |anchor| {
            self.observe_block(&mut observed, anchor)
        })?;
        self.fence_observed(&observed)?;
        Ok((
            UpdatePage {
                block: block.clone(),
                items: note_items,
            },
            UpdatePage {
                block,
                items: credit_items,
            },
        ))
    }
    pub fn get_note_updates(&self, from: u64, to: u64) -> Result<UpdatePage<NoteOutput>> {
        let (block, v) = self.update_page(from, to, "invisi_getNoteUpdates")?;
        let rows = list_or_null(v.get("notes").ok_or(Error::Invalid("Note list required"))?)?;
        let items = self.leaf_rows(rows, from, to, NoteOutput::parse, |block| {
            self.canonical(block)
        })?;
        self.canonical(&block)?;
        Ok(UpdatePage { block, items })
    }
    pub fn get_credit_transitions(
        &self,
        from: u64,
        to: u64,
    ) -> Result<UpdatePage<CreditTransition>> {
        let (block, v) = self.update_page(from, to, "invisi_getCreditTransitions")?;
        let rows = list_or_null(&v)?;
        let items = self.transitions(rows, from, to, |block| self.canonical(block))?;
        self.canonical(&block)?;
        Ok(UpdatePage { block, items })
    }
    pub fn get_note(
        &self,
        commitment: B256,
        block: &CanonicalBlock,
    ) -> Result<Option<IndexedLookup<NoteOutput>>> {
        self.lookup(commitment, block, false, NoteOutput::parse)
    }
    pub fn get_credit_state(
        &self,
        commitment: B256,
        block: &CanonicalBlock,
    ) -> Result<Option<IndexedLookup<IndexedCreditState>>> {
        self.lookup(commitment, block, true, IndexedCreditState::parse)
    }
    fn lookup<A>(
        &self,
        commitment: B256,
        block: &CanonicalBlock,
        credit: bool,
        parse: fn(&Value) -> invisi_sdk_protocol::Result<A>,
    ) -> Result<Option<IndexedLookup<A>>> {
        if commitment == B256::ZERO {
            return Err(Error::Invalid("nonzero commitment required"));
        }
        field(commitment)?;
        self.read_at(block)?;
        let v = self.rpc.call(
            if credit {
                "invisi_getCreditState"
            } else {
                "invisi_getNote"
            },
            json!([commitment, block.number]),
        )?;
        if v.is_null() {
            return Ok(None);
        }
        let raw = &v[if credit { "state" } else { "output" }];
        let leaf = LeafMetadata::parse(raw)?;
        if leaf.commitment != commitment
            || leaf.block.number < self.deployment.protocol.from_block
            || leaf.block.number > block.number
        {
            return Err(Error::Invalid("lookup binding mismatch"));
        }
        self.canonical(&leaf.block)?;
        let anchor = RootAnchor::parse(&v["membership"]["anchor"])?;
        self.canonical(&anchor.block)?;
        if anchor.block.number > block.number
            || anchor.tree_id != leaf.tree_id
            || anchor.leaf_count <= leaf.leaf_index
            || anchor.leaf_count > 1 << TREE_DEPTH
        {
            return Err(Error::Invalid("lookup anchor mismatch"));
        }
        let membership = self.get_membership(
            &MembershipInput {
                tree_id: leaf.tree_id,
                leaf_index: leaf.leaf_index,
                commitment,
                root: Some(anchor.root),
            },
            block,
        )?;
        let proof = &v["membership"];
        if uint(&proof["leafIndex"], 32)? != leaf.leaf_index as u64
            || hash(&proof["commitment"])? != commitment
        {
            return Err(Error::Invalid("lookup proof binding mismatch"));
        }
        let path = proof["siblings"]
            .as_array()
            .ok_or(Error::Invalid("lookup path required"))?
            .iter()
            .map(|value| hash(value).map_err(Error::from))
            .collect::<Result<Vec<_>>>()?;
        if path != membership.path {
            return Err(Error::Invalid("lookup membership mismatch"));
        }
        self.canonical(block)?;
        Ok(Some(IndexedLookup {
            output: parse(raw)?,
            membership,
        }))
    }
    pub fn get_credit_status(
        &self,
        owner: Address,
        token: Address,
        grant_id: u128,
        block: &CanonicalBlock,
    ) -> Result<CreditStatus> {
        if owner == Address::ZERO || grant_id == 0 {
            return Err(Error::Invalid("invalid Credit scope or grant ID"));
        }
        self.read_at(block)?;
        let v = self.rpc.call(
            "invisi_getCreditStatus",
            json!([owner, token, grant_id.to_string(), block.number]),
        )?;
        if CanonicalBlock::parse(&v["block"])? != *block {
            return Err(Error::Invalid("Credit status block mismatch"));
        }
        let status = v["status"]
            .as_u64()
            .ok_or(Error::Invalid("numeric Credit status required"))?;
        if status > 2 {
            return Err(Error::Invalid("invalid Credit status"));
        }
        self.canonical(block)?;
        Ok(CreditStatus {
            block: block.clone(),
            status: status as u8,
        })
    }
    fn consumption(&self, nullifier: B256, block: &CanonicalBlock, credit: bool) -> Result<bool> {
        if nullifier == B256::ZERO {
            return Err(Error::Invalid("nonzero nullifier required"));
        }
        field(nullifier)?;
        self.read_at(block)?;
        let value = self
            .rpc
            .call(
                if credit {
                    "invisi_isCreditConsumed"
                } else {
                    "invisi_isNoteSpent"
                },
                json!([nullifier, block.number]),
            )?
            .as_bool()
            .ok_or(Error::Invalid("boolean consumption observation required"))?;
        self.canonical(block)?;
        Ok(value)
    }
    pub fn is_note_spent(&self, nullifier: B256, block: &CanonicalBlock) -> Result<bool> {
        self.consumption(nullifier, block, false)
    }
    pub fn is_credit_consumed(&self, nullifier: B256, block: &CanonicalBlock) -> Result<bool> {
        self.consumption(nullifier, block, true)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedLookup<A> {
    pub output: A,
    pub membership: Membership,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditStatus {
    pub block: CanonicalBlock,
    pub status: u8,
}
impl<T: RpcTransport, C: CanonicalChain> ProtocolRpcClient<T, C> {
    pub fn get_transaction_note_updates(
        &self,
        transaction: B256,
    ) -> Result<Availability<Vec<NoteOutput>>> {
        self.transaction_updates(transaction, false, |this, v, block| {
            this.leaf_rows(
                v["notes"]
                    .as_array()
                    .ok_or(Error::Invalid("Note array required"))?,
                block.number,
                block.number,
                NoteOutput::parse,
                |block| this.canonical(block),
            )
        })
    }
    pub fn get_transaction_credit_updates(
        &self,
        transaction: B256,
    ) -> Result<Availability<CreditTransactionUpdates>> {
        self.transaction_updates(transaction, true, |this, v, block| {
            Ok(CreditTransactionUpdates {
                states: this.leaf_rows(
                    v["states"]
                        .as_array()
                        .ok_or(Error::Invalid("Credit state array required"))?,
                    block.number,
                    block.number,
                    IndexedCreditState::parse,
                    |block| this.canonical(block),
                )?,
                transitions: this.transitions(
                    v["transitions"]
                        .as_array()
                        .ok_or(Error::Invalid("Credit transition array required"))?,
                    block.number,
                    block.number,
                    |block| this.canonical(block),
                )?,
            })
        })
    }
    fn transaction_updates<A>(
        &self,
        transaction: B256,
        credit: bool,
        parse: impl FnOnce(&Self, &Value, &CanonicalBlock) -> Result<A>,
    ) -> Result<Availability<A>> {
        if transaction == B256::ZERO {
            return Err(Error::Invalid("nonzero transaction hash required"));
        }
        self.read_status_metadata(false)?;
        let v = self.rpc.call(
            if credit {
                "invisi_getTransactionCreditUpdates"
            } else {
                "invisi_getTransactionNoteUpdates"
            },
            json!([transaction]),
        )?;
        if hash(&v["transactionHash"])? != transaction || v.get("indexedHead").is_none() {
            return Err(Error::Invalid("transaction identity mismatch"));
        }
        if v.get("indexedHead").is_none() {
            return Err(Error::Invalid("indexed head required"));
        }
        let head = if v["indexedHead"].is_null() {
            None
        } else {
            Some(CanonicalBlock::parse(&v["indexedHead"])?)
        };
        let fields: &[&str] = if credit {
            &["states", "transitions"]
        } else {
            &["notes"]
        };
        match v["status"].as_str() {
            Some("not_found") => {
                if ["blockNumber", "blockHash", "receiptStatus"]
                    .iter()
                    .any(|name| v.get(*name).is_some())
                    || fields.iter().any(|name| v.get(*name) != Some(&Value::Null))
                {
                    return Err(Error::Invalid("invalid not_found transaction"));
                }
                Ok(Availability::NotFound { indexed_head: head })
            }
            Some("pending_index") | Some("indexed") => {
                let number = uint(&v["blockNumber"], 64)?;
                let start = [
                    Some(&self.deployment.protocol),
                    self.deployment.registry.as_ref(),
                    self.deployment.broadcaster_registry.as_ref(),
                ]
                .into_iter()
                .flatten()
                .map(|d| d.from_block)
                .min()
                .unwrap();
                if number < start || number > MAX_SAFE_INTEGER {
                    return Err(Error::Invalid("transaction outside deployment history"));
                }
                let block = self.chain.block(number)?;
                if block.number != number {
                    return Err(Error::Invalid("incorrect transaction block number"));
                }
                if hash(&v["blockHash"])? != block.hash {
                    return Err(Error::Invalid("transaction block mismatch"));
                }
                let receipt_status = uint(&v["receiptStatus"], 1)? == 1;
                if v["status"] == "pending_index" {
                    if fields.iter().any(|name| v.get(*name) != Some(&Value::Null)) {
                        return Err(Error::Invalid(
                            "pending transaction must not contain updates",
                        ));
                    }
                    return Ok(Availability::PendingIndex {
                        indexed_head: head,
                        block,
                        receipt_status,
                    });
                }
                let head =
                    head.ok_or(Error::Invalid("indexed transaction requires indexed head"))?;
                self.canonical(&head)?;
                if head.number < number {
                    return Err(Error::Invalid("transaction exceeds indexed head"));
                }
                for field in fields {
                    let rows = v[*field]
                        .as_array()
                        .ok_or(Error::Invalid("indexed transaction requires arrays"))?;
                    if !receipt_status && !rows.is_empty() {
                        return Err(Error::Invalid("reverted transaction contains outputs"));
                    }
                    for row in rows {
                        if hash(&row["transactionHash"])? != transaction {
                            return Err(Error::Invalid("different transaction in indexed outputs"));
                        }
                    }
                }
                let items = parse(self, &v, &block)?;
                self.canonical(&block)?;
                Ok(Availability::Indexed {
                    indexed_head: head,
                    block,
                    receipt_status,
                    items,
                })
            }
            _ => Err(Error::Invalid("invalid transaction availability status")),
        }
    }
    pub fn get_receiving_address(
        &self,
        owner: Address,
    ) -> Result<Option<RegisteredReceivingAddress>> {
        if owner == Address::ZERO {
            return Err(Error::Invalid("nonzero owner required"));
        }
        let registry = self
            .deployment
            .registry
            .as_ref()
            .ok_or(Error::Invalid("deployment has no receiving registry"))?;
        let v = self
            .rpc
            .call("invisi_getReceivingAddress", json!([owner]))?;
        if v.is_null() {
            return Ok(None);
        }
        if address(&v["ownerAddress"])? != owner {
            return Err(Error::Invalid("receiving identity mismatch"));
        }
        let viewing_public_key = bytes(&v["viewingPublicKey"], 33, 33)?;
        k256::PublicKey::from_sec1_bytes(&viewing_public_key)
            .map_err(|_| Error::Invalid("invalid viewing public key"))?;
        let clue_key = bytes(&v["clueKey"], 32, 32)?;
        decaf377_fmd::ClueKey(
            clue_key
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid("invalid clue key"))?,
        )
        .expand()
        .map_err(|_| Error::Invalid("invalid clue key"))?;
        let receiving_address = crate::address::ReceivingAddress::from_keys(
            U256::from_be_slice(owner.as_slice()),
            crate::address::ReceivingKeys {
                viewing_public_key: viewing_public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Invalid("invalid viewing key"))?,
                clue_key: clue_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Invalid("invalid clue key"))?,
            },
        )
        .and_then(|value| value.encode())
        .map_err(|_| Error::Invalid("invalid receiving keys"))?;
        let block = CanonicalBlock::parse(&v["block"])?;
        if block.number < registry.from_block {
            return Err(Error::Invalid("receiving registration predates deployment"));
        }
        self.canonical(&block)?;
        Ok(Some(RegisteredReceivingAddress {
            receiving_address,
            owner,
            viewing_public_key,
            clue_key,
            nonce: uint(&v["nonce"], 64)?,
            block,
        }))
    }
    pub fn get_broadcasters(&self, query: &BroadcasterQuery) -> Result<BroadcasterPage> {
        self.broadcaster_page(query, true)
    }
    /// Display-only registry hints. The payer must revalidate the binding
    /// against the live registry before accepting a signed quote.
    pub fn preview_broadcasters(&self, query: &BroadcasterQuery) -> Result<BroadcasterPage> {
        if !self.chain.trusts_compact_events(&self.deployment) {
            return Err(Error::Invalid(
                "trusted provider required for registry hints",
            ));
        }
        self.broadcaster_page(query, false)
    }
    fn broadcaster_page(&self, query: &BroadcasterQuery, verify: bool) -> Result<BroadcasterPage> {
        let registry = self
            .deployment
            .broadcaster_registry
            .as_ref()
            .ok_or(Error::Invalid("deployment has no broadcaster registry"))?;
        if query.limit == 0
            || query.limit > 100
            || query.after.is_some_and(|a| a == Address::ZERO)
            || query.after.is_some() && query.block.is_none()
        {
            return Err(Error::Invalid("invalid broadcaster query"));
        }
        if let Some(block) = &query.block {
            if block.number < registry.from_block {
                return Err(Error::Invalid("broadcaster anchor predates deployment"));
            }
            if verify {
                self.canonical(block)?;
            }
        }
        let mut params = json!({"limit":query.limit});
        if let Some(enabled) = query.enabled {
            params["enabled"] = json!(enabled);
        }
        if let Some(after) = query.after {
            params["after"] = json!(after);
        }
        if let Some(block) = &query.block {
            params["block"] = json!(block);
        }
        let v = self.rpc.call("invisi_getBroadcasters", json!([params]))?;
        let page_block = CanonicalBlock::parse(&v["block"])?;
        if page_block.number < registry.from_block
            || query.block.as_ref().is_some_and(|b| b != &page_block)
        {
            return Err(Error::Invalid("broadcaster page anchor mismatch"));
        }
        if verify {
            self.canonical(&page_block)?;
        }
        let rows = v["broadcasters"]
            .as_array()
            .ok_or(Error::Invalid("broadcaster list required"))?;
        if rows.len() > query.limit {
            return Err(Error::Invalid("broadcaster page exceeds limit"));
        }
        let mut previous = query.after.unwrap_or(Address::ZERO);
        let mut broadcasters = Vec::new();
        for row in rows {
            let operator = address(&row["operator"])?;
            let quote_signer = address(&row["quoteSigner"])?;
            let fee_recipient = address(&row["feeRecipient"])?;
            let enabled = row["enabled"]
                .as_bool()
                .ok_or(Error::Invalid("broadcaster enabled flag required"))?;
            if operator <= previous
                || quote_signer == Address::ZERO
                || fee_recipient == Address::ZERO
                || query.enabled.is_some_and(|filter| filter != enabled)
            {
                return Err(Error::Invalid("invalid broadcaster registration"));
            }
            let endpoint = row["endpoint"]
                .as_str()
                .ok_or(Error::Invalid("endpoint required"))?;
            let metadata_uri = row["metadataURI"]
                .as_str()
                .ok_or(Error::Invalid("metadataURI required"))?;
            for text in [endpoint, metadata_uri] {
                if text.len() > 2048 || !text.bytes().all(|b| (32..=126).contains(&b)) {
                    return Err(Error::Invalid("invalid broadcaster URI"));
                }
            }
            // Discovery preserves contract-valid declarations; contact validates the selected URL.
            if !endpoint.starts_with("https://") || endpoint.len() <= 8 {
                return Err(Error::Invalid("invalid broadcaster endpoint declaration"));
            }
            let block = CanonicalBlock::parse(&row["block"])?;
            if block.number < registry.from_block || block.number > page_block.number {
                return Err(Error::Invalid("broadcaster registration anchor mismatch"));
            }
            if verify {
                self.canonical(&block)?;
            }
            broadcasters.push(RegisteredBroadcaster {
                operator,
                endpoint: endpoint.into(),
                metadata_uri: metadata_uri.into(),
                quote_signer,
                fee_recipient,
                enabled,
                block,
            });
            previous = operator;
        }
        let next = match v.get("next") {
            None => None,
            Some(value) => {
                let next = address(value)?;
                if next != previous || next == Address::ZERO || broadcasters.len() != query.limit {
                    return Err(Error::Invalid("invalid broadcaster cursor"));
                }
                Some(next)
            }
        };
        if verify {
            self.canonical(&page_block)?;
        }
        Ok(BroadcasterPage {
            block: page_block,
            broadcasters,
            next,
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredReceivingAddress {
    pub receiving_address: String,
    pub owner: Address,
    pub viewing_public_key: Vec<u8>,
    pub clue_key: Vec<u8>,
    pub nonce: u64,
    pub block: CanonicalBlock,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredBroadcaster {
    pub operator: Address,
    pub endpoint: String,
    pub metadata_uri: String,
    pub quote_signer: Address,
    pub fee_recipient: Address,
    pub enabled: bool,
    pub block: CanonicalBlock,
}
#[derive(Clone, Debug)]
pub struct BroadcasterQuery {
    pub enabled: Option<bool>,
    pub after: Option<Address>,
    pub limit: usize,
    pub block: Option<CanonicalBlock>,
}
impl Default for BroadcasterQuery {
    fn default() -> Self {
        Self {
            enabled: None,
            after: None,
            limit: 100,
            block: None,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcasterPage {
    pub block: CanonicalBlock,
    pub broadcasters: Vec<RegisteredBroadcaster>,
    pub next: Option<Address>,
}

/// Canonical receipt access is separate from indexed service metadata.
pub trait ChainReceipts: CanonicalChain {
    fn receipt(&self, transaction: B256) -> Result<Option<CanonicalReceipt>>;
}

impl<T: RpcTransport> ChainReceipts for EthereumChain<T> {
    fn receipt(&self, transaction: B256) -> Result<Option<CanonicalReceipt>> {
        if transaction == B256::ZERO {
            return Err(Error::Invalid("nonzero transaction hash required"));
        }
        let value = self
            .rpc
            .call("eth_getTransactionReceipt", json!([transaction]))?;
        if value.is_null() {
            return Ok(None);
        }
        if hash(&value["transactionHash"])? != transaction {
            return Err(Error::Invalid("receipt transaction mismatch"));
        }
        let block_number = quantity(&value["blockNumber"])?;
        let block_hash = hash(&value["blockHash"])?;
        let block = self.block(block_number)?;
        if block.hash != block_hash {
            return Err(Error::Invalid("receipt block is not canonical"));
        }
        let status = quantity(&value["status"])?;
        if status > 1 {
            return Err(Error::Invalid("invalid receipt status"));
        }
        let rows = value["logs"]
            .as_array()
            .ok_or(Error::Invalid("receipt logs required"))?;
        let mut logs = Vec::with_capacity(rows.len());
        let mut previous = None;
        for row in rows {
            if row
                .get("removed")
                .is_some_and(|v| v.as_bool() != Some(false))
                || hash(&row["transactionHash"])? != transaction
                || hash(&row["blockHash"])? != block_hash
                || quantity(&row["blockNumber"])? != block_number
            {
                return Err(Error::Invalid("receipt log binding mismatch"));
            }
            let log_index = u32::try_from(quantity(&row["logIndex"])?)
                .map_err(|_| Error::Invalid("log index overflow"))?;
            if previous.is_some_and(|last| last >= log_index) {
                return Err(Error::Invalid("receipt logs out of order"));
            }
            let topics = row["topics"]
                .as_array()
                .ok_or(Error::Invalid("log topics required"))?;
            if topics.len() > 4 {
                return Err(Error::Invalid("too many EVM log topics"));
            }
            logs.push(CanonicalLog {
                address: address(&row["address"])?,
                topics: topics
                    .iter()
                    .map(|value| hash(value).map_err(Error::from))
                    .collect::<Result<_>>()?,
                data: bytes(&row["data"], 0, 32 << 20)?,
                log_index,
            });
            previous = Some(log_index);
        }
        if self.block(block_number)? != block {
            return Err(Error::Invalid("canonical receipt changed during read"));
        }
        Ok(Some(CanonicalReceipt {
            transaction_hash: transaction,
            block,
            success: status == 1,
            logs,
        }))
    }
}

pub trait ChainTransactions: CanonicalChain {
    fn transaction(&self, hash: B256) -> Result<Option<CanonicalTransaction>>;
}

impl<T: RpcTransport> ChainTransactions for EthereumChain<T> {
    fn transaction(&self, transaction: B256) -> Result<Option<CanonicalTransaction>> {
        if transaction == B256::ZERO {
            return Err(Error::Invalid("nonzero transaction hash required"));
        }
        let value = self
            .rpc
            .call("eth_getTransactionByHash", json!([transaction]))?;
        if value.is_null() {
            return Ok(None);
        }
        if hash(&value["hash"])? != transaction {
            return Err(Error::Invalid("transaction identity mismatch"));
        }
        let chain_id = quantity(&value["chainId"])?;
        if chain_id != self.chain_id()? {
            return Err(Error::Invalid("transaction chain mismatch"));
        }
        let block = match (&value["blockNumber"], &value["blockHash"]) {
            (Value::Null, Value::Null) => None,
            (number, block_hash) if !number.is_null() && !block_hash.is_null() => {
                let block = self.block(quantity(number)?)?;
                if block.hash != hash(block_hash)? {
                    return Err(Error::Invalid("transaction block is not canonical"));
                }
                Some(block)
            }
            _ => return Err(Error::Invalid("inconsistent transaction block binding")),
        };
        let amount = value["value"]
            .as_str()
            .and_then(|v| v.strip_prefix("0x"))
            .ok_or(Error::Invalid("transaction value required"))?;
        if amount.is_empty()
            || amount.len() > 64
            || amount.len() > 1 && amount.starts_with('0')
            || !amount.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Invalid("noncanonical transaction value"));
        }
        let out = CanonicalTransaction {
            hash: transaction,
            to: if value["to"].is_null() {
                None
            } else {
                Some(address(&value["to"])?)
            },
            input: bytes(&value["input"], 0, 32 << 20)?,
            value: U256::from_str_radix(amount, 16)
                .map_err(|_| Error::Invalid("transaction value overflow"))?,
            chain_id,
            block,
        };
        if let Some(block) = &out.block {
            if self.block(block.number)? != *block {
                return Err(Error::Invalid("canonical transaction changed during read"));
            }
        }
        Ok(Some(out))
    }
}

/// One live response for a bounded set of discovery anchors.
pub struct DiscoveryHeaders {
    pub blocks: Vec<CanonicalBlock>,
    pub finalized: Option<CanonicalBlock>,
}

pub trait CanonicalHead: CanonicalChain {
    fn discovery_headers(
        &self,
        _deployment: &ProtocolDeployment,
        _numbers: &[u64],
        _check_code: bool,
    ) -> Result<Option<DiscoveryHeaders>> {
        Ok(None)
    }
    /// Only a trusted service pin can replace deployment reads during an unsigned preview.
    fn registration_preview_pin(&self) -> Option<&ProtocolDeployment> {
        None
    }
    fn head(&self) -> Result<CanonicalBlock>;
    /// Optional live, numbered deployment check used only by background scans.
    fn compact_deployment(
        &self,
        _address: Address,
    ) -> Result<Option<(CanonicalBlock, u64, Vec<u8>)>> {
        Ok(None)
    }
}
impl<T: RpcTransport> CanonicalHead for EthereumChain<T> {
    fn discovery_headers(
        &self,
        deployment: &ProtocolDeployment,
        numbers: &[u64],
        check_code: bool,
    ) -> Result<Option<DiscoveryHeaders>> {
        if numbers.is_empty() || numbers.len() > 17 {
            return Ok(None);
        }
        let mut query = vec![
            ("eth_chainId", json!([])),
            ("eth_getBlockByNumber", json!(["finalized", false])),
        ];
        for n in numbers {
            query.push(("eth_getBlockByNumber", json!([format!("0x{n:x}"), false])));
        }
        if check_code {
            let n = numbers.iter().max().unwrap();
            query.push((
                "eth_getCode",
                json!([deployment.protocol.address, format!("0x{n:x}")]),
            ));
        }
        let Some(rows) = self.compact_batch(&query)? else {
            return Ok(None);
        };
        if quantity(&rows[0])? != deployment.chain_id()? {
            return Err(Error::Invalid("compact chain mismatch"));
        }
        if check_code {
            let code = bytes(&rows[2 + numbers.len()], 0, 32 << 20)?;
            if alloy_primitives::keccak256(code) != deployment.protocol.runtime_code_hash {
                return Err(Error::Invalid("compact deployment mismatch"));
            }
        }
        let mut blocks = Vec::with_capacity(numbers.len());
        for (row, n) in rows[2..].iter().zip(numbers) {
            if row.is_null() {
                return Ok(None);
            }
            blocks.push(parse_numbered_block(row, *n)?);
        }
        let finalized = if rows[1].is_null() {
            None
        } else {
            Some(parse_numbered_block(
                &rows[1],
                quantity(&rows[1]["number"])?,
            )?)
        };
        Ok(Some(DiscoveryHeaders { blocks, finalized }))
    }
    fn compact_deployment(
        &self,
        address: Address,
    ) -> Result<Option<(CanonicalBlock, u64, Vec<u8>)>> {
        let head = match self.block_by_tag(FinalityTag::Latest) {
            Ok(Some(b)) if b.hash != B256::ZERO => b,
            Err(Error::FinalityUnsupported) => return Ok(None),
            Err(e) => return Err(e),
            _ => return Err(Error::Invalid("compact chain head unavailable")),
        };
        let tag = format!("0x{:x}", head.number);
        let Some(rows) = self.compact_batch(&[
            ("eth_chainId", json!([])),
            ("eth_getCode", json!([address, tag])),
            ("eth_getBlockByNumber", json!([tag, false])),
        ])?
        else {
            return Ok(None);
        };
        if parse_numbered_block(&rows[2], head.number)? != head {
            return Err(Error::Invalid("compact deployment anchor changed"));
        }
        Ok(Some((
            head,
            quantity(&rows[0])?,
            bytes(&rows[1], 0, 32 << 20)?,
        )))
    }
    fn head(&self) -> Result<CanonicalBlock> {
        self.block(quantity(&self.rpc.call("eth_blockNumber", json!([]))?)?)
    }
}

/// Transaction pricing, nonce reads and signed relay; key custody stays with the caller.
pub trait ChainTransaction: CanonicalChain {
    fn gas_price(&self) -> Result<U256>;
    fn pending_nonce(&self, address: Address) -> Result<u64>;
    fn send_raw_transaction(
        &self,
        expected_chain_id: u64,
        signed_transaction: &[u8],
    ) -> Result<B256>;
}
pub(super) fn quantity_u256(value: &Value) -> Result<U256> {
    let text = value
        .as_str()
        .and_then(|v| v.strip_prefix("0x"))
        .ok_or(Error::Invalid("Ethereum quantity required"))?;
    if text.is_empty()
        || text.len() > 64
        || text.len() > 1 && text.starts_with('0')
        || !text.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::Invalid("noncanonical Ethereum quantity"));
    }
    U256::from_str_radix(text, 16).map_err(|_| Error::Invalid("Ethereum quantity overflow"))
}
impl<T: RpcTransport> ChainTransaction for EthereumChain<T> {
    fn gas_price(&self) -> Result<U256> {
        quantity_u256(&self.rpc.call("eth_gasPrice", json!([]))?)
    }
    fn pending_nonce(&self, address: Address) -> Result<u64> {
        if address == Address::ZERO {
            return Err(Error::Invalid("nonzero account required"));
        }
        quantity(
            &self
                .rpc
                .call("eth_getTransactionCount", json!([address, "pending"]))?,
        )
    }
    fn send_raw_transaction(
        &self,
        expected_chain_id: u64,
        signed_transaction: &[u8],
    ) -> Result<B256> {
        if expected_chain_id == 0 || self.chain_id()? != expected_chain_id {
            return Err(Error::Invalid("transaction relay chain mismatch"));
        }
        if signed_transaction.is_empty() || signed_transaction.len() > 32 << 20 {
            return Err(Error::Invalid("invalid signed transaction length"));
        }
        let expected = keccak256(signed_transaction);
        let result = hash(&self.rpc.call(
            "eth_sendRawTransaction",
            json!([format!("0x{}", hex::encode(signed_transaction))]),
        )?)?;
        if result != expected {
            return Err(Error::Invalid(
                "transaction relay returned a different hash",
            ));
        }
        Ok(result)
    }
}

fn list_or_null(value: &Value) -> Result<&[Value]> {
    match value {
        Value::Null => Ok(&[]),
        Value::Array(values) => Ok(values),
        _ => Err(Error::Invalid("array or explicit null required")),
    }
}
