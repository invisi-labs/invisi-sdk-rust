//! Read-only Protocol RPC adapter. All chain facts are trusted service assertions.
use super::*;
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B256};
use alloy_rlp::Encodable;
use serde_json::{json, Value};

/// A read-only provider that trusts Protocol RPC for chain facts and never contacts an Ethereum node.
/// Explicit deployment pins and v1/1 versions are checked on every service response. This is not
/// independent chain authentication. It implements the same read traits as `EthereumChain`.
pub struct TrustedProvider<T: RpcTransport> {
    ethereum: EthereumChain<TrustedTransport<T>>,
    batch_calls: bool,
}
/// Transaction-wide gas, not an additional charge to each operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionGas {
    pub payer: Address,
    pub cost: alloy_primitives::U256,
}

impl<T: RpcTransport> TrustedProvider<T> {
    pub fn new(transport: T, deployment: ProtocolDeployment) -> Result<Self> {
        deployment.validate()?;
        Ok(Self {
            ethereum: EthereumChain::new(TrustedTransport {
                rpc: JsonRpc::new(transport),
                deployment,
            }),
            batch_calls: false,
        })
    }

    /// Grouping calls reveals their association to the trusted RPC service.
    pub fn with_batched_calls(mut self) -> Self {
        self.batch_calls = true;
        self
    }
    /// Resolve a mined transaction only when the user opens its details.
    /// Bind both service assertions to the deployment and the scanned block.
    pub fn transaction_gas(
        &self,
        hash: B256,
        height: u64,
        block_hash: B256,
    ) -> Result<TransactionGas> {
        use alloy_consensus::Transaction;
        use invisi_sdk_protocol::interfaces::{address, hash as parse_hash};
        use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
        let transport = &self.ethereum.rpc.transport;
        let request = |kind| json!({"kind":kind,"transactionHash":hash});
        let (tx, receipt) = if self.batch_calls {
            let rows = transport.rpc.batch(&[
                ("invisi_readChainState", json!([request("transaction")])),
                ("invisi_readChainState", json!([request("receipt")])),
            ])?;
            let [tx, receipt]: [Value; 2] = rows
                .try_into()
                .map_err(|_| Error::Invalid("missing gas facts"))?;
            transport.validate_read(&tx)?;
            transport.validate_read(&receipt)?;
            (tx, receipt)
        } else {
            (
                transport.read(request("transaction"))?,
                transport.read(request("receipt"))?,
            )
        };
        let r = &receipt["receipt"];
        let signed: alloy_consensus::TxEnvelope = serde_json::from_value(tx["transaction"].clone())
            .map_err(|_| Error::Invalid("invalid gas transaction"))?;
        let used = super::client::quantity(&r["gasUsed"])?;
        let price = super::client::quantity_u256(&r["effectiveGasPrice"])?;
        if tx["pending"] != false
            || parse_hash(&tx["transaction"]["hash"])? != hash
            || alloy_primitives::keccak256(signed.encoded_2718()) != hash
            || signed.chain_id() != Some(transport.deployment.chain_id()?)
            || parse_hash(&r["transactionHash"])? != hash
            || parse_hash(&r["blockHash"])? != block_hash
            || super::client::quantity(&r["blockNumber"])? != height
            || super::client::quantity(&r["status"])? != 1
            || used == 0
            || used > signed.gas_limit()
            || price > alloy_primitives::U256::from(signed.max_fee_per_gas())
        {
            return Err(Error::Invalid("inconsistent transaction gas"));
        }
        let sig = signed.signature();
        let bad = |_| Error::Invalid("invalid gas payer signature");
        let signature = Signature::from_slice(&sig.as_bytes()[..64]).map_err(bad)?;
        let key = VerifyingKey::recover_from_prehash(
            signed.signature_hash().as_slice(),
            &signature,
            RecoveryId::new(sig.v(), false),
        )
        .map_err(bad)?;
        let payer = Address::from_slice(
            &alloy_primitives::keccak256(&key.to_encoded_point(false).as_bytes()[1..])[12..],
        );
        if payer != address(&tx["transactionFrom"])? {
            return Err(Error::Invalid("gas payer mismatch"));
        }
        Ok(TransactionGas {
            payer,
            cost: price
                .checked_mul(alloy_primitives::U256::from(used))
                .ok_or(Error::Invalid("gas overflow"))?,
        })
    }

    /// Ephemeral quote reads only. Pin every call and the runtime to one head,
    /// then check that head again after all batches have completed.
    pub fn preview_protocol_calls(
        &self,
        inputs: &[Vec<u8>],
    ) -> Result<(CanonicalBlock, Vec<B256>)> {
        if !self.batch_calls {
            return Err(Error::Invalid("batched preview reads disabled"));
        }
        let transport = &self.ethereum.rpc.transport;
        let protocol = &transport.deployment.protocol;
        let head = self.head()?;
        if head.number < protocol.from_block {
            return Err(Error::Invalid("preview before deployment"));
        }
        let block = format!("0x{:x}", head.number);
        let mut requests = vec![(
            "invisi_readChainState",
            json!([{
                "kind":"code","address":protocol.address,"block":block
            }]),
        )];
        requests.extend(inputs.iter().map(|data| ("invisi_readChainState", json!([{
            "kind":"call","address":protocol.address,"block":block,"data":format!("0x{}",hex::encode(data))
        }]))));
        let mut results = Vec::with_capacity(inputs.len());
        for (index, chunk) in requests.chunks(20).enumerate() {
            let rows = if let [(_, params)] = chunk {
                vec![transport.read(params[0].clone())?]
            } else {
                transport.rpc.batch(chunk)?
            };
            if rows.len() != chunk.len() {
                return Err(Error::Invalid("preview response count mismatch"));
            }
            for (offset, row) in rows.iter().enumerate() {
                transport.validate_read(row)?;
                if index == 0 && offset == 0 {
                    let code = bytes(&row["data"], 0, 32 << 20)?;
                    if alloy_primitives::keccak256(code) != protocol.runtime_code_hash {
                        return Err(Error::Invalid("preview runtime mismatch"));
                    }
                } else {
                    let word = bytes(&row["data"], 32, 32)?;
                    results.push(B256::from_slice(&word));
                }
            }
        }
        if self.block(head.number)? != head {
            return Err(Error::Invalid("preview anchor changed"));
        }
        Ok((head, results))
    }
}
/// Authenticate the original full header in both historical and live reads.
/// Pinned Alloy encodes fields through requestsHash; append slotNumber inside
/// that same RLP list without reconstructing or dropping any earlier fields.
fn decode_full_header(original: &Value) -> Result<(alloy_consensus::Header, B256)> {
    let fork_fields = [
        "baseFeePerGas",
        "withdrawalsRoot",
        "blobGasUsed",
        "excessBlobGas",
        "parentBeaconBlockRoot",
        "requestsHash",
        "slotNumber",
    ];
    if let Some(last) = fork_fields
        .iter()
        .rposition(|field| !original[field].is_null())
    {
        if fork_fields[..=last]
            .iter()
            .any(|field| original[field].is_null())
        {
            return Err(Error::Invalid("incomplete trusted header fork fields"));
        }
    }
    let header: alloy_consensus::Header = serde_json::from_value(original.clone())
        .map_err(|_| Error::Invalid("invalid trusted header"))?;
    let digest = if original["slotNumber"].is_null() {
        header.hash_slow()
    } else {
        let slot = super::client::quantity(&original["slotNumber"])?;
        let encoded = alloy_rlp::encode(&header);
        let mut payload = encoded.as_slice();
        alloy_rlp::Header::decode(&mut payload)
            .map_err(|_| Error::Invalid("invalid encoded trusted header"))?;
        let mut extended = Vec::with_capacity(encoded.len() + slot.length());
        alloy_rlp::Header {
            list: true,
            payload_length: payload.len() + slot.length(),
        }
        .encode(&mut extended);
        extended.extend_from_slice(payload);
        slot.encode(&mut extended);
        alloy_primitives::keccak256(extended)
    };
    Ok((header, digest))
}
struct TrustedTransport<T: RpcTransport> {
    rpc: JsonRpc<T>,
    deployment: ProtocolDeployment,
}
impl<T: RpcTransport> TrustedTransport<T> {
    fn read(&self, request: Value) -> Result<Value> {
        let value = self.rpc.call("invisi_readChainState", json!([request]))?;
        self.validate_read(&value)?;
        Ok(value)
    }
    fn validate_read(&self, value: &Value) -> Result<()> {
        if value["apiVersion"] != "v1"
            || value["protocolVersion"] != "1"
            || ProtocolDeployment::parse(&value["deployment"])? != self.deployment
        {
            return Err(Error::Invalid("trusted deployment or version mismatch"));
        }
        Ok(())
    }
    /// Historical storage is a bulk optimization only; single reads stay live.
    fn historical_headers(&self, from: u64, to: u64) -> Result<Vec<CanonicalBlock>> {
        let response = self.rpc.call(
            "invisi_getBlockHeaders",
            json!([{"fromBlock":from,"toBlock":to}]),
        )?;
        self.validate_read(&response)?;
        if response["range"]["fromBlock"].as_u64() != Some(from)
            || response["range"]["toBlock"].as_u64() != Some(to)
        {
            return Err(Error::Invalid("trusted historical range mismatch"));
        }
        let rows = response["headers"]
            .as_array()
            .filter(|rows| rows.len() as u64 == to - from + 1)
            .ok_or(Error::Invalid("trusted historical header count mismatch"))?;
        let mut headers: Vec<CanonicalBlock> = Vec::with_capacity(rows.len());
        for (offset, row) in rows.iter().enumerate() {
            // Deserialize the complete original Ethereum header, including fork fields,
            // and recompute its RLP hash rather than hashing a reduced canonical block.
            let (header, digest) = decode_full_header(&row["header"])?;
            if header.number != from + offset as u64
                || digest != invisi_sdk_protocol::interfaces::hash(&row["headerHash"])?
                || headers
                    .last()
                    .is_some_and(|previous| header.parent_hash != previous.hash)
            {
                return Err(Error::Invalid("trusted historical header binding mismatch"));
            }
            headers.push(CanonicalBlock {
                number: header.number,
                timestamp: header.timestamp,
                hash: digest,
                parent_hash: header.parent_hash,
            });
        }
        if headers.last().map(|h| h.hash)
            != Some(invisi_sdk_protocol::interfaces::hash(
                &response["range"]["blockHash"],
            )?)
        {
            return Err(Error::Invalid("trusted historical anchor mismatch"));
        }
        Ok(headers)
    }
    fn header(&self, block: &Value) -> Result<Value> {
        let response = self.read(json!({"kind":"header", "block":block}))?;
        self.validate_header(&response, block)
    }
    fn validate_header(&self, response: &Value, block: &Value) -> Result<Value> {
        self.validate_read(response)?;
        let value = response["header"].clone();
        if value.is_null() {
            return Err(Error::Invalid("trusted header missing"));
        }
        let (header, digest) = decode_full_header(&value)?;
        if digest != invisi_sdk_protocol::interfaces::hash(&response["headerHash"])? {
            return Err(Error::Invalid("trusted header hash mismatch"));
        }
        if let Some(n) = block.as_str().filter(|s| s.starts_with("0x")) {
            if super::client::quantity(&Value::String(n.into()))? != header.number {
                return Err(Error::Invalid("trusted header number mismatch"));
            }
        }
        let mut value = value;
        value["hash"] = json!(digest);
        Ok(value)
    }
}
impl<T: RpcTransport> RpcTransport for TrustedTransport<T> {
    fn send(&self, request: &Value) -> Result<Value> {
        let p = &request["params"];
        let value = match request["method"].as_str() {
            Some("eth_chainId") => {
                self.header(&json!("latest"))?;
                json!(format!("0x{:x}", self.deployment.chain_id()?))
            }
            Some("eth_blockNumber") => self.header(&json!("latest"))?["number"].clone(),
            Some("eth_getBlockByNumber") => self.header(&p[0])?,
            Some("eth_getCode") => {
                self.read(json!({"kind":"code", "address":p[0], "block":p[1]}))?["data"].clone()
            }
            Some("eth_call") => self.read(
                json!({"kind":"call", "address":p[0]["to"], "data":p[0]["data"], "block":p[1]}),
            )?["data"]
                .clone(),
            Some("eth_getTransactionReceipt") => {
                self.read(json!({"kind":"receipt", "transactionHash":p[0]}))?["receipt"].clone()
            }
            Some("eth_getTransactionByHash") => {
                let response = self.read(json!({"kind":"transaction", "transactionHash":p[0]}))?;
                let mut tx = response["transaction"].clone();
                if !tx.is_null() {
                    let decoded: alloy_consensus::TxEnvelope =
                        serde_json::from_value(tx.clone())
                            .map_err(|_| Error::Invalid("invalid trusted transaction"))?;
                    let expected = invisi_sdk_protocol::interfaces::hash(&p[0])?;
                    if alloy_primitives::keccak256(decoded.encoded_2718()) != expected
                        || invisi_sdk_protocol::interfaces::hash(&tx["hash"])? != expected
                    {
                        return Err(Error::Invalid("trusted transaction hash mismatch"));
                    }
                    let pending = response["pending"]
                        .as_bool()
                        .ok_or(Error::Invalid("pending status required"))?;
                    if pending {
                        tx["blockNumber"] = Value::Null;
                        tx["blockHash"] = Value::Null;
                    } else {
                        let receipt = self
                            .read(json!({"kind":"receipt", "transactionHash":p[0]}))?["receipt"]
                            .clone();
                        if receipt.is_null() || receipt["transactionHash"] != p[0] {
                            return Err(Error::Invalid("trusted transaction receipt missing"));
                        }
                        tx["blockNumber"] = receipt["blockNumber"].clone();
                        tx["blockHash"] = receipt["blockHash"].clone();
                    }
                }
                tx
            }
            _ => return Err(Error::Invalid("unsupported trusted provider operation")),
        };
        Ok(json!({"jsonrpc":"2.0", "id":request["id"], "result":value}))
    }
}
impl<T: RpcTransport> CanonicalChain for TrustedProvider<T> {
    fn compact_audit_headers(
        &self,
        deployment: &ProtocolDeployment,
        numbers: &[u64],
    ) -> Option<Result<Vec<CanonicalBlock>>> {
        if self.trusts_compact_events(deployment) {
            self.canonical_blocks(numbers)
        } else {
            None
        }
    }

    fn trusts_compact_events(&self, deployment: &ProtocolDeployment) -> bool {
        self.validates_deployment_on_block_read(deployment)
    }

    fn batch_compact_memberships(&self, deployment: &ProtocolDeployment) -> bool {
        self.batch_calls && self.trusts_compact_events(deployment)
    }

    fn validates_deployment_on_block_read(&self, deployment: &ProtocolDeployment) -> bool {
        &self.ethereum.rpc.transport.deployment == deployment
    }

    fn latest_call(&self, address: Address, data: &[u8]) -> Option<Result<Vec<u8>>> {
        self.ethereum.latest_call(address, data)
    }

    fn blocks(&self, numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        Some((|| {
            if numbers.is_empty() || numbers.iter().any(|n| *n > i64::MAX as u64) {
                return Err(Error::Invalid(
                    "nonempty signed-64-bit header numbers required",
                ));
            }
            let transport = &self.ethereum.rpc.transport;
            let mut headers: Vec<CanonicalBlock> = Vec::with_capacity(numbers.len());
            if numbers
                .windows(2)
                .all(|pair| pair[0].checked_add(1) == Some(pair[1]))
            {
                let mut compatible = true;
                for chunk in numbers.chunks(256) {
                    match transport.historical_headers(chunk[0], chunk[chunk.len() - 1]) {
                        Ok(batch) => {
                            if headers
                                .last()
                                .is_some_and(|previous| batch[0].parent_hash != previous.hash)
                            {
                                return Err(Error::Invalid(
                                    "trusted historical chunk parent mismatch",
                                ));
                            }
                            headers.extend(batch);
                        }
                        Err(Error::Remote {
                            code: -32601 | -32004,
                            ..
                        }) => {
                            compatible = false;
                            break;
                        }
                        Err(error) => return Err(error),
                    }
                }
                if compatible {
                    return Ok(headers);
                }
                // Only explicit unsupported/unavailable history errors permit the
                // original live batched path. Never mix stored and live history.
                headers.clear();
            }
            self.canonical_blocks(numbers)
                .unwrap_or_else(|| numbers.iter().map(|number| self.block(*number)).collect())
        })())
    }
    fn canonical_blocks(&self, numbers: &[u64]) -> Option<Result<Vec<CanonicalBlock>>> {
        let result = (|| {
            if numbers.is_empty() || numbers.iter().any(|n| *n > i64::MAX as u64) {
                return Err(Error::Invalid(
                    "nonempty signed-64-bit header numbers required",
                ));
            }
            let transport = &self.ethereum.rpc.transport;
            let mut headers = Vec::with_capacity(numbers.len());
            for chunk in numbers.chunks(20) {
                let requests = chunk
                    .iter()
                    .map(|n| {
                        (
                            "invisi_readChainState",
                            json!([{"kind":"header","block":format!("0x{n:x}")}]),
                        )
                    })
                    .collect::<Vec<_>>();
                let responses = transport.rpc.batch(&requests)?;
                for (n, response) in chunk.iter().zip(responses) {
                    let v = transport.validate_header(&response, &json!(format!("0x{n:x}")))?;
                    headers.push(CanonicalBlock {
                        number: super::client::quantity(&v["number"])?,
                        timestamp: super::client::quantity(&v["timestamp"])?,
                        hash: invisi_sdk_protocol::interfaces::hash(&v["hash"])?,
                        parent_hash: invisi_sdk_protocol::interfaces::hash(&v["parentHash"])?,
                    });
                }
            }
            Ok(headers)
        })();
        match result {
            Err(Error::Remote {
                code: -32601 | -32602 | -32004,
                ..
            })
            | Err(Error::Http {
                status: 400 | 405 | 413 | 501,
                ..
            }) => None,
            result => Some(result),
        }
    }
    fn calls(
        &self,
        address: Address,
        inputs: &[Vec<u8>],
        block: &CanonicalBlock,
    ) -> Option<Result<Vec<Vec<u8>>>> {
        if !self.batch_calls {
            return None;
        }
        if !(2..=20).contains(&inputs.len()) {
            return Some(Err(Error::Invalid(
                "trusted call batch must contain 2..20 calls",
            )));
        }
        let at = block.number;
        let check_anchor = || {
            if self.block(at)? != *block {
                return Err(Error::Invalid("trusted call batch anchor changed"));
            }
            Ok(())
        };
        if let Err(error) = check_anchor() {
            return Some(Err(error));
        }
        let transport = &self.ethereum.rpc.transport;
        let requests = inputs
            .iter()
            .map(|input| {
                (
                    "invisi_readChainState",
                    json!([{"kind":"call","address":address,"data":format!("0x{}", hex::encode(input)),"block":format!("0x{at:x}")}]),
                )
            })
            .collect::<Vec<_>>();
        let result = transport.rpc.batch(&requests).and_then(|responses| {
            responses
                .iter()
                .map(|response| {
                    transport.validate_read(response)?;
                    Ok(bytes(&response["data"], 0, 32 << 20)?)
                })
                .collect()
        });
        match result {
            Err(Error::Http {
                status: 405 | 415 | 501,
                ..
            }) => None,
            result => Some(result.and_then(|values| {
                check_anchor()?;
                Ok(values)
            })),
        }
    }
    fn compact_header(&self, number: u64) -> Result<(CanonicalBlock, u64)> {
        // Every numbered header authenticates the full deployment, including
        // the chain ID. A second latest header adds no identity evidence.
        Ok((
            self.block(number)?,
            self.ethereum.rpc.transport.deployment.chain_id()?,
        ))
    }
    fn chain_id(&self) -> Result<u64> {
        self.ethereum.chain_id()
    }
    fn block(&self, number: u64) -> Result<CanonicalBlock> {
        self.ethereum.block(number)
    }
    fn code_at(&self, address: Address, block: Option<u64>) -> Result<Vec<u8>> {
        self.ethereum.code_at(address, block)
    }
    fn call(&self, address: Address, data: &[u8], block: u64) -> Result<Vec<u8>> {
        self.ethereum.call(address, data, block)
    }
    fn block_by_tag(&self, tag: FinalityTag) -> Result<Option<CanonicalBlock>> {
        self.ethereum.block_by_tag(tag)
    }
    fn confirmation_receipt(&self, hash: B256) -> Result<Option<CanonicalReceipt>> {
        self.receipt(hash)
    }
}
impl<T: RpcTransport> CanonicalHead for TrustedProvider<T> {
    fn discovery_headers(
        &self,
        deployment: &ProtocolDeployment,
        numbers: &[u64],
        check_code: bool,
    ) -> Result<Option<DiscoveryHeaders>> {
        if !self.validates_deployment_on_block_read(deployment) {
            return Err(Error::Invalid("compact deployment mismatch"));
        }
        if numbers.is_empty() || numbers.len() > 17 {
            return Ok(None);
        }
        let transport = &self.ethereum.rpc.transport;
        let mut requests = vec![(
            "invisi_readChainState",
            json!([{"kind":"header","block":"finalized"}]),
        )];
        for n in numbers {
            requests.push((
                "invisi_readChainState",
                json!([{"kind":"header","block":format!("0x{n:x}")}]),
            ));
        }
        if check_code {
            let n = numbers.iter().max().unwrap();
            requests.push(("invisi_readChainState", json!([{"kind":"code","address":deployment.protocol.address,"block":format!("0x{n:x}")}])));
        }
        let mut rows = transport.rpc.batch(&requests)?;
        if check_code {
            let row = rows
                .pop()
                .ok_or(Error::Invalid("missing deployment code"))?;
            transport.validate_read(&row)?;
            let code = invisi_sdk_protocol::interfaces::bytes(&row["data"], 0, 32 << 20)?;
            if alloy_primitives::keccak256(code) != deployment.protocol.runtime_code_hash {
                return Err(Error::Invalid("compact deployment mismatch"));
            }
        }
        let parse = |row: &Value, tag: Value| -> Result<CanonicalBlock> {
            let v = transport.validate_header(row, &tag)?;
            Ok(CanonicalBlock {
                number: super::client::quantity(&v["number"])?,
                timestamp: super::client::quantity(&v["timestamp"])?,
                hash: invisi_sdk_protocol::interfaces::hash(&v["hash"])?,
                parent_hash: invisi_sdk_protocol::interfaces::hash(&v["parentHash"])?,
            })
        };
        let finalized = Some(parse(&rows[0], json!("finalized"))?);
        let blocks = numbers
            .iter()
            .zip(&rows[1..])
            .map(|(n, row)| parse(row, json!(format!("0x{n:x}"))))
            .collect::<Result<_>>()?;
        Ok(Some(DiscoveryHeaders { blocks, finalized }))
    }

    fn compact_deployment(
        &self,
        address: Address,
    ) -> Result<Option<(CanonicalBlock, u64, Vec<u8>)>> {
        let deployment = &self.ethereum.rpc.transport.deployment;
        if address != deployment.protocol.address {
            return Err(Error::Invalid("compact deployment mismatch"));
        }
        let head = self.head()?;
        let code = self.code_at(address, Some(head.number))?;
        // The numbered read both fences the code and verifies the deployment.
        // Keep submission's separate network validation unchanged.
        let (after, chain_id) = self.compact_header(head.number)?;
        if after != head {
            return Err(Error::Invalid("compact deployment anchor changed"));
        }
        Ok(Some((head, chain_id, code)))
    }

    fn registration_preview_pin(&self) -> Option<&ProtocolDeployment> {
        Some(&self.ethereum.rpc.transport.deployment)
    }
    fn head(&self) -> Result<CanonicalBlock> {
        self.ethereum
            .block_by_tag(FinalityTag::Latest)?
            .ok_or(Error::Invalid("trusted head missing"))
    }
}
impl<T: RpcTransport> ChainReceipts for TrustedProvider<T> {
    fn receipt(&self, hash: B256) -> Result<Option<CanonicalReceipt>> {
        self.ethereum.receipt(hash)
    }
}
impl<T: RpcTransport> ChainTransactions for TrustedProvider<T> {
    fn transaction(&self, hash: B256) -> Result<Option<CanonicalTransaction>> {
        self.ethereum.transaction(hash)
    }
}
