use alloy_primitives::{Address, B256};
use invisi_sdk_rpc::rpc::*;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};

fn anchor() -> CanonicalBlock {
    CanonicalBlock {
        number: 7,
        timestamp: 8,
        hash: B256::repeat_byte(7),
        parent_hash: B256::repeat_byte(6),
    }
}

struct Transport<'a>(&'a AtomicUsize, &'static str);
impl RpcTransport for Transport<'_> {
    fn send(&self, request: &Value) -> Result<Value> {
        let turn = self.0.fetch_add(1, Ordering::Relaxed);
        if let Some(batch) = request.as_array() {
            assert_eq!(turn, 1);
            match self.1 {
                "limited" => {
                    return Err(Error::Http {
                        status: 429,
                        retry_after: None,
                    })
                }
                "short" => return Ok(json!([])),
                "busy" => {
                    return Err(Error::Http {
                        status: 429,
                        retry_after: None,
                    })
                }
                "unsupported" => {
                    return Err(Error::Http {
                        status: 405,
                        retry_after: None,
                    })
                }
                _ => (),
            }
            return Ok(Value::Array(
                batch
                    .iter()
                    .rev()
                    .map(|row| {
                        assert_eq!(row["method"], "eth_call");
                        assert_eq!(row["params"][1], "0x7");
                        assert_eq!(row["params"][0]["to"], json!(Address::ZERO));
                        json!({"jsonrpc":"2.0","id":row["id"],"result":row["params"][0]["data"]})
                    })
                    .collect(),
            ));
        }
        assert_eq!(request["method"], "eth_getBlockByNumber");
        assert_eq!(request["params"], json!(["0x7", false]));
        let mut header = anchor();
        if matches!((self.1, turn), ("before", 0) | ("after", 2)) {
            header.hash = B256::repeat_byte(9);
        }
        Ok(json!({"jsonrpc":"2.0","id":request["id"],"result":{
            "number":"0x7","timestamp":"0x8","hash":header.hash,"parentHash":header.parent_hash
        }}))
    }
}

#[test]
fn twenty_reads_use_one_ordered_batch_between_two_live_headers() {
    let count = AtomicUsize::new(0);
    let chain = EthereumChain::new(Transport(&count, "ok"));
    let inputs: Vec<_> = (0..20).map(|i| vec![i; 32]).collect();
    assert!(chain
        .calls(Address::ZERO, &inputs[..1], &anchor())
        .is_none());
    assert!(chain
        .calls(Address::ZERO, &vec![vec![1]; 21], &anchor())
        .unwrap()
        .is_err());
    assert_eq!(
        chain
            .calls(Address::ZERO, &inputs, &anchor())
            .unwrap()
            .unwrap(),
        inputs
    );
    assert_eq!(count.load(Ordering::Relaxed), 3);
}

#[test]
fn only_unsupported_batches_allow_scalar_fallback() {
    for (mode, n) in [
        ("before", 1),
        ("after", 3),
        ("short", 2),
        ("busy", 2),
        ("unsupported", 2),
    ] {
        let count = AtomicUsize::new(0);
        let chain = EthereumChain::new(Transport(&count, mode));
        let result = chain.calls(Address::ZERO, &[vec![1], vec![2]], &anchor());
        match mode {
            "unsupported" => assert!(result.is_none()),
            "busy" => assert!(matches!(result, Some(Err(Error::Http { status: 429, .. })))),
            _ => assert!(matches!(result, Some(Err(_)))),
        }
        assert_eq!(count.load(Ordering::Relaxed), n);
    }
}

struct CompactTransport(&'static str);
impl RpcTransport for CompactTransport {
    fn send(&self, request: &Value) -> Result<Value> {
        let mut header = json!({"number":"0x7","timestamp":"0x8","hash":anchor().hash,"parentHash":anchor().parent_hash});
        let Some(batch) = request.as_array() else {
            assert_eq!(request["method"], "eth_getBlockByNumber");
            assert_eq!(request["params"], json!(["latest", false]));
            return Ok(json!({"jsonrpc":"2.0","id":request["id"],"result":header}));
        };
        match self.0 {
            "reorg" => header["hash"] = json!(B256::repeat_byte(9)),
            "limited" => {
                return Err(Error::Http {
                    status: 429,
                    retry_after: None,
                })
            }
            "short" => return Ok(json!([])),
            "unsupported" => {
                return Err(Error::Http {
                    status: 405,
                    retry_after: None,
                })
            }
            _ => (),
        }
        Ok(Value::Array(
            batch
                .iter()
                .rev()
                .map(|req| {
                    let value = match req["method"].as_str().unwrap() {
                        "eth_getBlockByNumber" => {
                            assert!(
                                req["params"] == json!(["0x7", false])
                                    || req["params"] == json!(["finalized", false])
                            );
                            if self.0 == "null" {
                                header = Value::Null;
                            }
                            header.clone()
                        }
                        "eth_chainId" if self.0 == "wrong" => json!("0x1"),
                        "eth_chainId" => json!("0x61"),
                        "eth_getCode" => {
                            assert_eq!(req["params"], json!([Address::ZERO, "0x7"]));
                            json!("0x1234")
                        }
                        _ => panic!("unexpected scan method"),
                    };
                    let id = if self.0 == "duplicate" {
                        &batch[0]["id"]
                    } else {
                        &req["id"]
                    };
                    json!({"jsonrpc":"2.0","id":id,"result":value})
                })
                .collect(),
        ))
    }
}

#[test]
fn compact_snapshot_matches_ids_pins_deployment_and_rejects_stale_or_partial_data() {
    let chain = |mode| EthereumChain::new(CompactTransport(mode));
    assert_eq!(
        chain("ok").compact_deployment(Address::ZERO).unwrap(),
        Some((anchor(), 97, vec![0x12, 0x34]))
    );
    assert_eq!(
        chain("ok").batched_compact_header(7).unwrap(),
        (anchor(), 97)
    );
    assert!(chain("unsupported")
        .compact_deployment(Address::ZERO)
        .unwrap()
        .is_none());
    for mode in ["duplicate", "short", "reorg"] {
        assert!(chain(mode).compact_deployment(Address::ZERO).is_err());
    }
}

#[test]
fn discovery_batch_checks_identity_code_and_completeness_before_acceptance() {
    let mut deployment = ProtocolDeployment {
        chain_id: "97".into(),
        protocol: ContractDeployment {
            address: Address::ZERO,
            runtime_code_hash: alloy_primitives::keccak256([0x12, 0x34]),
            from_block: 0,
        },
        registry: None,
        broadcaster_registry: None,
    };
    let chain = |mode| EthereumChain::new(CompactTransport(mode));
    for check_code in [true, false] {
        let got = chain("ok")
            .discovery_headers(&deployment, &[7], check_code)
            .unwrap()
            .unwrap();
        assert_eq!(got.blocks, vec![anchor()]);
        assert_eq!(got.finalized, Some(anchor()));
        for bad in ["duplicate", "short", "wrong", "limited"] {
            assert!(
                chain(bad)
                    .discovery_headers(&deployment, &[7], check_code)
                    .is_err(),
                "{bad}"
            );
        }
        for unavailable in ["null", "unsupported"] {
            assert!(chain(unavailable)
                .discovery_headers(&deployment, &[7], check_code)
                .unwrap()
                .is_none());
        }
    }
    deployment.protocol.runtime_code_hash = B256::ZERO;
    assert!(chain("ok")
        .discovery_headers(&deployment, &[7], true)
        .is_err());
}
