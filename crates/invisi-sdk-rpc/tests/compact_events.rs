use alloy_primitives::{Address, B256};
use alloy_sol_types::SolEvent;
use invisi_sdk_rpc::{protocol::InvisiCore, rpc::*};
use serde_json::{json, Value};
use std::{collections::VecDeque, sync::Mutex};

fn deployment() -> ProtocolDeployment {
    let contract = |n, from_block| ContractDeployment {
        address: Address::with_last_byte(n),
        runtime_code_hash: B256::with_last_byte(n),
        from_block,
    };
    ProtocolDeployment {
        chain_id: "97".into(),
        protocol: contract(1, 10),
        registry: Some(contract(2, 9)),
        broadcaster_registry: Some(contract(3, 11)),
    }
}
fn hash_at(n: u64) -> B256 {
    B256::from(alloy_primitives::U256::from(n).to_be_bytes::<32>())
}
fn block(n: u64) -> CanonicalBlock {
    CanonicalBlock {
        number: n,
        hash: hash_at(n),
        parent_hash: hash_at(n - 1),
        timestamp: n + 100,
    }
}
struct Reader;
impl CanonicalChain for Reader {
    fn chain_id(&self) -> Result<u64> {
        Ok(97)
    }
    fn block(&self, n: u64) -> Result<CanonicalBlock> {
        Ok(block(n))
    }
    fn call(&self, _: Address, _: &[u8], _: u64) -> Result<Vec<u8>> {
        unreachable!()
    }
    fn code_at(&self, _: Address, _: Option<u64>) -> Result<Vec<u8>> {
        unreachable!()
    }
}
struct Script {
    calls: Mutex<VecDeque<(Value, Value)>>,
}
impl RpcTransport for Script {
    fn send(&self, q: &Value) -> Result<Value> {
        assert_eq!(q["method"], "invisi_getEvents");
        let (params, result) = self
            .calls
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected request");
        assert_eq!(q["params"], json!([params]));
        if let Some(error) = result.get("error") {
            Ok(json!({"jsonrpc":"2.0", "id":q["id"], "error":error}))
        } else {
            Ok(json!({"jsonrpc":"2.0","id":q["id"],"result":result}))
        }
    }
}
fn client(range: &EventRange, pages: Vec<Value>) -> ProtocolRpcClient<Script, Reader> {
    let mut params = json!(range);
    let mut calls = VecDeque::new();
    for page in pages {
        let next = page["nextCursor"].clone();
        calls.push_back((params, page));
        params = json!(range);
        if !next.is_null() {
            params["cursor"] = next;
        }
    }
    ProtocolRpcClient::new(
        Script {
            calls: Mutex::new(calls),
        },
        Reader,
        deployment(),
    )
    .unwrap()
}
fn range(direction: EventDirection) -> EventRange {
    EventRange {
        from_block: 10,
        to_block: 19,
        block_hash: None,
        direction,
    }
}
fn page(
    r: &EventRange,
    coverage: Option<(u64, u64)>,
    blocks: Vec<Value>,
    cursor: Option<&str>,
) -> Value {
    json!({"compactVersion":1, "chainId":"97","protocolAddress":deployment().protocol.address,
        "direction":r.direction, "blocks":blocks,"nextCursor":cursor,
        "covered":coverage.map(|(from,through)|json!({"from":from,"through":through,"endHash":hash_at(through)}))})
}
fn fragment(n: u64, part: u32, parts: u32) -> Value {
    json!({"height":n,"hash":hash_at(n),"parentHash":hash_at(n-1),"timestamp":n+100,
        "part":part,"parts":parts,"transactions":[{"txIndex":part,"txHash":hash_at(100*n+u64::from(part)),
        "changes":[{"logIndex":part,"emitter":deployment().protocol.address,"name":"CreditRevoked",
        "args":{"owner":Address::with_last_byte(4),"token":Address::ZERO,"grantId":"1","feeRecipient":Address::ZERO,"feeAmount":"0"}}]}]})
}

#[test]
fn original_automatic_bounds_and_sparse_backward_gaps() {
    let r = range(EventDirection::Backward);
    assert_eq!(
        json!(r),
        json!({"fromBlock":10,"toBlock":19,"direction":"backward"})
    );
    let client = client(
        &r,
        vec![
            page(
                &r,
                Some((13, 16)),
                vec![fragment(15, 0, 1)],
                Some("opaque+cursor"),
            ),
            page(&r, Some((10, 12)), vec![fragment(12, 0, 1)], None),
        ],
    );
    let mut covered = vec![];
    client
        .scan_events(&r, |batch| {
            covered.push((batch.from_block, batch.block.number, batch.blocks[0].height));
            let log = &batch.blocks[0].transactions[0].logs[0];
            let revoked =
                InvisiCore::CreditRevoked::decode_raw_log_validate(log.topics.clone(), &log.data)
                    .unwrap();
            assert_eq!((revoked.grantId, revoked.token), (1, Address::ZERO));
            Ok(())
        })
        .unwrap();
    assert_eq!(covered, [(13, 16, 15), (10, 12, 12)]);
}

#[test]
fn max_span_and_earliest_registry_start_are_inclusive() {
    let mut r = range(EventDirection::Forward);
    r.from_block = 9;
    r.to_block = 1_000_008;
    let mut registry = fragment(9, 0, 1);
    registry["transactions"][0]["changes"][0] = json!({"logIndex":0,"emitter":deployment().registry.unwrap().address,
        "name":"ReceivingKeysSet","args":{"walletIdentity":hash_at(123),"clueKey":hash_at(5),
            "viewingPublicKey":"0x1234","nextNonce":"18446744073709551615"}});
    let c = client(
        &r,
        vec![page(&r, Some((9, 1_000_008)), vec![registry], None)],
    );
    c.scan_events(&r, |b| {
        assert_eq!(b.block.number, 1_000_008);
        Ok(())
    })
    .unwrap();
    r.to_block += 1;
    assert!(c.get_events(&r, None).is_err());
    r.to_block = 10;
    r.from_block = 8;
    assert!(c.get_events(&r, None).is_err());
    r.from_block = 11;
    assert!(c.get_events(&r, None).is_err());
    r.to_block = 11;
    assert!(c.get_events(&r, Some("")).is_err());
    r.block_hash = Some(B256::ZERO);
    assert!(c.get_events(&r, None).is_err());
    r.from_block = MAX_SAFE_INTEGER + 1;
    r.to_block = r.from_block;
    r.block_hash = None;
    assert!(c.get_events(&r, None).is_err());
}

#[test]
fn exact_fragmented_blocks_only_advance_after_final_part_in_both_directions() {
    for direction in [EventDirection::Forward, EventDirection::Backward] {
        let mut r = range(direction);
        r.block_hash = Some(hash_at(19));
        let (prior, remaining) = if direction == EventDirection::Forward {
            ((10, 13), (14, 19))
        } else {
            ((15, 19), (10, 14))
        };
        let pages = vec![
            page(&r, Some(prior), vec![fragment(14, 0, 3)], Some("A")),
            page(&r, None, vec![fragment(14, 1, 3)], Some("B")),
            page(&r, Some(remaining), vec![fragment(14, 2, 3)], None),
        ];
        let c = client(&r, pages);
        let mut scan = c.event_scanner(&r).unwrap();
        let batch = scan.next_page().unwrap().unwrap();
        assert_eq!((batch.from_block, batch.block.number), prior);
        assert!(batch.blocks.is_empty());
        assert!(scan.next_page().unwrap().is_none());
        let batch = scan.next_page().unwrap().unwrap();
        assert_eq!((batch.from_block, batch.block.number), remaining);
        assert_eq!(
            batch.blocks[0]
                .transactions
                .iter()
                .map(|t| t.tx_index)
                .collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert!(scan.finished());
    }
}

#[test]
fn empty_coverage_pending_exact_and_service_errors_are_distinct() {
    let mut r = range(EventDirection::Forward);
    let pending = page(&r, None, vec![], None);
    client(&r, vec![pending.clone()])
        .scan_events(&r, |_| panic!("false coverage"))
        .unwrap();
    let clipped = page(&r, Some((10, 16)), vec![], None);
    let mut through = None;
    client(&r, vec![clipped.clone()])
        .scan_events(&r, |batch| {
            through = Some(batch.block.number);
            Ok(())
        })
        .unwrap();
    assert_eq!(through, Some(16));
    r.block_hash = Some(hash_at(19));
    for invalid in [pending, clipped] {
        assert!(client(&r, vec![invalid]).get_events(&r, None).is_err());
    }
    for code in [-32101, -32102, -32103, -32104, -32601] {
        let c = client(
            &r,
            vec![json!({"error":{"code":code,"message":"unavailable"}})],
        );
        assert!(
            matches!(c.scan_events(&r,|_| unreachable!()),Err(Error::Remote{code:c,..}) if c==code)
        );
    }
}

#[test]
fn refuses_invalid_scope_abi_headers_order_and_coverage() {
    let r = range(EventDirection::Forward);
    let original = page(
        &r,
        Some((10, 19)),
        vec![fragment(10, 0, 1), fragment(11, 0, 1)],
        None,
    );
    let bad_fields = [
        ("/compactVersion", json!(2)),
        ("/chainId", json!(97)),
        ("/chainId", json!("98")),
        ("/protocolAddress", json!(Address::ZERO)),
        ("/direction", json!("backward")),
        ("/covered/from", json!(11)),
        ("/covered/through", json!(20)),
        ("/covered/endHash", json!(hash_at(18))),
        ("/nextCursor", json!("")),
        ("/blocks/1/parentHash", json!(hash_at(12))),
        ("/blocks/0/part", json!(1)),
        ("/blocks/0/parts", json!(0)),
        ("/blocks/0/height", json!(11)),
        ("/blocks/0/transactions/0/txHash", json!(B256::ZERO)),
        ("/blocks/0/transactions/0/changes", json!([])),
        (
            "/blocks/0/transactions/0/changes/0/emitter",
            json!(Address::with_last_byte(3)),
        ),
        (
            "/blocks/0/transactions/0/changes/0/name",
            json!("NotAnEvent"),
        ),
        ("/blocks/0/transactions/0/changes/0/args/grantId", json!(1)),
        (
            "/blocks/0/transactions/0/changes/0/args/feeAmount",
            json!("00"),
        ),
        (
            "/blocks/0/transactions/0/changes/0/args/grantId",
            json!("340282366920938463463374607431768211456"),
        ),
    ];
    for (path, value) in bad_fields {
        let mut bad = original.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(
            client(&r, vec![bad])
                .scan_events(&r, |_| panic!("accepted {path}"))
                .is_err(),
            "{path}"
        );
    }
    for field in ["covered", "nextCursor", "blocks"] {
        let mut bad = original.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert!(client(&r, vec![bad]).get_events(&r, None).is_err());
    }
    let mut bad = original.clone();
    bad["blocks"].as_array_mut().unwrap().reverse();
    assert!(client(&r, vec![bad]).get_events(&r, None).is_err());
    let mut bad = original;
    let change = bad["blocks"][0]["transactions"][0]["changes"][0].clone();
    bad["blocks"][0]["transactions"][0]["changes"]
        .as_array_mut()
        .unwrap()
        .push(change);
    assert!(client(&r, vec![bad]).get_events(&r, None).is_err());
}

#[test]
fn invalid_continuations_never_release_unfinished_heights() {
    let r = range(EventDirection::Forward);
    let first = page(&r, None, vec![fragment(10, 0, 2)], Some("first"));
    let second = page(&r, Some((10, 19)), vec![fragment(10, 1, 2)], None);
    for (path, value) in [
        ("/blocks/0/hash", json!(hash_at(12))),
        ("/blocks/0/timestamp", json!(97)),
        ("/blocks/0/transactions/0/txIndex", json!(0)),
        ("/blocks/0/transactions/0/changes/0/logIndex", json!(0)),
        ("/blocks/0/transactions/0/txHash", json!(hash_at(1000))),
        ("/blocks/0/part", json!(0)),
        ("/blocks/0/parts", json!(3)),
        ("/blocks", json!([])),
    ] {
        let mut bad = second.clone();
        *bad.pointer_mut(path).unwrap() = value;
        let c = client(&r, vec![first.clone(), bad]);
        assert!(c.scan_events(&r, |_| panic!("accepted {path}")).is_err());
    }
    let pages = vec![
        page(&r, Some((10, 10)), vec![], Some("A")),
        page(&r, Some((11, 11)), vec![], Some("B")),
        page(&r, Some((12, 12)), vec![], Some("A")),
    ];
    let mut committed = vec![];
    assert!(client(&r, pages)
        .scan_events(&r, |b| {
            committed.push(b.block.number);
            Ok(())
        })
        .is_err());
    assert_eq!(committed, [10, 11]);
    for start in [11, 13] {
        let pages = vec![
            page(&r, Some((10, 11)), vec![], Some("more")),
            page(&r, Some((start, 19)), vec![], None),
        ];
        assert!(client(&r, pages).scan_events(&r, |_| Ok(())).is_err());
    }
}

#[test]
fn oversized_pages_and_wrong_explicit_anchor_fail_before_any_callback() {
    let r = range(EventDirection::Forward);
    let huge = page(&r, Some((10, 19)), vec![fragment(10, 0, 1); 2049], None);
    let c = client(&r, vec![huge]);
    assert!(c.scan_events(&r, |_| panic!("fragment overflow")).is_err());
    let mut huge = page(&r, Some((10, 19)), vec![], None);
    huge["blocks"] = json!("x".repeat(8 << 20));
    let c = client(&r, vec![huge]);
    assert!(c.scan_events(&r, |_| panic!("page size overflow")).is_err());
    let mut wrong = r;
    wrong.block_hash = Some(hash_at(18));
    let c = client(&wrong, vec![]);
    assert!(c.scan_events(&wrong, |_| panic!("invalid anchor")).is_err());
}

#[test]
fn explicit_trust_is_bound_to_the_selected_deployment() {
    let pins = deployment();
    let provider = TrustedProvider::new(
        Script {
            calls: Mutex::default(),
        },
        pins.clone(),
    )
    .unwrap();
    assert!(provider.trusts_compact_events(&pins));
    assert!(!Reader.trusts_compact_events(&pins));
    let mut other = pins;
    other.protocol.runtime_code_hash = hash_at(999);
    assert!(!provider.trusts_compact_events(&other));
}

#[test]
fn recover_invalid_cursor_at_split_block_without_replaying_delivered_ranges() {
    for direction in [EventDirection::Forward, EventDirection::Backward] {
        let mut r = range(direction);
        r.block_hash = Some(hash_at(19));
        let (done, left) = if direction == EventDirection::Forward {
            ((10, 12), (13, 19))
        } else {
            ((14, 19), (10, 13))
        };
        let probe = json!({"fromBlock":done.1,"toBlock":done.1,"blockHash":hash_at(done.1),"direction":direction});
        let mut original = json!(&r);
        let mut fresh = json!({"fromBlock":left.0,"toBlock":left.1,"blockHash":hash_at(left.1),"direction":direction});
        let mut calls = VecDeque::new();
        calls.push_back((
            original.clone(),
            page(&r, Some(done), vec![fragment(13, 0, 2)], Some("again")),
        ));
        original["cursor"] = json!("again");
        calls.push_back((original,json!({"error":{"code":-32102,"message":"rejected","data":{"reason":"CURSOR_INVALID"}}})));
        calls.push_back((probe, page(&r, Some((done.1, done.1)), vec![], None)));
        calls.push_back((
            fresh.clone(),
            page(&r, None, vec![fragment(13, 0, 2)], Some("again")),
        ));
        fresh["cursor"] = json!("again");
        calls.push_back((fresh, page(&r, Some(left), vec![fragment(13, 1, 2)], None)));
        let c = ProtocolRpcClient::new(
            Script {
                calls: Mutex::new(calls),
            },
            Reader,
            deployment(),
        )
        .unwrap();
        let mut scan = c.event_scanner(&r).unwrap();
        let mut deliveries = vec![];
        while !scan.finished() {
            if let Some(b) = scan.next_page().unwrap() {
                deliveries.push((
                    (b.from_block, b.block.number),
                    b.blocks
                        .into_iter()
                        .map(|block| block.transactions.len())
                        .collect::<Vec<_>>(),
                ));
            }
            assert_eq!(scan.range(), &r);
        }
        assert_eq!(deliveries, [(done, vec![]), (left, vec![2])]);
    }
}

#[test]
fn only_invalid_continuations_restart_with_a_fixed_budget() {
    let r = range(EventDirection::Forward);
    for reason in [
        None,
        Some("CURSOR_INVALID"),
        Some("ANCHOR_MISMATCH"),
        Some("OTHER"),
    ] {
        let mut error = json!({"error":{"code":-32102,"message":"rejected"}});
        if let Some(value) = reason {
            error["error"]["data"] = json!({"reason":value});
        }
        let times = if reason.is_none() || reason == Some("CURSOR_INVALID") {
            3
        } else {
            1
        };
        let pages = (0..times)
            .flat_map(|_| {
                [
                    page(&r, None, vec![fragment(10, 0, 2)], Some("first")),
                    error.clone(),
                ]
            })
            .collect();
        let c = client(&r, pages);
        let mut scan = c.event_scanner(&r).unwrap();
        for _ in 0..2 * times - 1 {
            assert!(scan.next_page().unwrap().is_none());
        }
        assert!(matches!(
            scan.next_page(),
            Err(Error::Remote { code: -32102, .. })
        ));
        assert!(scan.finished());
    }
}

#[test]
fn compact_target_and_native_checkpoint_have_separate_authority() {
    struct Metadata(u64);
    impl RpcTransport for Metadata {
        fn send(&self, q: &Value) -> Result<Value> {
            assert_eq!(q["method"], "invisi_getStatus");
            let head = |n| json!({"status":"available","block":block(n)});
            let result = json!({"apiVersion":"v1","protocolVersion":"1","deployment":deployment(),
                "indexedHead":block(30),
                "finality":{"latest":head(36),"safe":head(34),"finalized":head(self.0)}});
            Ok(json!({"id":q["id"],"jsonrpc":"2.0","result":result}))
        }
    }
    struct Native;
    impl CanonicalChain for Native {
        fn chain_id(&self) -> Result<u64> {
            Ok(97)
        }
        fn block(&self, height: u64) -> Result<CanonicalBlock> {
            Ok(block(height))
        }
        fn block_by_tag(&self, tag: FinalityTag) -> Result<Option<CanonicalBlock>> {
            Ok(Some(block(match tag {
                FinalityTag::Finalized => 32,
                FinalityTag::Safe => 34,
                FinalityTag::Latest => 36,
            })))
        }
        fn call(&self, _: Address, _: &[u8], _: u64) -> Result<Vec<u8>> {
            unreachable!()
        }
        fn code_at(&self, _: Address, _: Option<u64>) -> Result<Vec<u8>> {
            unreachable!()
        }
    }
    for (claim, checkpoint) in [(24, Some(24)), (31, Some(30)), (33, None)] {
        let rpc = ProtocolRpcClient::new(Metadata(claim), Native, deployment()).unwrap();
        assert_eq!(
            rpc.get_event_heads(36).unwrap(),
            Some((block(30), checkpoint.map(block)))
        );
    }
    let unsupported = ProtocolRpcClient::new(Metadata(25), Reader, deployment()).unwrap();
    assert_eq!(
        unsupported.get_event_heads(36).unwrap(),
        Some((block(30), None))
    );
}
