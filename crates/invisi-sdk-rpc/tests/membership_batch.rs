use alloy_primitives::{Address, B256};
use invisi_sdk_rpc::rpc::*;
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
fn block() -> CanonicalBlock {
    CanonicalBlock {
        number: 10,
        hash: B256::with_last_byte(10),
        parent_hash: B256::with_last_byte(9),
        timestamp: 10,
    }
}
fn deployment() -> ProtocolDeployment {
    ProtocolDeployment {
        chain_id: "97".into(),
        protocol: ContractDeployment {
            address: Address::with_last_byte(1),
            runtime_code_hash: B256::with_last_byte(2),
            from_block: 1,
        },
        registry: None,
        broadcaster_registry: None,
    }
}
#[derive(Default)]
struct Counts {
    status: AtomicUsize,
    roots: AtomicUsize,
    known: AtomicUsize,
    paths: AtomicUsize,
    batch_sizes: std::sync::Mutex<Vec<usize>>,
    headers: AtomicUsize,
    chain_ids: AtomicUsize,
    reorg: AtomicBool,
    trusted_deployment: AtomicBool,
}
struct Chain(Arc<Counts>);
impl CanonicalChain for Chain {
    fn batch_compact_memberships(&self, pins: &ProtocolDeployment) -> bool {
        self.validates_deployment_on_block_read(pins)
    }
    fn validates_deployment_on_block_read(&self, pins: &ProtocolDeployment) -> bool {
        self.0.trusted_deployment.load(Ordering::SeqCst) && *pins == deployment()
    }

    fn block_by_tag(&self, _: FinalityTag) -> Result<Option<CanonicalBlock>> {
        panic!("membership and indexed-head queries must not request finality tags");
    }
    fn chain_id(&self) -> Result<u64> {
        self.0.chain_ids.fetch_add(1, Ordering::SeqCst);
        Ok(97)
    }
    fn block(&self, number: u64) -> Result<CanonicalBlock> {
        self.0.headers.fetch_add(1, Ordering::SeqCst);
        let mut b = block();
        b.number = number;
        b.hash = B256::with_last_byte(number as u8);
        b.parent_hash = B256::with_last_byte(number.saturating_sub(1) as u8);
        b.timestamp = number;
        if self.0.reorg.load(Ordering::SeqCst) {
            b.hash = B256::ZERO;
        }
        Ok(b)
    }
    fn code_at(&self, _: Address, _: Option<u64>) -> Result<Vec<u8>> {
        unreachable!()
    }
    fn call(&self, _: Address, _: &[u8], n: u64) -> Result<Vec<u8>> {
        assert_eq!(n, 10);
        self.0.known.fetch_add(1, Ordering::SeqCst);
        let mut out = vec![0; 32];
        out[31] = 1;
        Ok(out)
    }
}
struct Transport {
    counts: Arc<Counts>,
    tamper: bool,
    reorg: bool,
    bad_status: bool,
}
fn root() -> B256 {
    static ROOT: std::sync::OnceLock<B256> = std::sync::OnceLock::new();
    *ROOT.get_or_init(|| {
        let mut value = invisi_sdk_rpc::field::bytes_to_field(B256::with_last_byte(1).as_slice());
        let zero = invisi_sdk_rpc::field::bytes_to_field(B256::ZERO.as_slice());
        for _ in 0..TREE_DEPTH {
            value = invisi_sdk_rpc::poseidon::hash(&[value, zero]);
        }
        B256::from_slice(&invisi_sdk_rpc::field::field_to_bytes_be(value))
    })
}
fn anchor() -> Value {
    json!({"treeId":1,"root":root(),"leafCount":1,"block":block()})
}
impl RpcTransport for Transport {
    fn send(&self, q: &Value) -> Result<Value> {
        if let Some(batch) = q.as_array() {
            self.counts.batch_sizes.lock().unwrap().push(batch.len());
            return batch
                .iter()
                .rev()
                .map(|request| {
                    assert_eq!(request["method"], "invisi_getMembership");
                    self.send(request)
                })
                .collect::<Result<Vec<_>>>()
                .map(Value::Array);
        }
        let value = match q["method"].as_str().unwrap() {
            "invisi_getStatus" => {
                self.counts.status.fetch_add(1, Ordering::SeqCst);
                let head = json!({"status":"available","block":block()});
                json!({
                    "apiVersion":if self.bad_status {"v2"}else{"v1"},
                    "protocolVersion":"1",
                    "deployment":deployment(),
                    "indexedHead":block(),
                    "finality":{"latest":head,"safe":head,"finalized":head},
                })
            }
            "invisi_getNoteUpdates" => json!({"blockHash":block().hash,"notes":[]}),
            "invisi_getCreditTransitions" => json!([]),
            "invisi_getRoots" => {
                self.counts.roots.fetch_add(1, Ordering::SeqCst);
                json!([anchor()])
            }
            "invisi_getMembership" => {
                let n = self.counts.paths.fetch_add(1, Ordering::SeqCst);
                let mut siblings = vec![B256::ZERO; TREE_DEPTH];
                if self.tamper && n == 1 {
                    siblings[0] = B256::with_last_byte(2);
                }
                if self.reorg && n == 1 {
                    self.counts.reorg.store(true, Ordering::SeqCst);
                }
                json!({"anchor":anchor(),"leafIndex":0,"commitment":B256::with_last_byte(1),"siblings":siblings})
            }
            _ => unreachable!(),
        };
        Ok(json!({"jsonrpc":"2.0","id":q["id"],"result":value}))
    }
}
fn input() -> MembershipInput {
    MembershipInput {
        tree_id: 1,
        leaf_index: 0,
        commitment: B256::with_last_byte(1),
        root: None,
    }
}
#[test]
fn batch_shares_evidence_but_checks_every_path_and_fences_reorgs() {
    for (tamper, reorg, bad_status) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let counts = Arc::new(Counts::default());
        let client = ProtocolRpcClient::new(
            Transport {
                counts: counts.clone(),
                tamper,
                reorg,
                bad_status,
            },
            Chain(counts.clone()),
            deployment(),
        )
        .unwrap();
        let result = client.get_memberships(&[input(), input()], &block());
        if tamper || reorg || bad_status {
            assert!(result.is_err());
        } else {
            let proofs = result.unwrap();
            assert_eq!(proofs.len(), 2);
            assert_eq!(proofs[0].root, root());
            assert_eq!(counts.roots.load(Ordering::SeqCst), 1);
            assert_eq!(counts.known.load(Ordering::SeqCst), 1);
            assert_eq!(counts.paths.load(Ordering::SeqCst), 2);
            assert_eq!(counts.headers.load(Ordering::SeqCst), 2);
            assert_eq!(counts.chain_ids.load(Ordering::SeqCst), 2);
        }
        assert_eq!(counts.status.load(Ordering::SeqCst), 1);
    }
}
#[test]
fn discovery_status_reuse_is_page_local_and_keeps_path_and_reorg_checks() {
    for (trusted, tamper, reorg) in [
        (true, false, false),
        (false, false, false),
        (true, true, false),
        (true, false, true),
    ] {
        let counts = Arc::new(Counts::default());
        counts.trusted_deployment.store(trusted, Ordering::SeqCst);
        let client = ProtocolRpcClient::new(
            Transport {
                counts: counts.clone(),
                tamper,
                reorg,
                bad_status: false,
            },
            Chain(counts.clone()),
            deployment(),
        )
        .unwrap();
        let discovery = client.discover_public_history(1, 10).unwrap();
        let proofs = discovery.memberships(&[input(), input()], &block());
        assert_eq!(proofs.is_err(), tamper || reorg);
        assert_eq!(counts.paths.load(Ordering::SeqCst), 2);
        assert_eq!(
            counts.status.load(Ordering::SeqCst),
            if trusted { 1 } else { 2 }
        );
        if !tamper && !reorg {
            assert_eq!(proofs.unwrap().len(), 2);
            client.discover_public_history(1, 10).unwrap();
            assert_eq!(
                counts.status.load(Ordering::SeqCst),
                if trusted { 2 } else { 3 }
            );
        }
    }
}

#[test]
fn batch_cap_rejects_before_io() {
    let counts = Arc::new(Counts::default());
    let client = ProtocolRpcClient::new(
        Transport {
            counts: counts.clone(),
            tamper: false,
            reorg: false,
            bad_status: false,
        },
        Chain(counts.clone()),
        deployment(),
    )
    .unwrap();
    assert!(client
        .get_memberships(&vec![input(); 257], &block())
        .is_err());
    assert_eq!(counts.status.load(Ordering::SeqCst), 0);
}

#[test]
fn public_history_shares_one_root_read_across_more_than_256_paths() {
    let counts = Arc::new(Counts::default());
    let client = ProtocolRpcClient::new(
        Transport {
            counts: counts.clone(),
            tamper: false,
            reorg: false,
            bad_status: false,
        },
        Chain(counts.clone()),
        deployment(),
    )
    .unwrap();

    let proofs = client
        .get_public_history_memberships(&vec![input(); 257], &block())
        .unwrap();

    assert_eq!(proofs.len(), 257);
    assert_eq!(counts.known.load(Ordering::SeqCst), 1);
    assert_eq!(counts.paths.load(Ordering::SeqCst), 257);
    assert_eq!(counts.headers.load(Ordering::SeqCst), 2);
}

#[test]
#[ignore = "request-count and local wall-time benchmark; run with --ignored --nocapture"]
fn benchmark_membership_evidence() {
    for size in [1, 8, 32, 128, 256] {
        for batch in [false, true] {
            let counts = Arc::new(Counts::default());
            let client = ProtocolRpcClient::new(
                Transport {
                    counts: counts.clone(),
                    tamper: false,
                    reorg: false,
                    bad_status: false,
                },
                Chain(counts.clone()),
                deployment(),
            )
            .unwrap();
            let start = std::time::Instant::now();
            if batch {
                assert_eq!(
                    client
                        .get_memberships(&vec![input(); size], &block())
                        .unwrap()
                        .len(),
                    size
                );
            } else {
                for _ in 0..size {
                    client.get_membership(&input(), &block()).unwrap();
                }
            }
            let elapsed = start.elapsed();
            let status = counts.status.load(Ordering::SeqCst);
            let roots = counts.roots.load(Ordering::SeqCst);
            let known = counts.known.load(Ordering::SeqCst);
            let paths = counts.paths.load(Ordering::SeqCst);
            assert_eq!(status, if batch { 1 } else { size });
            assert_eq!(roots, status);
            assert_eq!(known, status);
            assert_eq!(paths, size);
            println!("memberships={size} batch={batch} status={status} roots={roots} known_root={known} paths={paths} indexed_and_contract_requests={} canonical_headers={} chain_ids={} local_us={}",status+roots+known+paths,counts.headers.load(Ordering::SeqCst),counts.chain_ids.load(Ordering::SeqCst),elapsed.as_micros());
        }
    }
}

#[test]
fn conflicting_explicit_roots_fail_before_io() {
    let counts = Arc::new(Counts::default());
    let client = ProtocolRpcClient::new(
        Transport {
            counts: counts.clone(),
            tamper: false,
            reorg: false,
            bad_status: false,
        },
        Chain(counts.clone()),
        deployment(),
    )
    .unwrap();
    let mut a = input();
    a.root = Some(B256::with_last_byte(1));
    let mut b = input();
    b.root = Some(B256::with_last_byte(2));
    assert!(client.get_memberships(&[a, b], &block()).is_err());
    assert_eq!(counts.status.load(Ordering::SeqCst), 0);
}

struct TwoLeaves;
fn two_leaf_proof(index: u32) -> (B256, Vec<B256>) {
    let leaf = B256::with_last_byte(index as u8 + 1);
    let mut path = vec![B256::ZERO; TREE_DEPTH];
    path[0] = B256::with_last_byte(2 - index as u8);
    let mut value = invisi_sdk_rpc::field::bytes_to_field(leaf.as_slice());
    for (level, sibling) in path.iter().enumerate() {
        let sibling = invisi_sdk_rpc::field::bytes_to_field(sibling.as_slice());
        value = if index >> level & 1 == 0 {
            invisi_sdk_rpc::poseidon::hash(&[value, sibling])
        } else {
            invisi_sdk_rpc::poseidon::hash(&[sibling, value])
        };
    }
    (
        B256::from_slice(&invisi_sdk_rpc::field::field_to_bytes_be(value)),
        path,
    )
}
impl RpcTransport for TwoLeaves {
    fn send(&self, q: &Value) -> Result<Value> {
        let (root, path) = two_leaf_proof(q["params"][1].as_u64().unwrap_or(0) as u32);
        let mut older = block();
        older.number = 9;
        older.hash = B256::with_last_byte(9);
        older.parent_hash = B256::with_last_byte(8);
        older.timestamp = 9;
        let anchor = json!({"treeId":1,"root":root,"leafCount":2,"block":older});
        let value = match q["method"].as_str().unwrap() {
            "invisi_getStatus" => {
                json!({"apiVersion":"v1","protocolVersion":"1","deployment":deployment(),"indexedHead":block()})
            }
            "invisi_getRoots" => {
                json!([anchor,{"treeId":1,"root":B256::with_last_byte(3),"leafCount":1,"block":block()}])
            }
            "invisi_getMembership" => {
                assert_eq!(
                    q["params"][2],
                    json!(root),
                    "every path must use a root covering highest leaf"
                );
                let index = q["params"][1].as_u64().unwrap();
                json!({"anchor":anchor,"leafIndex":index,"commitment":B256::with_last_byte(index as u8+1),"siblings":path})
            }
            _ => unreachable!(),
        };
        Ok(json!({"jsonrpc":"2.0","id":q["id"],"result":value}))
    }
}
#[test]
fn highest_leaf_sets_common_root_and_preserves_caller_order() {
    for indices in [[0, 1], [1, 0]] {
        let client =
            ProtocolRpcClient::new(TwoLeaves, Chain(Arc::new(Counts::default())), deployment())
                .unwrap();
        let inputs = indices.map(|index| MembershipInput {
            tree_id: 1,
            leaf_index: index,
            commitment: B256::with_last_byte(index as u8 + 1),
            root: None,
        });
        let proofs = client.get_memberships(&inputs, &block()).unwrap();
        assert_eq!(
            proofs.iter().map(|p| p.leaf_index).collect::<Vec<_>>(),
            indices
        );
        assert_eq!(proofs[0].root, proofs[1].root);
    }
}

#[test]
fn ethereum_bulk_headers_are_bounded_and_bind_every_returned_height() {
    struct Headers {
        batch_sizes: Arc<std::sync::Mutex<Vec<usize>>>,
        corrupt: bool,
    }
    impl RpcTransport for Headers {
        fn send(&self, request: &Value) -> Result<Value> {
            let requests = request.as_array().expect("expected an RPC batch");
            self.batch_sizes.lock().unwrap().push(requests.len());
            Ok(Value::Array(requests.iter().rev().map(|row| {
                let number = row["params"][0].as_str().unwrap();
                json!({
                    "jsonrpc": "2.0",
                    "id": row["id"],
                    "result": {
                        "number": if self.corrupt && number == "0x15" { "0x0" } else { number },
                        "timestamp": "0x1",
                        "hash": B256::with_last_byte(1),
                        "parentHash": B256::ZERO,
                    }
                })
            }).collect()))
        }
    }
    let numbers = (1..=23).collect::<Vec<_>>();
    for corrupt in [false, true] {
        let sizes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let chain = EthereumChain::new(Headers {
            batch_sizes: sizes.clone(),
            corrupt,
        });
        let blocks = chain.blocks(&numbers).expect("bulk headers supported");
        if corrupt {
            assert!(blocks.is_err());
        } else {
            assert_eq!(
                blocks
                    .unwrap()
                    .iter()
                    .map(|block| block.number)
                    .collect::<Vec<_>>(),
                numbers
            );
        }
        assert_eq!(*sizes.lock().unwrap(), [20, 3]);
    }
}

#[test]
fn trusted_compact_paths_use_bounded_batches_only_for_discovery() {
    for (len, expected) in [
        (1, vec![]),
        (20, vec![20]),
        (21, vec![20]),
        (256, [vec![20; 12], vec![16]].concat()),
    ] {
        let counts = Arc::new(Counts::default());
        counts.trusted_deployment.store(true, Ordering::SeqCst);
        let client = ProtocolRpcClient::new(
            Transport {
                counts: counts.clone(),
                tamper: false,
                reorg: false,
                bad_status: false,
            },
            Chain(counts.clone()),
            deployment(),
        )
        .unwrap();
        let inputs = vec![input(); len];
        assert_eq!(
            client
                .get_event_memberships(&inputs, &block())
                .unwrap()
                .len(),
            len
        );
        assert_eq!(counts.paths.load(Ordering::SeqCst), len);
        assert_eq!(counts.headers.load(Ordering::SeqCst), 2);
        assert_eq!(counts.chain_ids.load(Ordering::SeqCst), 0);
        assert_eq!(*counts.batch_sizes.lock().unwrap(), expected);
        assert_eq!(counts.roots.load(Ordering::SeqCst), 1);
        assert_eq!(counts.known.load(Ordering::SeqCst), 1);
        counts.batch_sizes.lock().unwrap().clear();
        // Ordinary preparation on the same reader does not disclose grouped inputs.
        client
            .get_memberships(&[input(), input()], &block())
            .unwrap();
        counts.trusted_deployment.store(false, Ordering::SeqCst);
        client
            .get_event_memberships(&[input(), input()], &block())
            .unwrap();
        assert!(counts.batch_sizes.lock().unwrap().is_empty());
    }
}

#[test]
fn compact_path_batch_rejects_corrupt_siblings_and_a_changed_branch() {
    for tamper in [true, false] {
        let counts = Arc::new(Counts::default());
        counts.trusted_deployment.store(true, Ordering::SeqCst);
        let client = ProtocolRpcClient::new(
            Transport {
                counts: counts.clone(),
                tamper,
                reorg: !tamper,
                bad_status: false,
            },
            Chain(counts.clone()),
            deployment(),
        )
        .unwrap();
        assert!(client
            .get_event_memberships(&[input(), input()], &block())
            .is_err());
        assert_eq!(*counts.batch_sizes.lock().unwrap(), [2]);
    }
}
