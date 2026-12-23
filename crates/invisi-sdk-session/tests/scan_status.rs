use alloy_primitives::{Address, B256};
use invisi_sdk_session::rpc::CanonicalBlock;
use invisi_sdk_session::{public_history::*, session::scan_status, session::WalletState};
fn block(n: u64) -> CanonicalBlock {
    CanonicalBlock {
        number: n,
        hash: B256::from(alloy_primitives::U256::from(n).to_be_bytes::<32>()),
        parent_hash: B256::from(
            alloy_primitives::U256::from(n.saturating_sub(1)).to_be_bytes::<32>(),
        ),
        timestamp: n,
    }
}
#[test]
fn actual_typescript_status_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../testdata/history-status.json")).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let input = &case["input"];
        let expected = &case["expected"];
        let number = |name: &str| input[name].as_str().unwrap().parse::<u64>().unwrap();
        let scope = PublicHistoryScope {
            chain_id: 1,
            protocol_address: Address::with_last_byte(1),
            runtime_code_hash: B256::with_last_byte(1),
            deployment_block: 100,
        };
        let mut state = WalletState::default();
        state.discovery_ranges = input["ranges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| CoverageRange {
                from_block: r[0].as_str().unwrap().parse().unwrap(),
                block: block(r[1].as_str().unwrap().parse().unwrap()),
            })
            .collect();
        state.discovery_through = Some(block(number("fully")));
        state.recovery_boundary = Some(number("boundary"));
        state.invalidated = input["invalidated"].as_bool().unwrap_or(false);
        state.credit_replay_from = input["replay"].as_str().map(|n| n.parse().unwrap());
        let history = PublicHistorySnapshot {
            revision: 0,
            generation: 1,
            scope_key: scope.key().unwrap(),
            coverage: vec![],
            pages: vec![],
            through: None,
            indexed_head: Some(block(number("indexed"))),
            known_head: Some(block(number("head"))),
            finalized_head: None,
            reorg_from: None,
        };
        let status = scan_status(
            &state,
            &history,
            &scope,
            input["unresolved"].as_u64().unwrap_or(0) as usize,
        );
        assert_eq!(
            status.scan_complete,
            expected["scanComplete"].as_bool().unwrap(),
            "{}",
            input["name"]
        );
        assert_eq!(status.is_synced, expected["isSynced"].as_bool().unwrap());
        assert_eq!(status.next_action, expected["nextAction"].as_str().unwrap());
        assert_eq!(
            status.asset_completeness,
            expected["assetCompleteness"].as_str().unwrap()
        );
        let progress = status.progress.unwrap();
        for (part, actual) in [
            ("recent", progress.recent),
            ("recovery", progress.recovery),
            ("overall", progress.overall),
        ] {
            let e = &expected["progress"][part];
            assert_eq!(
                actual.total_blocks,
                e["totalBlocks"].as_str().unwrap().parse::<u64>().unwrap()
            );
            assert_eq!(
                actual.scanned_blocks,
                e["scannedBlocks"].as_str().unwrap().parse::<u64>().unwrap()
            );
            assert_eq!(actual.ratio, e["ratio"].as_f64());
        }
    }
}

#[test]
fn compact_progress_windows() {
    let scope = PublicHistoryScope {
        chain_id: 1,
        protocol_address: Address::with_last_byte(1),
        runtime_code_hash: B256::with_last_byte(1),
        deployment_block: 100,
    };
    for h in [109u64, 1099, 1000100, 6000100] {
        let newest = h.saturating_sub(999999).max(100);
        let history = PublicHistorySnapshot {
            revision: 0,
            generation: 0,
            scope_key: scope.key().unwrap(),
            coverage: vec![],
            pages: vec![],
            through: None,
            indexed_head: Some(block(h)),
            known_head: Some(block(h + 20)),
            finalized_head: None,
            reorg_from: None,
        };
        // In-memory and reloaded summaries can both outlive their public cache.
        let mut stale = WalletState::default();
        stale.compact_history = true;
        stale.public_history_generation = Some(history.generation + 1);
        stale.discovery_through = Some(block(h));
        let unverified = scan_status(&stale, &history, &scope, 0);
        assert!(unverified.invalidated && !unverified.is_synced && !unverified.scan_complete);
        assert_eq!(unverified.next_action, "rebuild");
        assert_eq!(unverified.progress.unwrap().overall.scanned_blocks, 0);
        let cases = [
            (vec![], newest, vec![(100, h, "backward")]),
            (vec![(100, 100)], 101, vec![(101, h, "forward")]),
            (
                vec![(100, 102), (h, h)],
                103.max(newest - 1),
                vec![(103, h - 1, "backward")],
            ),
            (
                vec![(h, h)],
                100.max(newest - 1),
                vec![(100, h - 1, "backward")],
            ),
            (vec![(100, h)], h + 1, vec![]),
            (
                vec![(100, 105), (107, 108)],
                109,
                vec![(109, h, "forward"), (106, 106, "backward")],
            ),
            (
                vec![(100, 104), (106, h)],
                105,
                vec![(105, 105, "backward")],
            ),
            (vec![(103, h)], 100, vec![(100, 102, "backward")]),
        ];
        for (covered, start, order) in &cases {
            for rebuild in [false, true] {
                for saved in [None, Some(106)] {
                    let mut state = WalletState::default();
                    state.compact_history = true;
                    state.recovery_boundary = saved;
                    state.invalidated = rebuild;
                    for &(from_block, to) in covered {
                        state.discovery_ranges.push(CoverageRange {
                            from_block,
                            block: block(to),
                        });
                        if from_block == 100 {
                            state.discovery_through = Some(block(to));
                        }
                    }
                    let status = scan_status(&state, &history, &scope, 0);
                    let expected = if rebuild { &cases[0].2 } else { order };
                    assert_eq!(
                        status.recovery_boundary,
                        if rebuild {
                            newest
                        } else {
                            saved.unwrap_or(*start)
                        }
                    );
                    let actual: Vec<_> = status
                        .suggested_scan_ranges
                        .iter()
                        .map(|r| (r.from_block, r.to_block, r.direction.as_str()))
                        .collect();
                    assert_eq!(
                        &actual, expected,
                        "head={h} covered={covered:?} rebuild={rebuild} saved={saved:?}"
                    );
                    assert_eq!(status.is_synced, expected.is_empty());
                    let p = status.progress.unwrap();
                    assert_eq!(p.recent.total_blocks + p.recovery.total_blocks, h - 99);
                    assert_eq!(
                        p.recent.scanned_blocks + p.recovery.scanned_blocks,
                        p.overall.scanned_blocks
                    );
                }
            }
        }
    }
}
