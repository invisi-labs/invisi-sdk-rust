# invisi-sdk-session

Version `1.2.3`. Wallet inventory, synchronization, reservations, history, encrypted storage and recovery. Depends on SDK, RPC and primitives; protocol is direct because public session interfaces expose its canonical DTOs. Proving is accessed through SDK.

See the [workspace documentation](https://github.com/invisi-labs/invisi-sdk-rust) for usage. Licensed under Apache-2.0.

## Shared public history

`PublicHistory` separates deployment-wide public discovery from encrypted account inventory. A scope binds chain ID, protocol address, runtime code hash and deployment block; it contains no owner or detection key. `PublicHistoryStore` reuses `AtomicRecords`; built-in memory and SQLite adapters support the atomic batch writes/deletes required for bounded physical storage. SQLite `SQLiteRecords::open_public(path)` uses `invisi_public_history_records` in the same database as the separate private records table.

```rust,no_run
# use std::sync::Arc;
# use invisi_sdk_session::{session::*, public_history::*};
# fn composition(source: Arc<dyn SessionSource>, scope: PublicHistoryScope, invisi: invisi_sdk_session::sdk::Invisi, wallet: invisi_sdk_session::sdk::Wallet) -> Result<()> {
let public = Arc::new(PublicHistory::new(
    Arc::new(PublicHistoryStore::new(
        Arc::new(MemoryAtomicRecords::default()), Retention::default(),
    )?), scope, source.clone(),
)?);
let private = Arc::new(RecordWalletStore::new(
    Arc::new(MemoryAtomicRecords::default()), [7; 32], // host storage encryption key
)?);
let session = WalletSession::connect(invisi, wallet, private, source, "application")?
    .with_public_history(public.clone())?;
public.sync(PublicSyncOptions::default(), &CancellationToken::default())?;
# Ok(()) }
```

Share the same public store instance across accounts. `PublicHistory::sync` downloads and validates public data without a wallet. `WalletSession::scan_with_receipts` privately scans retained pages using the injected native decryptor. Account B reuses A's canonical receipts and keeps independent coverage. Without explicit injection, sessions using the same `Invisi` chain instance and a `ProtocolRpcClient` share an ephemeral cache. Custom sources expose `runtime_code_hash` to opt into this default or inject an explicit history instance.

The public cache defaults to 128 MiB, 4096 pages and 8 MiB per page. Pages contain at most 256 headers. Retention keeps the highest blocks, including during reverse backfill; evicted payloads can be downloaded again. Coverage describes completed validation, including empty ranges, and survives eviction independently of retained payloads. Oversized pages return an error asking the caller to reduce page size. Page insertion, metadata publication and eviction deletes share one atomic storage transaction, so rejected generations cannot leave orphan payload rows.

Downloads sharing a store serialize and reuse overlapping retained pages. Cancellation of one subscriber does not cancel another subscriber's download; blocking source calls finish before that caller observes cancellation. Independently opened stores/processes use revision CAS for consistency without network request coalescing. Sources must provide canonical receipt/header data and enforce the deployment's runtime-code identity.

## Account scanning and status

`session.scan(decryptor, ScanOptions::default())` first catches up the most recent uncovered head, then processes descending historical pages to deployment. Each page atomically commits inventory and independent private coverage. `scan_with_progress` reports committed page boundaries; returning an error or cancelling preserves earlier committed pages, and a restart resumes actual gaps. `refresh`/`PendingWalletRefresh::decrypt` remain available for explicit range and staged-decryption integrations.

Use `WalletSession::with_trusted_compact_sync(transport, deployment)` to route compact scans, inventory checks and unresolved delivery retries through one trusted Protocol RPC. The transport must serve the pinned protocol deployment. Batch requests disclose which reads belong together. An error leaves unverified intervals pending without a public EVM fallback. Bind a shared page cache after selecting the transport and share it only within that endpoint. Initial connection uses the readers supplied to `connect`, so use trusted readers during startup as well if direct node access is unavailable. Explicit receipt scans and payment preparation retain the original readers.

Use `preview_transfer_fee` or `preview_shield_fee` for read-only estimates. These use retained facts where possible and prefer the configured trusted provider for missing reads. The result contains local gas, proof capacity and the unsigned intent for the broadcaster estimate. It does not reserve notes or create a resumable operation. Resolve recipients again and prepare a new operation before authorizing payment.

With `ProtocolRpcClient` and an explicitly trusted `TrustedProvider`, online `scan` and `scan_with_progress` use `invisi_getEvents`. Independent providers keep receipt-backed discovery by default. Choose `scan_compact` or `scan_compact_with_progress` explicitly to use compact discovery with an independent reader. The default `trusts_compact_events()` is false.

For custom `SessionSource` adapters, delegate `compact_scanner`, `compact_heads` and `compact_memberships` to the client's `event_scanner`, `get_event_heads` and `get_event_memberships`. These methods let a local reader behind the service verify a bounded prefix. After a compact scan, `scan_status()?.indexed_height` reports the authenticated target up to the local head. The encrypted wallet retains the height and hash of the authenticated target across restarts, cache replacement and receipt prefetch. A lower requested height or a lagging index leaves the higher target in place while its branch remains canonical. A first compact request from a receipt wallet retains this target even if the page has no coverage or the requested start lies above the index. Only processed intervals contribute to coverage. Compact scans keep the offline receipt checkpoint separate. `chain_height` records the local head.

A compact scan requests up to 1,000,000 heights at a time. `ScanOptions.page_size` limits changed heights per private commit to 1–256. The scanner keeps transaction fragments together, applies complete heights chronologically within each commit and records the actual inclusive coverage. A fully covered empty interval requires one discovery commit. An existing wallet can also record a new authenticated target before the first page arrives. The scanner can automatically recover an invalid continuation up to twice, keeping previously committed intervals and restarting any unfinished block. Unrecovered RPC errors and invalid evidence abort the scan. Earlier verified commits survive. No automatic switch to receipt discovery occurs on errors.

Compact discovery targets the authenticated `indexed_height` within the local chain head. `scan_status()?.finalized_height` is a separate rollback checkpoint verified against native finality. A page boundary, cursor, empty response or legacy cached endpoint cannot establish finality. Receipt-backed progress retains its existing target.

For example, when the index reaches 33 and native finality reaches 27, continuous wallet coverage through 33 with a matching hash and no pending Credit replay is synced. Heights 28–33 can still change. A gap at 16 or a response ending at 27 leaves work outstanding. A lagging replica cannot shorten a higher target that is still canonical. Keep polling periodically to discover new heights.

Before advancing the checkpoint, the SDK checks the old branch. A confirmed fork above the last verified checkpoint trims public and private coverage after it, preserves earlier gaps, removes detached discoveries and refreshes Note consumption and Credit state. If no checkpoint exists, recovery rediscovers from deployment. A conflict at or below a verified checkpoint stops the scan. Transport failures never establish a fork. Wallets sharing the cache detect the rollback on their next read. Each wallet clips its ranges at its own verified checkpoint. Changing caches cannot substitute a different hash at that boundary. Custom paged stores must implement `commit_compact_rewind` atomically.

Recovery checks archived and active payments before the first replacement page commits. An ordinary scan also checks payment outcomes beyond the last discovery endpoint. The encrypted wallet indexes these by block, including when the store has archived the corresponding operations. The first online scan of an older wallet builds this index. If the reader falls behind an expiry decision, the wallet restores the reservation until it can check that block again. It preserves externalized payment identity, calldata, journal entries and input locks. When a reversed outcome and a later draft share an input, abandoning the draft leaves the earlier payment reserved. An offline rebuild retains unresolved branch evidence and blocks retries until online verification. After a compact rollback, a missing broadcaster acknowledgment permits reconciliation only, even if the authorization predates the fork. Without a rollback, explicit recovery of the original frozen idempotent request remains available. Reconcile the original transaction or broadcaster submission before releasing its inputs.

A response with no coverage and no cursor never fills a gap. An automatic poll immediately after a verified compact endpoint can return the unchanged revision with no discovery callback. Older gaps and pending Credit replay still get a turn. If no work can advance and there is no verified adjacent endpoint for an automatic poll, the call returns `Err(COMPACT_HISTORY_PENDING.into())`. Before the first successful reset page, the previous discoveries stay in place except for any independently verified rollback.

Detection and authenticated decryption run locally. The scanner requests membership only for owned outputs and recovered Credit successors. Independent readers additionally check matching transactions against real canonical receipts. Tracked operations and unresolved delivery retries always use actual receipts. Compact scans persist public coverage separately from the receipt and membership cache. To prepare offline data, use `PublicHistory::sync`. The encrypted account and `scan_status()` retain a `compact_history` flag across restarts. `scan_status_with_receipts()` reports that account as needing a rebuild. Switching to `scan_with_receipts`, offline scanning or receipt-backed `refresh` requires `reset: true`. For a reset, omit `ScanOptions.from_block` or specify the protocol deployment height. The first processed page can still be near the tip. The first successful receipt-backed commit replaces the old discovery ranges and clears the flag. Both discovery methods commit the new recovery boundary with the first replacement page. A reset retains the wallet's verified finality checkpoint. After an offline scan the next online scan checks private endpoints independently of the public cache before extending coverage. An offline append needs a matching cached endpoint or a directly linked child header. A failed first commit keeps the prior inventory intact. Proof of completeness requires an independent comparison of all relevant contract logs, including apparently empty intervals.

For compact discovery the SDK selects a root no later than the indexed and locally known heads and verifies it at the live observation. A recent retained root can authenticate an old output without advancing discovery beyond the processed interval. Known Note nullifiers and Credit revocation/consumption are refreshed against the current primary head, even when the indexer lags or the page has no candidates. Empty pages advance coverage without invoking detect or decrypt. Reverse Credit discovery persists replay start, target, through and revision. After backfill, successors are recovered in chronological order. Required parents remain active while replay is pending or discovery trails the live consumption check, even with a zero recent-record limit. A request for an earlier snapshot cannot clear a later replay obligation. `retry_unresolved` can recover older parents and requeue their successors.

A fresh compact scan starts at the newest missing height and works backward. With existing coverage, it first scans any new tail forward, then fills the remaining gaps from newest to oldest. Suggestions describe entire gaps. Until the first page commits, recent progress uses the first planned RPC window of up to 1,000,000 heights. The first committed page sets the actual boundary. Earlier gaps remain in historical recovery. A verified rollback discards the boundary when no stable checkpoint survives, or clips it to the start of the affected suffix.

`scan_status()` returns recovery start/boundary, known/indexed heads, maximum scanned height, contiguous fully scanned height, missing/suggested ranges, next action and exact block progress for recent, recovery and overall ranges. Ratios are truncated to four decimals; empty denominators yield `None`. `scan_complete` describes block coverage. `is_synced` additionally requires no pending Credit replay; unresolved deliveries independently keep `asset_completeness` unknown. Status reads small encrypted metadata with `RecordWalletStore`.

`funds_status(token)` independently reports fresh unspent, unreserved known funds; a historical gap does not freeze verified current Notes. Invalidated, spent, reserved or stale inputs do not contribute to spendable funds. Transaction preparation validates membership and identity using retained canonical facts when available; live submission validates current eligibility.

Public generation changes fence private snapshots, preparation and commits. Compact scans recover the reversible suffix automatically after a verified fork. Receipt-backed recovery of invalidated inventory and switching from compact discovery to receipt auditing require an explicit scan with `ScanOptions { reset: true, ..Default::default() }`. Rebuilds preserve in-flight payment identities and reservations.

## Native delivery boundary

`DeliveryDecryptor::detect` receives a batch of `DetectionCandidate`: clue, chain/protocol/token/commitment context, owner and funds/owner/spender role. Detection keys stay native. The default implementation considers every candidate; an explicit `false` skips it. The existing decrypt methods remain source compatible. Native integrations can override `decrypt_note_outcome` and `decrypt_credit_outcome` to return `Plaintext`, explicit `NonRecipient` or `AuthenticationFailed`.

Ambiguous authentication is persisted in encrypted per-record unresolved storage and scanning continues; asset completeness stays unknown until retry succeeds. Locked wallets, cancellation, expiry, wrong accounts and invalid authenticated plaintext are operational errors: return `Err`, which aborts the page without advancing coverage. Never translate arbitrary errors into nonrecipient results. Authenticated plaintext still passes commitment, recipient and context validation before inventory changes.

The existing C ABI and wallet wire requests are unchanged. Native `wallet.detect` still accepts clue batches; a host adapter validates and binds the complete `DetectionCandidate` context around that call. AEAD failures now return `WALLET_AUTHENTICATION_FAILED`, which the adapter maps to `AuthenticationFailed`; only explicit `WALLET_NOT_RECIPIENT` maps to `NonRecipient`. Other native error codes abort the account batch. No detection/viewing keys are exported by shared history.

## Bounded private history

Use `RecordWalletStore` for normal applications. It encrypts each asset, operation and unresolved delivery independently, authenticates manifest/row identity and revision, and performs guarded atomic writes. Active inputs, in-flight journals, reservations and required Credit parents remain hot; by default only 128 terminal records per kind remain hot. Cold history stays in the encrypted archive and survives reopen. Existing encrypted blob states migrate on the next successful write; `EncryptedWalletStore` remains available for explicit legacy blob compatibility.

`session.history_page(direction, after, limit, token)` returns projected incoming or outgoing business entries with revision, checked-through, invalidated, archived and canonical metadata. Active and archived rows are `current` only within the observed public-history generation. Invalidated rows are `unknown`. The first commit of a reset fences older archived Notes and Credits as `unknown` until rediscovery. The operation journal keeps its own status and reservations. Both full and paged history fence public generation and wallet revision before returning. `record_page` / `record_page_filtered` expose bounded low-level inventory rows. Cursors bind account, selected kind, token, generation and revision; restart after changes. A filtered page may be empty and still have a continuation. `history(token)` is the explicit full business view. Hosts own database lifecycle, export and deliberate deletion.

`Operation::abandon` / `WalletSession::abandon_operation` release only unexternalized local operations and persist terminal `Failed` status. Exported proofs, calldata and broadcast operations retain their reservations until canonical reconciliation.

See [`examples/05-session/restore.rs`](../../examples/05-session/restore.rs) for persistent shared public and encrypted private storage in one SQLite database. The example's application decryptor is an integration point and deliberately returns an operational error until the host implements it.

For offline recovery, first synchronize public history online, then call `scan` with `ScanOptions { offline: true, ..Default::default() }`. Retained public pages include canonical insertion positions and full Merkle paths. Offline scanning reads authenticated storage and uses these cached proofs without RPC; an evicted page must be synchronized online again. It advances account discovery but clears current spent-state freshness, does not replay missing Credit successors through the network, and cannot claim spendable funds. An online scan refreshes known inputs and finishes queued chronological Credit replay. Offline discovery alone does not create a preparation snapshot.

Custom `SessionSource` implementations must implement `known_root(tree, root, block)` using the independent canonical chain before their public membership proofs can be cached. The default rejects this capability; a self-consistent Merkle path alone is insufficient. The built-in `ProtocolRpcClient` checks the on-chain `rootHistory` mapping at a canonically bound block. Offline scans reject cached membership proofs issued after the explicitly selected target snapshot; synchronize an appropriate range online when only a later proof is retained. `funds_status` performs no RPC and describes freshness against the latest cached public head (or private observation when no public head exists); submission remains the current-chain authority.

`Operation::confirmation()` observes the operation's stored transaction hash through the independent chain reader. It does not change journal state, generation, locks, or reservations, and remains usable for completed operations. A missing hash yields pending. Native finality is optional on custom `ChainState` implementations and defaults to unsupported; `RpcChainState` with `EthereumChain` reads actual native tags and canonical receipts.

Encrypted stores keep an instance-local authenticated plaintext cache bounded to 512 records and 8 MiB of ciphertext/plaintext weight. Current ciphertext, revision, scope and manifest checks remain authoritative; returned state is detached, and cached plaintext is zeroized on eviction or store drop. Repeated wallet validation is reused only when the entire detached state has the same fingerprint; public-history generation fencing still runs on every snapshot. Neither cache is persisted.


## Offline transaction preparation

Normal online private refresh retains a typed preparation snapshot inside encrypted wallet storage: deployment pins, the genuine canonical block, verified Note/Credit paths and roots, observed consumption and scoped Credit grant status, and the wallet funding nonce. Existing valid paths and same-block facts are reused; changed or expired roots refresh only affected paths. Snapshot capture shares the inventory CAS and checks canonical identity and public-history generation before commit.

`RpcChainState::new` eagerly validates the chain online. For fully offline process startup, use an existing configured adapter or the existing public `RpcChainState { chain, deployment }` initializer with locally pinned deployment configuration; session reconnect validates those pins against the encrypted snapshot. Live submission still validates the chain through `snapshot`.

After reopening the encrypted store, existing `prepare_transfer`, `prepare_shield` and all four Credit preparation methods automatically reuse these facts. Local wallet authorization, EOA funding/revocation signatures, proving with local artifacts and final `operation.calldata(caller)` export can run without chain or Protocol RPC access. A missing fact falls back to ordinary online preparation; unsupported nonce readers retain online-only behavior. New tokens, previously unobserved grant IDs and third-party funding may require an online refresh. Creation freezes its random grant ID and shared key before cached preparation, so online fallback and quote retries keep the same values. Credit draws use the later of local construction time and cached block time for usage periods, while preserving the original canonical anchor in the saved operation. That construction period is a candidate only: first submission rechecks fresh canonical chain time and rejects a changed UTC day/month.

`operation.submission_validation_pending()` reports that exported calldata still requires live checks. External senders must call `operation.validate_submission(caller)` immediately before sending. The live gate verifies deployment/canonical identity, deadlines and usage period, funding nonce/signature, root acceptance, input consumption, Credit grant status and payer balances/allowances. Managed Broadcaster submission performs its live gate automatically. Cached facts never establish that a transaction is currently safe to submit. Saved operations retain their preparation facts across restarts; restoring a proof verifies it locally rather than proving or requesting authorization again.

Broadcaster quotation starts at the SDK client:
`client.quote(&mut operation, chain.clone(), &options)?` accepts both managed
Note and Credit operations. It freezes fees before authorization/proving and
commits the quote and any scheduling capability through the encrypted Store.
A successful quote advances the operation generation; a failed quote preserves
the previous journal and reservations. Use the original local operation ID to
resume, and the Broadcaster-returned opaque ID to query remote status.


For signature funding, `session.prepare_shield_with_signature_funding(options, sdk::SignatureFundingNonce::Current)?` selects the live payer nonce before the journal records the operation. The Transfer equivalent takes the same nonce choice. For owner-funded Credit fees, an unsigned operation can pin a gross budget with `operation.with_broadcaster_fee_budget(gross_budget)?`.

After a private operation's main proof and any funding signature, call `operation.ready()?` to finalize a signed relay quote that requires Source evidence. A failed Source proof leaves the main proof and reservations in the journal. Resume with the main-proof verifier to retry finalization. A new submission requires the finalized packet. An attempted packet retains its original relay, calldata, member proof and sidecars across recovery.

A known submission ID permits a status lookup. A known transaction hash permits reconciliation. For a lost acknowledgment with neither identifier, the SDK checks the original authorization and wallet branch before retrying the frozen request. The handoff also checks public cache metadata for conflicting endpoints and adjacent parent hashes, including when a replacement cache reuses the same generation. A verified fork disables retries even after switching to receipt discovery. A standalone Shield with no wallet history or private inputs keeps its original idempotent recovery path. A standalone custom reader with live access deliberately disabled can implement `SessionSource::is_offline` to permit exact recovery without shared history or outstanding branch checks. Its default is `false`. A transport failure must never enable this mode.

A managed first send compares the wallet revision after its journal write and checks the live network immediately before transport. An overlapping wallet write or retirement of the original initialized chain receipt stops the send and preserves the exact packet and input reservations for recovery. In-process wallet sessions and built-in stores observe writes across handles sharing a backing store and scope. A custom wallet store that accepts direct host writes must hold `self.begin_mutation(scope)?` until each write finishes. Separate custom adapters over the same backing store must return the same `mutation_identity()`. Out-of-process writers require coordination by the host.

## Host transaction submission

`WalletSession::send_transaction(&mut target, &sender, SessionTransactionOptions { caller, gas_limit })`
accepts a raw `TransactionCall` or a managed `Operation`. The host implements `TransactionSender`
(address, chain ID, standard transaction send); the SDK stores no EVM account keys. Gas must be
explicit and positive, and the host address/chain must match the caller and session context.
Managed calls validate the live submission, enforce session/store/worker ownership, persist
externalization before sending exactly once, and persist the returned hash. Send failures retain
reservations. A `TransactionSendError.transaction_hash` identifies a known sent transaction after
host uncertainty or a journal save failure: resume, track that hash and reconcile instead of resending.
Raw calls are sent unchanged and return the host hash; hosts own their tracking.

The SDK `BroadcasterClient` owns `quote`, `submit` and `cancel` for Note/Credit preparations and
managed operations. Managed cancellation persists the relay acknowledgement before independent
canonical reconciliation and reservation release. Retrying after canonical outages uses that durable
acknowledgement without requiring relay availability. No second release call is needed.

### Explicit collection

`session.import_notes(&[NoteInput])` authenticates known Note openings, current
membership and nullifier state without a discovery scan. Imports use the encrypted
store's revision CAS and preserve existing spent flags, reservations and journals;
they advance the observation anchor without claiming discovery coverage. Supplied
input path/root fields are ignored; authenticated current paths are obtained from
the session source using the opening and tree position.
Existing `import_note(input, transaction)` remains available for receipt-based imports.

`session.prepare_collection(token, recipient, &commitments, CollectionOptions { deadline })`
freezes exactly the selected available Notes into a withdrawal of their full sum,
without public funding, private outputs or automatic change. Zero deadline uses
construction time plus 300 seconds. Duplicate, spent, reserved, missing and wrong-token selections
are rejected. To pay a broadcaster from that withdrawal, select
`sdk::BroadcasterFeeSource::Payout` and set `BroadcasterOptions::max_fee_amount`.
The frozen gross sum is retained across quote rounds; the final net withdrawal must
remain positive and still requires owner authorization.

Confirmed tracked Source recovery sends a replacement proof through historical `provenance_submitSourceProof` after authenticating the frozen transaction and mined locator. This permits proof delivery after the original native deadline without rebuilding or rebroadcasting the payment. Accepted replacement evidence, generation, tracking ID and mined locator are persisted before polling, so a tracking outage resumes from that acknowledgement. Initial tracked preparation still uses strict pre-send evaluation; unseen, pending and unconfirmed reorged transactions cannot use historical delivery. Custom `RecoveryService` adapters must implement `submit_source_proof` for this capability (the default returns an unavailable-capability error).

## Contributing

See the [contribution guidelines](../../README.md#contributing) for issues, pull requests, validation, and handling sensitive material.
