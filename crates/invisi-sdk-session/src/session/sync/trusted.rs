//! Keep both compact readers on one pinned transport without routing payments through it.
use super::*;
use std::borrow::Cow;

type QuoteReader =
    dyn Fn(&[(u64, B256)], &[B256]) -> Result<sdk::PreparationSnapshot> + Send + Sync;
pub(in crate::session) struct TrustedSync {
    pub(in crate::session) preview: Box<QuoteReader>,
    chain: Arc<dyn sdk::ChainState>,
    source: Arc<dyn SessionSource>,
}

struct Shared<T>(Arc<T>);
impl<T: RpcTransport> RpcTransport for Shared<T> {
    fn send(&self, request: &serde_json::Value) -> rpc::Result<serde_json::Value> {
        self.0.send(request)
    }
}

impl WalletSession {
    /// Trust one Protocol RPC for compact discovery, inventory, delivery recovery and fee previews.
    /// Batched reads reveal their association to this service. Explicit receipt
    /// scans and payment preparation retain the caller's original readers.
    pub fn with_trusted_compact_sync<T: RpcTransport + 'static>(
        mut self,
        transport: T,
        deployment: rpc::ProtocolDeployment,
    ) -> Result<Self> {
        let transport = Arc::new(transport);
        let reader = || {
            rpc::TrustedProvider::new(Shared(transport.clone()), deployment.clone())
                .map(|p| p.with_batched_calls())
                .map_err(|e| e.to_string())
        };
        let source =
            ProtocolRpcClient::new(Shared(transport.clone()), reader()?, deployment.clone())
                .map_err(|e| e.to_string())?;
        if source.context() != self.scope.context
            || source.deployment_start() != self.source.deployment_start()
            || source.runtime_code_hash() != self.source.runtime_code_hash()
        {
            return Err("trusted sync deployment mismatch".into());
        }
        let chain = Arc::new(sdk::RpcChainState {
            chain: reader()?,
            deployment,
        });
        self.trusted_sync = Some(Arc::new(TrustedSync {
            chain: chain.clone(),
            preview: Box::new(move |roots, spent| chain.preview_note_facts(roots, spent)),
            source: Arc::new(source),
        }));
        // A scheduling hint or cached page must not cross a trust boundary.
        Ok(self.with_compact_cache(Arc::new(CompactPageCache::default())))
    }

    pub(in crate::session) fn sync_view(&self) -> Cow<'_, Self> {
        let Some(readers) = &self.trusted_sync else {
            return Cow::Borrowed(self);
        };
        let mut view = self.clone();
        view.trusted_sync = None;
        view.source = readers.source.clone();
        view.invisi.chain = readers.chain.clone();
        Cow::Owned(view)
    }
}
