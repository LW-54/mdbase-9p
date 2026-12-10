//! Walk-only combinator portals (`@sx` and `@q`) shared across collection directories
//! and sealed views.

use std::sync::{Arc, Weak};

use async_trait::async_trait;
use false9::{Error, Fid, Qid, Result as F9Result, Service};
use tokio::sync::RwLock;

/// Scoped context passed when walking into a directory's walk-only `@sx` or `@q` portal.
#[derive(Clone)]
pub struct PortalScope {
    /// Directory prefix relative to the backing service root (`""` for root, `"notes"` inside `/raw/notes`).
    pub dir_prefix: String,
    /// Backing service to read/write files through (e.g., `/raw` record facet or sealed `/inline`).
    pub over_service: Arc<dyn Service>,
}

/// Router implemented by `/srv/structex` and `/srv/query` to instantiate scoped portals.
#[async_trait]
pub trait PortalRouter: Send + Sync + 'static {
    /// Open a root fid for `@sx` scoped to `scope`.
    async fn open_sx_fid(&self, scope: &PortalScope) -> F9Result<Arc<dyn Fid>>;

    /// Open a root fid for `@q` scoped to `scope`.
    async fn open_q_fid(&self, scope: &PortalScope) -> F9Result<Arc<dyn Fid>>;
}

/// Shared late-bound hub enabling `@sx` and `@q` portals inside any service directory.
#[derive(Default)]
pub struct PortalHub {
    router: RwLock<Option<Weak<dyn PortalRouter>>>,
}

impl PortalHub {
    /// Construct an empty portal hub.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Bind the concrete portal router once `/srv/structex` and `/srv/query` are constructed.
    pub async fn set_router(&self, router: &Arc<dyn PortalRouter>) {
        *self.router.write().await = Some(Arc::downgrade(router));
    }

    /// Returns `true` if `component` names a walk-only portal (`@sx` or `@q`).
    #[must_use]
    pub fn is_portal_name(component: &str) -> bool {
        component == "@sx" || component == "@q"
    }

    /// Enter `@sx` or `@q` starting at `name` with remaining walk components `rest`.
    ///
    /// Returns `None` if `name` is not a portal name.
    pub async fn walk_portal(
        &self,
        name: &str,
        rest: &[String],
        scope: &PortalScope,
    ) -> Option<F9Result<(Vec<Qid>, Option<Arc<dyn Fid>>)>> {
        if !Self::is_portal_name(name) {
            return None;
        }
        let router = self.router.read().await.as_ref().and_then(Weak::upgrade);
        let Some(router) = router else {
            return Some(Err(Error::not_found(format!(
                "portal {name} is not active"
            ))));
        };
        let root_res = if name == "@sx" {
            router.open_sx_fid(scope).await
        } else {
            router.open_q_fid(scope).await
        };
        let root_fid = match root_res {
            Ok(f) => f,
            Err(e) => return Some(Err(e)),
        };
        let mut qids = vec![root_fid.qid()];
        if rest.is_empty() {
            return Some(Ok((qids, Some(root_fid))));
        }
        let Ok((mut tail_qids, dest)) = root_fid.walk(rest).await else {
            let _ = root_fid.clunk().await;
            return Some(Ok((qids, None)));
        };
        let _ = root_fid.clunk().await;
        qids.append(&mut tail_qids);
        Some(Ok((qids, dest)))
    }
}
