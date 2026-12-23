//! Direct, DNS-pinned deploy-target and typed HTTP capability adapters.

mod cloudflare;
mod fly;
mod http_capability;
mod redaction;
mod sync_dispatch;
mod transport;

pub use cloudflare::{sync_cloudflare_pages, sync_cloudflare_worker};
pub use fly::sync_fly_secrets;
pub use http_capability::{execute_http_capability, HttpCapabilityConfig};
pub use sync_dispatch::{execute_target_sync, AdapterEndpointConfig, ResolvedTargetSecrets};
