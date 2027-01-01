use axum::{
    body::Bytes,
    http::{HeaderMap, Method, Uri},
    response::{IntoResponse, Response},
    Router,
};
use casemate_adapters::*;
use casemate_core::{CanonicalPath, HostPattern, SecretString};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio::{net::TcpListener, sync::mpsc};

mod cases {
    mod capability;
    mod sync;
}

const HOST: &str = "adapter.localhost";

fn secret(value: &str) -> SecretString {
    SecretString::new(value.to_owned())
}

struct Call {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
}

impl Call {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

struct Mock {
    port: u16,
    calls: mpsc::UnboundedReceiver<Call>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Mock {
    async fn start(replies: Vec<Response>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, calls) = mpsc::unbounded_channel();
        let replies = Arc::new(Mutex::new(replies.into_iter()));
        let app = Router::new().fallback(
            move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| async move {
                tx.send(Call {
                    method,
                    uri,
                    headers,
                    body,
                })
                .unwrap();
                replies
                    .lock()
                    .unwrap()
                    .next()
                    .expect("unexpected HTTP call")
            },
        );
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { port, calls, task }
    }

    fn next(&mut self) -> Call {
        self.calls.try_recv().expect("missing HTTP request")
    }

    fn sync_config(&self) -> AdapterEndpointConfig {
        let base = format!("http://{HOST}:{}/", self.port);
        AdapterEndpointConfig::for_tests(
            base.clone(),
            base,
            vec![HostPattern::parse(HOST).unwrap()],
        )
    }

    fn http_config(&self) -> HttpCapabilityConfig {
        HttpCapabilityConfig {
            egress_policy: self.sync_config().egress_policy,
            port_override_for_tests: Some(self.port),
            https_only: false,
            allowed_path_prefixes: vec![CanonicalPath::parse("/v1").unwrap()],
            ..Default::default()
        }
    }
}
