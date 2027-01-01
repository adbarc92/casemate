use anyhow::{anyhow, ensure, Context, Result};
use casemate_core::SecretString;
use reqwest::{redirect, Client, RequestBuilder, StatusCode, Url};
use serde::de::DeserializeOwned;
use std::time::Duration;

pub struct Remote {
    client: Client,
    base: Url,
    token: Option<SecretString>,
}

impl Remote {
    pub fn new(base: &str, token_env: Option<&str>) -> Result<Self> {
        let mut url = Url::parse(base).context("invalid broker URL")?;
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        ensure!(
            url.scheme() == "https" || (url.scheme() == "http" && loopback),
            "use HTTPS for non-loopback brokers"
        );
        ensure!(
            url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "broker URL must not contain credentials, query or fragment"
        );
        if !url.path().ends_with('/') {
            url.path_segments_mut()
                .map_err(|_| anyhow!("invalid broker URL"))?
                .push("");
        }
        let token = if let Some(name) = token_env {
            ensure!(
                !name.is_empty() && !name.contains('='),
                "invalid token environment variable name"
            );
            let raw = SecretString::new(
                std::env::var(name).map_err(|_| anyhow!("missing bearer token in {name}"))?,
            );
            ensure!(!raw.expose().trim().is_empty(), "empty bearer token");
            Some(raw)
        } else {
            None
        };
        let client = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            client,
            base: url,
            token,
        })
    }

    pub fn get(&self, path: &str) -> Result<RequestBuilder> {
        Ok(self.client.get(self.base.join(path)?))
    }
    pub fn post(&self, path: &str) -> Result<RequestBuilder> {
        Ok(self.client.post(self.base.join(path)?))
    }
    pub fn delete(&self, path: &str) -> Result<RequestBuilder> {
        Ok(self.client.delete(self.base.join(path)?))
    }

    pub async fn send<T: DeserializeOwned>(&self, mut request: RequestBuilder) -> Result<T> {
        if let Some(token) = &self.token {
            request = request.bearer_auth(token.expose().trim());
        }
        let response = request.send().await.map_err(reqwest::Error::without_url)?;
        // Do not echo an untrusted response body or pass extra fields to stdout.
        ensure!(
            response.status().is_success(),
            "broker returned HTTP {}",
            response.status()
        );
        response
            .json()
            .await
            .map_err(|_| anyhow!("invalid broker response"))
    }

    pub async fn health(&self) -> Result<(StatusCode, serde_json::Value)> {
        let response = self
            .get("healthz")?
            .timeout(Duration::from_secs(4))
            .send()
            .await?;
        let status = response.status();
        let body = match response.json().await {
            Ok(body) => body,
            Err(_) if status != StatusCode::OK => serde_json::json!({"status":status.as_u16()}),
            Err(_) => return Err(anyhow!("invalid health JSON")),
        };
        Ok((status, body))
    }
}
