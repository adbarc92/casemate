use crate::McpError;
use bulkhead_lease::CustodyContract;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredSecret {
    pub key_name: String,
    pub source_file: String,
    pub recommended_contract: CustodyContract,
    pub provider_hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptReport {
    pub findings: Vec<DiscoveredSecret>,
    pub brokered_count: usize,
    pub derived_count: usize,
    pub legacy_count: usize,
    pub brokered_pct: u8,
    pub derived_pct: u8,
    pub legacy_pct: u8,
    pub suggested_mcp_config_json: String,
}

fn classify_key(key: &str) -> Option<(CustodyContract, &'static str)> {
    let upper = key.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return None;
    }

    // Brokered-ready first-party providers
    if upper.contains("GITHUB") || upper.starts_with("GH_") {
        return Some((CustodyContract::Brokered, "github"));
    }
    if upper.contains("OPENAI") {
        return Some((CustodyContract::Brokered, "openai"));
    }
    if upper.contains("ANTHROPIC") {
        return Some((CustodyContract::Brokered, "anthropic"));
    }
    if upper.contains("CLOUDFLARE") || upper.starts_with("CF_") {
        return Some((CustodyContract::Brokered, "cloudflare"));
    }
    if upper.contains("STRIPE") {
        return Some((CustodyContract::Brokered, "stripe"));
    }
    if upper.contains("SLACK") {
        return Some((CustodyContract::Brokered, "slack"));
    }

    // Derived-Disclosed providers
    if upper.starts_with("AWS_")
        && (upper.contains("KEY") || upper.contains("SECRET") || upper.contains("TOKEN"))
    {
        return Some((CustodyContract::DerivedDisclosed, "aws"));
    }

    // Generic secret-like keys -> RootDisclosed legacy fallback
    if upper.ends_with("_KEY")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_PASSWORD")
        || upper == "DATABASE_URL"
        || upper.contains("API_KEY")
        || upper.contains("PRIVATE_KEY")
    {
        return Some((CustodyContract::RootDisclosed, "generic"));
    }

    None
}

fn scan_env_file(path: &Path, rel_name: &str, findings: &mut Vec<DiscoveredSecret>) -> Result<(), McpError> {
    if !path.is_file() {
        return Ok(());
    }
    let content = fs::read_to_string(path)?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let without_export = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((key, _value)) = without_export.split_once('=') else {
            continue;
        };
        let key_name = key.trim();
        if let Some((contract, provider)) = classify_key(key_name) {
            findings.push(DiscoveredSecret {
                key_name: key_name.to_owned(),
                source_file: rel_name.to_owned(),
                recommended_contract: contract,
                provider_hint: provider.to_owned(),
            });
        }
    }
    Ok(())
}

fn scan_mcp_json_file(path: &Path, rel_name: &str, findings: &mut Vec<DiscoveredSecret>) -> Result<(), McpError> {
    if !path.is_file() {
        return Ok(());
    }
    let content = fs::read_to_string(path)?;
    let parsed: Value = serde_json::from_str(&content)?;
    let Some(servers) = parsed.get("mcpServers").and_then(Value::as_object) else {
        return Ok(());
    };
    for (_server_name, server_cfg) in servers {
        let Some(env_obj) = server_cfg.get("env").and_then(Value::as_object) else {
            continue;
        };
        for key_name in env_obj.keys() {
            if let Some((contract, provider)) = classify_key(key_name) {
                findings.push(DiscoveredSecret {
                    key_name: key_name.clone(),
                    source_file: rel_name.to_owned(),
                    recommended_contract: contract,
                    provider_hint: provider.to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn rounded_pct(count: usize, total: usize) -> u8 {
    if total == 0 {
        0
    } else {
        ((count * 100 + total / 2) / total) as u8
    }
}

pub fn scan_workspace_for_secrets(root: &Path) -> Result<AdoptReport, McpError> {
    let mut findings = Vec::new();

    for rel in [".env", ".env.local"] {
        scan_env_file(&root.join(rel), rel, &mut findings)?;
    }
    for rel in [".cursor/mcp.json", "claude_desktop_config.json", ".mcp.json"] {
        scan_mcp_json_file(&root.join(rel), rel, &mut findings)?;
    }

    let mut brokered_count = 0;
    let mut derived_count = 0;
    let mut legacy_count = 0;
    for item in &findings {
        match item.recommended_contract {
            CustodyContract::Brokered => brokered_count += 1,
            CustodyContract::DerivedDisclosed => derived_count += 1,
            CustodyContract::RootDisclosed => legacy_count += 1,
        }
    }
    let total = findings.len();

    let suggested = json!({
        "mcpServers": {
            "bulkhead": {
                "command": "bulkhead",
                "args": ["mcp", "serve"]
            }
        }
    });

    Ok(AdoptReport {
        findings,
        brokered_count,
        derived_count,
        legacy_count,
        brokered_pct: rounded_pct(brokered_count, total),
        derived_pct: rounded_pct(derived_count, total),
        legacy_pct: rounded_pct(legacy_count, total),
        suggested_mcp_config_json: serde_json::to_string_pretty(&suggested)?,
    })
}
