use crate::McpError;
use casemate_lease::CustodyContract;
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
            "casemate": {
                "command": "casemate",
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyResult {
    pub report: AdoptReport,
    pub backup_files: Vec<String>,
    /// Path to the installed Cursor configuration.
    pub written_mcp_config: String,
}

// Avoid writing through a redirected .cursor directory or copying a linked file.
fn check_target(path: &Path, directory: bool) -> Result<bool, McpError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(McpError::InvalidRequest("redirected Cursor path".into()));
        }
    }
    if (directory && !meta.is_dir()) || (!directory && !meta.is_file()) {
        return Err(McpError::InvalidRequest("unexpected Cursor path type".into()));
    }
    Ok(true)
}

/// Preserve the original, secret-bearing configuration before installing the broker.
pub fn apply_workspace_migration(root: &Path) -> Result<ApplyResult, McpError> {
    let dir = root.join(".cursor");
    let config = dir.join("mcp.json");
    let backup = dir.join("mcp.json.casemate.bak");
    let exists = check_target(&dir, true)? && check_target(&config, false)?;
    let report = scan_workspace_for_secrets(root)?;
    let suggested = report.suggested_mcp_config_json.as_bytes();
    let mut backup_files = Vec::new();

    if !exists {
        fs::create_dir_all(&dir)?;
    } else if fs::read(&config)? != suggested {
        // Exclusive creation also prevents overwriting the original on a retry.
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut original = fs::File::open(&config)?;
        let mut copy = options.open(&backup)?;
        std::io::copy(&mut original, &mut copy)?;
        copy.sync_all()?;
        backup_files.push(backup.to_string_lossy().into_owned());
    }
    if !exists || !backup_files.is_empty() {
        crate::write_atomic(&config, suggested)?;
    }
    Ok(ApplyResult {
        report,
        backup_files,
        written_mcp_config: config.to_string_lossy().into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_preserves_original_only_in_backup() {
        let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let config = root.join(".cursor").join("mcp.json");
        let backup = root.join(".cursor").join("mcp.json.casemate.bak");
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        let original = br#"{"mcpServers":{"old":{"env":{"GITHUB_TOKEN":"test-only-secret"}}}}"#;
        fs::write(&config, original).unwrap();

        let result = apply_workspace_migration(&root).unwrap();
        assert_eq!(result.report.brokered_count, 1);
        assert_eq!(Path::new(&result.written_mcp_config), config);
        assert_eq!(result.backup_files, vec![backup.to_string_lossy().into_owned()]);
        assert!(!format!("{result:?}").contains("test-only-secret"));
        let installed = fs::read_to_string(&config).unwrap();
        assert_eq!(installed, result.report.suggested_mcp_config_json);
        assert!(!installed.contains("test-only-secret"));
        assert!(apply_workspace_migration(&root).unwrap().backup_files.is_empty());
        fs::write(&config, b"{}").unwrap();
        assert!(apply_workspace_migration(&root).is_err());
        assert_eq!(fs::read(&config).unwrap(), b"{}");
        assert_eq!(fs::read(&backup).unwrap(), original);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn migration_creates_missing_cursor_config() {
        let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir(&root).unwrap();
        let result = apply_workspace_migration(&root).unwrap();
        assert!(result.backup_files.is_empty());
        assert_eq!(
            fs::read_to_string(root.join(".cursor/mcp.json")).unwrap(),
            result.report.suggested_mcp_config_json
        );
        fs::remove_dir_all(root).unwrap();
    }
}
