use crate::{AuthPlacement, CapabilityPack, PackError, PackOperation, PackRiskClass, PackTrustTier};
use serde_json::Value;
use std::collections::BTreeSet;
use url::Url;

const MINT_KEYWORDS: &[&str] = &[
    "token",
    "secret",
    "oauth",
    "session",
    "key",
    "credential",
    "login",
    "download",
    "logs",
];

const EXTERNAL_KEYWORDS: &[&str] = &[
    "comment",
    "review",
    "issue",
    "message",
    "post",
    "publish",
    "send",
    "webhook",
];

const SENSITIVE_FIELD_KEYWORDS: &[&str] = &[
    "token",
    "secret",
    "password",
    "key",
    "download_url",
    "signed_url",
    "credential",
];

/// Maximum OpenAPI input size accepted by the compiler (4 MiB) to prevent OOM DoS.
pub const MAX_OPENAPI_BYTES: usize = 4 * 1024 * 1024;

/// Deterministically compile an OpenAPI 3.x JSON document into a fail-closed `LocalCompiled` pack.
pub fn compile_openapi_json(pack_id: &str, openapi_json: &str) -> Result<CapabilityPack, PackError> {
    if openapi_json.len() > MAX_OPENAPI_BYTES {
        return Err(PackError::InvalidOpenApi("OpenAPI document exceeds 4 MiB limit"));
    }
    if pack_id.trim().is_empty() {
        return Err(PackError::InvalidPack("pack_id must not be empty"));
    }
    let root: Value = serde_json::from_str(openapi_json)?;
    let obj = root
        .as_object()
        .ok_or(PackError::InvalidOpenApi("root must be a JSON object"))?;

    let version = obj
        .get("info")
        .and_then(|v| v.get("version"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("0.1.0")
        .to_owned();

    let server_url_str = obj
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|s| s.get("url"))
        .and_then(Value::as_str)
        .ok_or(PackError::InvalidOpenApi("missing servers[0].url"))?;

    let parsed = Url::parse(server_url_str).map_err(|_| PackError::InvalidOrigin)?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(PackError::InvalidOrigin);
    }
    let host = parsed.host_str().ok_or(PackError::InvalidOrigin)?;
    if host.contains('*') {
        return Err(PackError::InvalidOrigin);
    }
    let origin = match parsed.port() {
        Some(port) => format!("https://{host}:{port}"),
        None => format!("https://{host}"),
    };

    let base_path = parsed.path().trim_end_matches('/');
    let paths_obj = obj
        .get("paths")
        .and_then(Value::as_object)
        .ok_or(PackError::InvalidOpenApi("missing paths object"))?;

    let mut operations = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for (raw_path, path_item) in paths_obj {
        let Some(item_obj) = path_item.as_object() else {
            continue;
        };
        let path_template = if base_path.is_empty() || base_path == "/" {
            raw_path.clone()
        } else {
            format!("{base_path}{raw_path}")
        };
        if !path_template.starts_with('/') {
            return Err(PackError::InvalidOpenApi("path template must start with /"));
        }

        let path_level_params = extract_params(item_obj.get("parameters"));

        for method_key in ["get", "head", "post", "put", "patch", "delete"] {
            let Some(op_val) = item_obj.get(method_key) else {
                continue;
            };
            let Some(op_obj) = op_val.as_object() else {
                continue;
            };

            let method = method_key.to_ascii_uppercase();
            let raw_id = op_obj
                .get("operationId")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| normalize_op_id(pack_id, method_key, &path_template));

            let op_id = if seen_ids.insert(raw_id.clone()) {
                raw_id
            } else {
                return Err(PackError::DuplicateOperation(raw_id));
            };

            let mut params = path_level_params.clone();
            for p in extract_params(op_obj.get("parameters")) {
                if !params.contains(&p) {
                    params.push(p);
                }
            }
            params.sort();

            let combined_lower = format!("{} {}", op_id.to_ascii_lowercase(), path_template.to_ascii_lowercase());
            let is_mint = MINT_KEYWORDS.iter().any(|kw| combined_lower.contains(kw));

            let (risk_class, step_up, denied_by_default) = if is_mint {
                (PackRiskClass::MintsCredential, true, true)
            } else if method == "DELETE" {
                (PackRiskClass::Destructive, true, false)
            } else if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
                let is_external = EXTERNAL_KEYWORDS.iter().any(|kw| combined_lower.contains(kw));
                if is_external {
                    (PackRiskClass::ExternalVisible, true, false)
                } else {
                    (PackRiskClass::Mutating, true, false)
                }
            } else {
                (PackRiskClass::ReadOnly, false, false)
            };

            let mut response_projection = extract_projection(&root, op_obj);
            if response_projection.is_empty() && !denied_by_default {
                // Fail-closed: if no safe schema fields can be derived, deny by default rather than exposing raw response.
                response_projection.push("id".to_owned());
            }

            operations.push(PackOperation {
                id: op_id,
                method,
                path_template: path_template.clone(),
                risk_class,
                step_up,
                denied_by_default,
                allowed_params: params,
                response_projection,
                deny_capability_urls: true,
            });
        }
    }

    if operations.is_empty() {
        return Err(PackError::InvalidOpenApi("no operations found in OpenAPI paths"));
    }

    let pack = CapabilityPack {
        id: pack_id.to_owned(),
        version,
        trust_tier: PackTrustTier::LocalCompiled,
        origin: origin.clone(),
        auth_placement: AuthPlacement::BearerHeader,
        operations,
    };
    pack.validate(&origin)?;
    Ok(pack)
}

fn normalize_op_id(pack_id: &str, method: &str, path: &str) -> String {
    let cleaned: Vec<String> = path
        .split('/')
        .filter(|seg| !seg.is_empty())
        .map(|seg| {
            seg.trim_matches(|c| c == '{' || c == '}')
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
                .collect::<String>()
        })
        .collect();
    format!("{pack_id}.{method}.{}", cleaned.join("."))
}

fn extract_params(params_val: Option<&Value>) -> Vec<String> {
    let Some(arr) = params_val.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|p| p.get("name").and_then(Value::as_str).map(ToOwned::to_owned))
        .collect()
}

fn is_sensitive_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_FIELD_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn extract_projection(root: &Value, op_obj: &serde_json::Map<String, Value>) -> Vec<String> {
    let Some(responses) = op_obj.get("responses").and_then(Value::as_object) else {
        return Vec::new();
    };
    let resp = responses.get("200").or_else(|| responses.get("201"));
    let Some(schema) = resp
        .and_then(|r| r.get("content"))
        .and_then(|c| c.get("application/json"))
        .and_then(|m| m.get("schema"))
    else {
        return Vec::new();
    };

    let mut paths = BTreeSet::new();
    collect_schema_paths(root, schema, "", 0, &mut paths);
    paths.into_iter().collect()
}

fn resolve_schema<'a>(root: &'a Value, schema: &'a Value) -> &'a Value {
    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str) {
        if let Some(ptr) = ref_str.strip_prefix('#') {
            if let Some(target) = root.pointer(ptr) {
                return target;
            }
        }
    }
    schema
}

fn collect_schema_paths(
    root: &Value,
    schema: &Value,
    prefix: &str,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth > 3 {
        return;
    }
    let resolved = resolve_schema(root, schema);
    let schema_type = resolved.get("type").and_then(Value::as_str);

    if schema_type == Some("array") {
        if let Some(items) = resolved.get("items") {
            let next_prefix = if prefix.is_empty() {
                String::new()
            } else {
                format!("{prefix}[]")
            };
            collect_schema_paths(root, items, &next_prefix, depth + 1, out);
        }
        return;
    }

    if let Some(props) = resolved.get("properties").and_then(Value::as_object) {
        for (prop_name, prop_schema) in props {
            if is_sensitive_field(prop_name) {
                continue;
            }
            let full = if prefix.is_empty() {
                prop_name.clone()
            } else {
                format!("{prefix}.{prop_name}")
            };
            let prop_resolved = resolve_schema(root, prop_schema);
            let prop_type = prop_resolved.get("type").and_then(Value::as_str);
            if prop_type == Some("object") && prop_resolved.get("properties").is_some() {
                collect_schema_paths(root, prop_resolved, &full, depth + 1, out);
            } else if prop_type == Some("array") {
                if let Some(items) = prop_resolved.get("items") {
                    let item_res = resolve_schema(root, items);
                    if item_res.get("properties").is_some() {
                        collect_schema_paths(root, item_res, &format!("{full}[]"), depth + 1, out);
                    } else {
                        out.insert(format!("{full}[]"));
                    }
                }
            } else {
                out.insert(full);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compiles_openapi_fail_closed_with_positive_projections() {
        let doc = json!({
            "openapi": "3.0.3",
            "info": { "title": "CRM", "version": "1.2.0" },
            "servers": [{ "url": "https://api.crm.example/v1" }],
            "paths": {
                "/customers/{id}": {
                    "get": {
                        "operationId": "crm.customer.read",
                        "parameters": [{ "name": "id", "in": "path" }],
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "id": { "type": "string" },
                                                "name": { "type": "string" },
                                                "api_key": { "type": "string" },
                                                "download_url": { "type": "string" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "delete": {
                        "operationId": "crm.customer.delete",
                        "responses": { "200": {} }
                    }
                },
                "/issues/{id}/comments": {
                    "post": {
                        "operationId": "crm.issue.comment",
                        "responses": { "201": {} }
                    }
                },
                "/auth/token": {
                    "post": {
                        "operationId": "crm.auth.token",
                        "responses": { "200": {} }
                    }
                }
            }
        });

        let pack = compile_openapi_json("crm", &doc.to_string()).unwrap();
        assert_eq!(pack.trust_tier, PackTrustTier::LocalCompiled);
        assert_eq!(pack.origin, "https://api.crm.example");
        assert_eq!(pack.version, "1.2.0");

        let read = pack.operation("crm.customer.read").unwrap();
        assert_eq!(read.risk_class, PackRiskClass::ReadOnly);
        assert!(!read.step_up && !read.denied_by_default);
        assert_eq!(read.response_projection, vec!["id", "name"]);

        let del = pack.operation("crm.customer.delete").unwrap();
        assert_eq!(del.risk_class, PackRiskClass::Destructive);
        assert!(del.step_up && !del.denied_by_default);

        let comment = pack.operation("crm.issue.comment").unwrap();
        assert_eq!(comment.risk_class, PackRiskClass::ExternalVisible);
        assert!(comment.step_up);

        let tok = pack.operation("crm.auth.token").unwrap();
        assert_eq!(tok.risk_class, PackRiskClass::MintsCredential);
        assert!(tok.step_up && tok.denied_by_default);
    }

    #[test]
    fn rejects_non_https_openapi_server() {
        let doc = json!({
            "openapi": "3.0.3",
            "servers": [{ "url": "http://api.insecure.example" }],
            "paths": { "/x": { "get": { "responses": { "200": {} } } } }
        });
        assert!(matches!(
            compile_openapi_json("bad", &doc.to_string()),
            Err(PackError::InvalidOrigin)
        ));
    }
}
