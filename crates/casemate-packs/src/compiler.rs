use crate::{AuthPlacement, CapabilityPack, PackError, PackOperation, PackRiskClass, PackTrustTier};
use aho_corasick::{AhoCorasick, AhoCorasickKind};
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::OnceLock;
use url::Url;

#[derive(Deserialize)]
struct OpenApiDoc {
    #[serde(default)]
    info: Option<OpenApiInfo>,
    #[serde(default)]
    servers: Option<Vec<OpenApiServer>>,
    #[serde(default, deserialize_with = "deserialize_paths")]
    paths: Option<BTreeMap<String, OpenApiPathItem>>,
    #[serde(default)]
    components: Option<OpenApiComponents>,
    #[serde(default)]
    definitions: Option<HashMap<String, OpenApiSchema>>,
    #[serde(rename = "$defs", default)]
    defs: Option<HashMap<String, OpenApiSchema>>,
}

/// Strictly deserialize `paths`: skip OpenAPI `x-*` vendor extension keys cleanly,
/// while failing closed if any ordinary path item is malformed or unsupported.
fn deserialize_paths<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, OpenApiPathItem>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct PathsVisitor;

    impl<'de> Visitor<'de> for PathsVisitor {
        type Value = Option<BTreeMap<String, OpenApiPathItem>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an OpenAPI paths object or null")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut out = BTreeMap::new();
            while let Some(key) = map.next_key::<String>()? {
                if key.starts_with("x-") {
                    let _ = map.next_value::<IgnoredAny>()?;
                } else {
                    let item = map.next_value::<MapOnly<OpenApiPathItem>>()?;
                    out.insert(key, item.0);
                }
            }
            Ok(Some(out))
        }
    }

    deserializer.deserialize_any(PathsVisitor)
}

/// Wrapper that strictly requires a JSON object (map), rejecting positional JSON arrays
/// like `"/broken": []` or `"get": []` that serde's derived struct deserializer accepts.
struct MapOnly<T>(T);

impl<'de, T> Deserialize<'de> for MapOnly<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictMapVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T> Visitor<'de> for StrictMapVisitor<T>
        where
            T: Deserialize<'de>,
        {
            type Value = MapOnly<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let item = T::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(MapOnly(item))
            }
        }

        deserializer.deserialize_map(StrictMapVisitor(std::marker::PhantomData))
    }
}

fn deserialize_opt_map_only<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    MapOnly::<T>::deserialize(deserializer).map(|v| Some(v.0))
}

#[derive(Deserialize)]
struct OpenApiInfo {
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize)]
struct OpenApiServer {
    #[serde(default)]
    url: Option<String>,
}

#[derive(Deserialize)]
struct OpenApiComponents {
    #[serde(default)]
    schemas: HashMap<String, OpenApiSchema>,
}

#[derive(Deserialize)]
struct OpenApiParam {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "in", default)]
    location: Option<String>,
}

#[derive(Deserialize)]
struct OpenApiPathItem {
    #[serde(default)]
    parameters: Option<Vec<OpenApiParam>>,
    #[serde(default, deserialize_with = "deserialize_opt_map_only")]
    get: Option<OpenApiOperation>,
    #[serde(default, deserialize_with = "deserialize_opt_map_only")]
    head: Option<OpenApiOperation>,
    #[serde(default, deserialize_with = "deserialize_opt_map_only")]
    post: Option<OpenApiOperation>,
    #[serde(default, deserialize_with = "deserialize_opt_map_only")]
    put: Option<OpenApiOperation>,
    #[serde(default, deserialize_with = "deserialize_opt_map_only")]
    patch: Option<OpenApiOperation>,
    #[serde(default, deserialize_with = "deserialize_opt_map_only")]
    delete: Option<OpenApiOperation>,
}

#[derive(Deserialize)]
struct OpenApiOperation {
    #[serde(rename = "operationId", default)]
    operation_id: Option<String>,
    #[serde(default)]
    parameters: Option<Vec<OpenApiParam>>,
    #[serde(default)]
    responses: Option<HashMap<String, OpenApiResponse>>,
}

#[derive(Deserialize)]
struct OpenApiResponse {
    #[serde(default)]
    content: Option<HashMap<String, OpenApiMediaType>>,
}

#[derive(Deserialize)]
struct OpenApiMediaType {
    #[serde(default)]
    schema: Option<OpenApiSchema>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SchemaType {
    Single(String),
    Multiple(Vec<String>),
}

impl SchemaType {
    fn primary(&self) -> Option<&str> {
        match self {
            SchemaType::Single(s) => Some(s.as_str()),
            SchemaType::Multiple(list) => list.iter().map(String::as_str).find(|&t| t != "null"),
        }
    }
}

#[derive(Deserialize)]
struct OpenApiSchema {
    #[serde(rename = "$ref", default)]
    ref_str: Option<String>,
    #[serde(rename = "type", default)]
    schema_type: Option<SchemaType>,
    #[serde(default)]
    items: Option<Box<OpenApiSchema>>,
    #[serde(default)]
    properties: Option<HashMap<String, OpenApiSchema>>,
    #[serde(rename = "$defs", alias = "definitions", default)]
    defs: Option<HashMap<String, OpenApiSchema>>,
}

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

fn build_ci_dfa(patterns: &[&str]) -> AhoCorasick {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .kind(Some(AhoCorasickKind::DFA))
        .build(patterns)
        .expect("static keyword DFA is valid")
}

fn mint_dfa() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| build_ci_dfa(MINT_KEYWORDS))
}

fn external_dfa() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| build_ci_dfa(EXTERNAL_KEYWORDS))
}

fn sensitive_field_dfa() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| build_ci_dfa(SENSITIVE_FIELD_KEYWORDS))
}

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
    let parsed_val = casemate_core::parse_json_no_duplicates(openapi_json)
        .map_err(|_| PackError::InvalidOpenApi("invalid or duplicate-key OpenAPI JSON"))?;
    let doc: OpenApiDoc = serde_json::from_value::<MapOnly<OpenApiDoc>>(parsed_val)?.0;

    let version = doc
        .info
        .and_then(|v| v.version)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "0.1.0".to_owned());

    let server_url_str = doc
        .servers
        .as_deref()
        .and_then(|arr| arr.first())
        .and_then(|s| s.url.as_deref())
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
    let paths_obj = doc
        .paths
        .as_ref()
        .ok_or(PackError::InvalidOpenApi("missing paths object"))?;
    let empty_schemas: HashMap<String, OpenApiSchema> = HashMap::new();
    let schema_roots = SchemaRoots {
        components: doc
            .components
            .as_ref()
            .map(|c| &c.schemas)
            .unwrap_or(&empty_schemas),
        definitions: doc.definitions.as_ref().unwrap_or(&empty_schemas),
        defs: doc.defs.as_ref().unwrap_or(&empty_schemas),
    };

    let mut operations = Vec::with_capacity(paths_obj.len() * 2);
    let mut seen_ids: HashSet<String> = HashSet::with_capacity(paths_obj.len() * 2);
    let mut ref_projection_cache: HashMap<&str, Vec<String>> = HashMap::new();
    let mint = mint_dfa();
    let external = external_dfa();

    for (raw_path, item_obj) in paths_obj {
        let path_template = if base_path.is_empty() || base_path == "/" {
            raw_path.clone()
        } else {
            format!("{base_path}{raw_path}")
        };
        if !path_template.starts_with('/') {
            return Err(PackError::InvalidOpenApi("path template must start with /"));
        }

        let path_level_params = extract_params(item_obj.parameters.as_deref());
        let path_is_mint = mint.is_match(path_template.as_bytes());
        let path_is_external = external.is_match(path_template.as_bytes());

        let method_ops = [
            ("get", "GET", item_obj.get.as_ref()),
            ("head", "HEAD", item_obj.head.as_ref()),
            ("post", "POST", item_obj.post.as_ref()),
            ("put", "PUT", item_obj.put.as_ref()),
            ("patch", "PATCH", item_obj.patch.as_ref()),
            ("delete", "DELETE", item_obj.delete.as_ref()),
        ];

        for (method_key, method_upper, op_opt) in method_ops {
            let Some(op_obj) = op_opt else {
                continue;
            };

            let raw_id = op_obj
                .operation_id
                .as_deref()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| normalize_op_id(pack_id, method_key, &path_template));

            if !seen_ids.insert(raw_id.clone()) {
                return Err(PackError::DuplicateOperation(raw_id));
            }
            let op_id = raw_id;

            let mut all_extracted = path_level_params.clone();
            all_extracted.extend(extract_params(op_obj.parameters.as_deref()));
            let mut params_set: BTreeSet<String> = BTreeSet::new();
            let mut path_param_set: BTreeSet<String> = BTreeSet::new();
            let mut query_param_set: BTreeSet<String> = BTreeSet::new();
            let mut header_params: BTreeMap<String, String> = BTreeMap::new();
            // Seed path parameter names directly from `{param}` segments in the path template.
            for seg in path_template.split('/') {
                if let Some(name) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    if !name.is_empty() {
                        path_param_set.insert(name.to_owned());
                    }
                }
            }
            for (pname, loc) in all_extracted {
                if pname.is_empty()
                    || pname.contains('*')
                    || pname.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    continue;
                }
                match loc.as_deref() {
                    Some("query") if pname != "body" => {
                        if header_params.contains_key(&pname) || path_param_set.contains(&pname) {
                            return Err(PackError::InvalidOpenApi(
                                "ambiguous OpenAPI parameter name declared in multiple locations",
                            ));
                        }
                        query_param_set.insert(pname.clone());
                        params_set.insert(pname);
                    }
                    Some("header")
                        if pname != "body"
                            && pname
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            && !crate::is_forbidden_param_header(&pname) =>
                    {
                        if query_param_set.contains(&pname) || path_param_set.contains(&pname) {
                            return Err(PackError::InvalidOpenApi(
                                "ambiguous OpenAPI parameter name declared in multiple locations",
                            ));
                        }
                        header_params.insert(pname.clone(), pname.clone());
                        params_set.insert(pname);
                    }
                    Some("header") => {
                        // Drop forbidden/non-token OpenAPI header parameters fail-closed.
                    }
                    Some("path") => {
                        if query_param_set.contains(&pname) || header_params.contains_key(&pname) {
                            return Err(PackError::InvalidOpenApi(
                                "ambiguous OpenAPI parameter name declared in multiple locations",
                            ));
                        }
                        path_param_set.insert(pname.clone());
                        params_set.insert(pname);
                    }
                    _ => {
                        params_set.insert(pname);
                    }
                }
            }
            let params: Vec<String> = params_set.into_iter().collect();
            let query_params: Vec<String> = query_param_set.into_iter().collect();

            let is_mint = path_is_mint || mint.is_match(op_id.as_bytes());

            let (risk_class, step_up, denied_by_default) = if is_mint {
                (PackRiskClass::MintsCredential, true, true)
            } else if method_upper == "DELETE" {
                (PackRiskClass::Destructive, true, false)
            } else if matches!(method_upper, "POST" | "PUT" | "PATCH") {
                let is_external = path_is_external || external.is_match(op_id.as_bytes());
                if is_external {
                    (PackRiskClass::ExternalVisible, true, false)
                } else {
                    (PackRiskClass::Mutating, true, false)
                }
            } else {
                (PackRiskClass::ReadOnly, false, false)
            };

            let mut response_projection =
                extract_projection(&schema_roots, op_obj, &mut ref_projection_cache);
            if response_projection.is_empty() && !denied_by_default {
                // Fail-closed: if no safe schema fields can be derived, deny by default rather than exposing raw response.
                response_projection.push("id".to_owned());
            }

            operations.push(PackOperation {
                id: op_id,
                method: method_upper.to_owned(),
                path_template: path_template.clone(),
                risk_class,
                step_up,
                denied_by_default,
                allowed_params: params,
                response_projection,
                deny_capability_urls: true,
                body_encoding: Default::default(),
                query_params,
                header_params,
                resource_template: None,
                param_prefixes: Default::default(),
                allowed_body_fields: Vec::new(),
                pinned_body: Default::default(),
                required_body_fields: Vec::new(),
                body_predicates: Default::default(),
                spend_field: None,
                spend_scale_div: None,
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

fn extract_params(params_val: Option<&[OpenApiParam]>) -> Vec<(String, Option<String>)> {
    let Some(arr) = params_val else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|p| p.name.clone().map(|n| (n, p.location.clone())))
        .collect()
}

fn is_sensitive_field(name: &str) -> bool {
    sensitive_field_dfa().is_match(name.as_bytes())
}

#[derive(Copy, Clone)]
struct SchemaRoots<'a> {
    components: &'a HashMap<String, OpenApiSchema>,
    definitions: &'a HashMap<String, OpenApiSchema>,
    defs: &'a HashMap<String, OpenApiSchema>,
}

fn extract_projection<'a>(
    roots: &SchemaRoots<'a>,
    op_obj: &'a OpenApiOperation,
    ref_cache: &mut HashMap<&'a str, Vec<String>>,
) -> Vec<String> {
    let Some(responses) = op_obj.responses.as_ref() else {
        return Vec::new();
    };
    let resp = responses.get("200").or_else(|| responses.get("201"));
    let Some(schema) = resp
        .and_then(|r| r.content.as_ref())
        .and_then(|c| c.get("application/json"))
        .and_then(|m| m.schema.as_ref())
    else {
        return Vec::new();
    };

    if let Some(ref_str) = schema.ref_str.as_deref() {
        if resolve_schema_pointer(roots, ref_str).is_some() {
            if let Some(cached) = ref_cache.get(ref_str) {
                return cached.clone();
            }
            let mut paths = BTreeSet::new();
            collect_schema_paths(roots, schema, "", 0, &mut paths);
            let collected: Vec<String> = paths.into_iter().collect();
            ref_cache.insert(ref_str, collected.clone());
            return collected;
        }
    }

    let mut paths = BTreeSet::new();
    collect_schema_paths(roots, schema, "", 0, &mut paths);
    paths.into_iter().collect()
}

/// Resolve local JSON Pointer references under `#/components/schemas/<Name>`,
/// `#/definitions/<Name>`, or `#/$defs/<Name>` (including nested `/properties/<prop>`,
/// `/$defs/<def>`, `/definitions/<def>`, and `/items` segments with RFC 6901 unescaping).
fn resolve_schema_pointer<'a>(
    roots: &SchemaRoots<'a>,
    ref_str: &str,
) -> Option<&'a OpenApiSchema> {
    let (base_map, rest) = if let Some(rest) = ref_str.strip_prefix("#/components/schemas/") {
        (roots.components, rest)
    } else if let Some(rest) = ref_str.strip_prefix("#/definitions/") {
        (roots.definitions, rest)
    } else if let Some(rest) = ref_str.strip_prefix("#/$defs/") {
        (roots.defs, rest)
    } else {
        return None;
    };
    let mut parts = rest.split('/');
    let root_name = unescape_json_pointer(parts.next()?);
    let mut cur = base_map.get(root_name.as_str())?;
    while let Some(seg) = parts.next() {
        match seg {
            "properties" => {
                let prop_name = unescape_json_pointer(parts.next()?);
                cur = cur.properties.as_ref()?.get(prop_name.as_str())?;
            }
            "$defs" | "definitions" => {
                let def_name = unescape_json_pointer(parts.next()?);
                cur = cur.defs.as_ref()?.get(def_name.as_str())?;
            }
            "items" => {
                cur = cur.items.as_deref()?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn unescape_json_pointer(seg: &str) -> String {
    if !seg.contains('~') {
        return seg.to_owned();
    }
    seg.replace("~1", "/").replace("~0", "~")
}

fn resolve_schema<'a>(
    roots: &SchemaRoots<'a>,
    schema: &'a OpenApiSchema,
) -> &'a OpenApiSchema {
    if let Some(ref_str) = schema.ref_str.as_deref() {
        if let Some(target) = resolve_schema_pointer(roots, ref_str) {
            return target;
        }
    }
    schema
}

fn collect_schema_paths(
    roots: &SchemaRoots<'_>,
    schema: &OpenApiSchema,
    prefix: &str,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth > 3 {
        return;
    }
    let resolved = resolve_schema(roots, schema);
    let schema_type = resolved.schema_type.as_ref().and_then(SchemaType::primary);

    if schema_type == Some("array") {
        if let Some(items) = resolved.items.as_deref() {
            let next_prefix = if prefix.is_empty() {
                String::new()
            } else {
                format!("{prefix}[]")
            };
            collect_schema_paths(roots, items, &next_prefix, depth + 1, out);
        }
        return;
    }

    if let Some(props) = resolved.properties.as_ref() {
        for (prop_name, prop_schema) in props {
            if is_sensitive_field(prop_name) {
                continue;
            }
            let full = if prefix.is_empty() {
                prop_name.clone()
            } else {
                format!("{prefix}.{prop_name}")
            };
            let prop_resolved = resolve_schema(roots, prop_schema);
            let prop_type = prop_resolved.schema_type.as_ref().and_then(SchemaType::primary);
            if prop_type == Some("object") && prop_resolved.properties.is_some() {
                collect_schema_paths(roots, prop_resolved, &full, depth + 1, out);
            } else if prop_type == Some("array") {
                if let Some(items) = prop_resolved.items.as_deref() {
                    let item_res = resolve_schema(roots, items);
                    if item_res.properties.is_some() {
                        collect_schema_paths(roots, item_res, &format!("{full}[]"), depth + 1, out);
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

    #[test]
    fn supports_openapi_31_nullable_types_path_extensions_ref_cache_and_size_cap() {
        let doc = json!({
            "openapi": "3.1.0",
            "servers": [{ "url": "https://api.v31.example" }],
            "components": {
                "schemas": {
                    "Item": {
                        "type": ["object", "null"],
                        "properties": {
                            "id": { "type": ["string", "null"] },
                            "label": { "type": ["string", "null"] },
                            "access_token": { "type": "string" }
                        }
                    }
                }
            },
            "paths": {
                "x-internal-meta": { "owner": "platform" },
                "/a": {
                    "get": {
                        "operationId": "v31.a",
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/Item" }
                                    }
                                }
                            }
                        }
                    }
                },
                "/b": {
                    "get": {
                        "operationId": "v31.b",
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/Item" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        let pack = compile_openapi_json("v31", &doc.to_string()).expect("compiles cleanly");
        assert_eq!(pack.operations.len(), 2);
        assert_eq!(pack.operation("v31.a").unwrap().response_projection, vec!["id", "label"]);
        assert_eq!(pack.operation("v31.b").unwrap().response_projection, vec!["id", "label"]);

        let oversized = " ".repeat(MAX_OPENAPI_BYTES + 1);
        assert!(matches!(
            compile_openapi_json("big", &oversized),
            Err(PackError::InvalidOpenApi(_))
        ));
    }

    #[test]
    fn resolves_nested_json_pointer_refs_and_rejects_malformed_ordinary_paths() {
        let nested_ref_doc = json!({
            "openapi": "3.0.3",
            "servers": [{ "url": "https://api.nested.example" }],
            "components": {
                "schemas": {
                    "Envelope": {
                        "type": "object",
                        "properties": {
                            "item": {
                                "type": "object",
                                "properties": {
                                    "id": { "type": "string" },
                                    "title": { "type": "string" },
                                    "secret_key": { "type": "string" }
                                }
                            }
                        }
                    }
                }
            },
            "paths": {
                "/nested": {
                    "get": {
                        "operationId": "nested.get",
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/Envelope/properties/item" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        let pack = compile_openapi_json("nested", &nested_ref_doc.to_string())
            .expect("nested local JSON pointer ref compiles");
        assert_eq!(
            pack.operation("nested.get").unwrap().response_projection,
            vec!["id", "title"]
        );

        // Malformed ordinary path (e.g. unsupported OpenAPI 3.1 boolean schema) must fail closed
        // instead of silently vanishing through an untagged extension fallback.
        let bad_path_doc = json!({
            "openapi": "3.1.0",
            "servers": [{ "url": "https://api.badpath.example" }],
            "paths": {
                "/broken": {
                    "get": {
                        "operationId": "broken.get",
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": true
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        assert!(
            compile_openapi_json("badpath", &bad_path_doc.to_string()).is_err(),
            "malformed ordinary path item must fail closed"
        );

        // Array-shaped path items (e.g. `"/broken": []`) alongside a valid path must fail closed
        let array_path_doc = json!({
            "openapi": "3.1.0",
            "servers": [{ "url": "https://api.arrpath.example" }],
            "paths": {
                "/good": { "get": { "operationId": "arr.good", "responses": { "200": {} } } },
                "/broken": []
            }
        });
        assert!(
            compile_openapi_json("arrpath", &array_path_doc.to_string()).is_err(),
            "array-shaped ordinary path item must fail closed"
        );

        // OpenAPI 3.1 `$defs` local JSON pointer under components/schemas resolves cleanly
        let defs_ref_doc = json!({
            "openapi": "3.1.0",
            "servers": [{ "url": "https://api.defs.example" }],
            "components": {
                "schemas": {
                    "Envelope": {
                        "$defs": {
                            "Item": {
                                "type": "object",
                                "properties": {
                                    "id": { "type": "string" },
                                    "slug": { "type": "string" },
                                    "password_hash": { "type": "string" }
                                }
                            }
                        }
                    }
                }
            },
            "paths": {
                "/defs": {
                    "get": {
                        "operationId": "defs.get",
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/Envelope/$defs/Item" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        let defs_pack = compile_openapi_json("defs", &defs_ref_doc.to_string())
            .expect("$defs local JSON pointer compiles");
        assert_eq!(
            defs_pack.operation("defs.get").unwrap().response_projection,
            vec!["id", "slug"]
        );

        // Array-shaped operation value (e.g. `"get": []`) must fail closed
        let array_op_doc = json!({
            "openapi": "3.1.0",
            "servers": [{ "url": "https://api.arrop.example" }],
            "paths": {
                "/badop": { "get": [] }
            }
        });
        assert!(
            compile_openapi_json("arrop", &array_op_doc.to_string()).is_err(),
            "array-shaped operation must fail closed"
        );

        // Root-level `#/definitions/Item` local JSON pointer resolves cleanly
        let root_defs_doc = json!({
            "openapi": "3.0.3",
            "servers": [{ "url": "https://api.rootdefs.example" }],
            "definitions": {
                "Item": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "name": { "type": "string" },
                        "api_key": { "type": "string" }
                    }
                }
            },
            "paths": {
                "/rootdefs": {
                    "get": {
                        "operationId": "rootdefs.get",
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/definitions/Item" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        let root_defs_pack = compile_openapi_json("rootdefs", &root_defs_doc.to_string())
            .expect("root #/definitions pointer compiles");
        assert_eq!(
            root_defs_pack.operation("rootdefs.get").unwrap().response_projection,
            vec!["id", "name"]
        );
    }
}
