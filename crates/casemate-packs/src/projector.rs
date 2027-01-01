use crate::schema::{projection_path, PackError};
use aho_corasick::{AhoCorasick, MatchKind};
use casemate_guard::Redactor;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedResponse {
    pub value: Value,
    /// Count omitted object members once, without traversing discarded subtrees.
    pub stripped_fields_count: usize,
    pub redacted_count: usize,
}

fn sensitive_automaton() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        const MARKERS: &[&str] = &[
            "x-amz-signature",
            "x-amz-security-token",
            "x-amz-credential",
            "x-goog-signature",
            "x-goog-credential",
            "awsaccesskeyid=",
            "key-pair-id=",
            "signature=",
            "sig=",
            "token=",
            "sas=",
            "x-amz-signature%3d",
            "sig%3d",
            "token%3d",
            "download_url",
            "signed_url",
            "access_token",
            "refresh_token",
            "client_secret",
            "api_key",
            "private_key",
            "downloadurl",
            "signedurl",
            "accesstoken",
            "refreshtoken",
            "clientsecret",
            "apikey",
            "privatekey",
        ];
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostFirst)
            .build(MARKERS)
            .expect("static sensitive markers automaton is valid")
    })
}

/// Boundary-aware check for Azure SAS expiry param `se=` so `https://.../blob?se=2027` or key `se=`
/// is blocked while ordinary words like `phase=done` or `case=1` are not false positives.
fn has_azure_sas_se_param(bytes: &[u8]) -> bool {
    if bytes.len() < 3 {
        return false;
    }
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if bytes[i].eq_ignore_ascii_case(&b's')
            && bytes[i + 1].eq_ignore_ascii_case(&b'e')
            && bytes[i + 2] == b'='
        {
            if i == 0 {
                return true;
            }
            let prev = bytes[i - 1];
            if matches!(prev, b'?' | b'&' | b';' | b'/' | b' ' | b'\t') {
                return true;
            }
            // Also catch percent-encoded query separators (`%3fse=`, `%26se=`, `%3bse=`).
            if i >= 3 && bytes[i - 3] == b'%' {
                let d1 = bytes[i - 2].to_ascii_lowercase();
                let d2 = bytes[i - 1].to_ascii_lowercase();
                if matches!((d1, d2), (b'3', b'f') | (b'2', b'6') | (b'3', b'b')) {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

pub(crate) fn is_sensitive(text: &str) -> bool {
    sensitive_automaton().is_match(text.as_bytes()) || has_azure_sas_se_param(text.as_bytes())
}

pub(crate) fn validate_projection_paths(paths: &[String]) -> Result<(), PackError> {
    Selection::parse(paths, false, None).map(|_| ())
}

#[derive(Default)]
struct Selection<'a> {
    fields: BTreeMap<&'a str, Selection<'a>>,
    /// Pre-validated/pre-redacted output key name (computed once per selection node instead of per row).
    output_key: Option<(String, usize)>,
    array: bool,
    scalar: bool,
}

impl<'a> Selection<'a> {
    fn parse(
        paths: &'a [String],
        deny_capability_urls: bool,
        redactor: Option<&Redactor>,
    ) -> Result<Self, PackError> {
        let mut root = Self::default();
        for path in paths {
            let mut node = &mut root;
            for part in projection_path(path)?.split('.') {
                let key = part.strip_suffix("[]").unwrap_or(part);
                let is_array = key != part;
                let child = node.fields.entry(key).or_insert_with(|| Self {
                    array: is_array,
                    ..Self::default()
                });
                if child.array != is_array {
                    return Err(PackError::InvalidProjection);
                }
                node = child;
            }
            node.scalar = true;
        }
        root.prepare_keys(deny_capability_urls, redactor);
        Ok(root)
    }

    fn prepare_keys(
        &mut self,
        deny_capability_urls: bool,
        redactor: Option<&Redactor>,
    ) {
        for (&raw_key, child) in &mut self.fields {
            if !deny_capability_urls || !is_sensitive(raw_key) {
                let (clean, count) = if let Some(r) = redactor {
                    r.redact_str(raw_key)
                } else {
                    (raw_key.to_owned(), 0)
                };
                child.output_key = Some((clean, count));
            }
            // Note: if `deny_capability_urls && is_sensitive(raw_key)`, leave `output_key = None`
            // so CapabilityUrlBlocked is raised ONLY when a response actually carries that key,
            // preserving exact fail-closed behavior for absent vs present fields.
            child.prepare_keys(deny_capability_urls, redactor);
        }
    }
}

struct Projector<'a> {
    deny_capability_urls: bool,
    redactor: Option<&'a Redactor>,
    stripped: usize,
    redacted: usize,
}

impl Projector<'_> {
    fn string(&mut self, text: &str) -> Result<String, PackError> {
        if self.deny_capability_urls && is_sensitive(text) {
            return Err(PackError::CapabilityUrlBlocked);
        }
        if let Some(redactor) = self.redactor {
            let (clean, count) = redactor.redact_str(text);
            self.redacted += count;
            Ok(clean)
        } else {
            Ok(text.to_owned())
        }
    }

    fn array(&mut self, items: &[Value], selection: &Selection<'_>) -> Result<Value, PackError> {
        let mut output = Vec::with_capacity(items.len());
        for item in items {
            if let Some(value) = self.select(item, selection)? {
                output.push(value);
            }
        }
        Ok(Value::Array(output))
    }

    fn select(&mut self, raw: &Value, selection: &Selection<'_>) -> Result<Option<Value>, PackError> {
        match raw {
            Value::Object(fields) if !selection.fields.is_empty() => {
                let mut output = Map::with_capacity(selection.fields.len().min(fields.len()));
                for (key, value) in fields {
                    let Some(child) = selection.fields.get(key.as_str()) else {
                        self.stripped += 1;
                        continue;
                    };
                    let (name, key_redacted) = match &child.output_key {
                        Some((clean, count)) => (clean.clone(), *count),
                        None => return Err(PackError::CapabilityUrlBlocked),
                    };
                    self.redacted += key_redacted;
                    let projected = if child.array {
                        match value {
                            Value::Array(items) => Some(self.array(items, child)?),
                            _ => None,
                        }
                    } else {
                        self.select(value, child)?
                    };
                    if let Some(projected) = projected {
                        if output.insert(name, projected).is_some() {
                            // Never silently overwrite two keys that redact to the same text.
                            return Err(PackError::InvalidProjection);
                        }
                    } else {
                        self.stripped += 1;
                    }
                }
                Ok(Some(Value::Object(output)))
            }
            // A terminal field grants access to a scalar, never an arbitrary subtree.
            Value::Object(_) | Value::Array(_) => Ok(None),
            Value::String(text) if selection.scalar => Ok(Some(Value::String(self.string(text)?))),
            _ if selection.scalar => Ok(Some(raw.clone())),
            _ => Ok(None),
        }
    }
}

/// Project explicit scalar paths, applying the same selection to each root array element.
pub fn project_response_json(
    raw: &Value,
    allowed_paths: &[String],
    deny_capability_urls: bool,
    redactor: Option<&Redactor>,
) -> Result<ProjectedResponse, PackError> {
    let selection = Selection::parse(allowed_paths, deny_capability_urls, redactor)?;
    let mut projector = Projector {
        deny_capability_urls,
        redactor,
        stripped: 0,
        redacted: 0,
    };
    let value = match raw {
        Value::Array(items) => projector.array(items, &selection)?,
        _ => projector.select(raw, &selection)?.unwrap_or(Value::Null),
    };
    Ok(ProjectedResponse {
        value,
        stripped_fields_count: projector.stripped,
        redacted_count: projector.redacted,
    })
}
