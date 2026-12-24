use crate::schema::{projection_path, PackError};
use bulkhead_guard::Redactor;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedResponse {
    pub value: Value,
    /// Count omitted object members once, without traversing discarded subtrees.
    pub stripped_fields_count: usize,
    pub redacted_count: usize,
}

pub(crate) fn is_sensitive(text: &str) -> bool {
    const MARKERS: &[&str] = &[
        "x-amz-signature", "x-amz-security-token", "sig=", "token=", "sas=", "se=",
        "download_url", "signed_url", "access_token", "refresh_token", "client_secret",
        "api_key", "private_key", "downloadurl", "signedurl", "accesstoken", "refreshtoken",
        "clientsecret", "apikey", "privatekey",
    ];
    let lower = text.to_ascii_lowercase();
    MARKERS.iter().any(|marker| lower.contains(*marker))
}

#[derive(Default)]
struct Selection<'a> {
    fields: BTreeMap<&'a str, Selection<'a>>,
    array: bool,
    scalar: bool,
}

impl<'a> Selection<'a> {
    fn parse(paths: &'a [String]) -> Result<Self, PackError> {
        let mut root = Self::default();
        for path in paths {
            let mut node = &mut root;
            for part in projection_path(path)?.split('.') {
                let key = part.strip_suffix("[]").unwrap_or(part);
                let child = node.fields.entry(key).or_insert_with(|| Self {
                    array: key != part,
                    ..Self::default()
                });
                if child.array != (key != part) {
                    return Err(PackError::InvalidProjection);
                }
                node = child;
            }
            node.scalar = true;
        }
        Ok(root)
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
                let mut output = Map::new();
                for (key, value) in fields {
                    let Some(child) = selection.fields.get(key.as_str()) else {
                        self.stripped += 1;
                        continue;
                    };
                    let name = self.string(key)?;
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
    let selection = Selection::parse(allowed_paths)?;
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
