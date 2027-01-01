use crate::error::{CasemateError, Result};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

/// Strictly canonicalized DNS hostname.
/// Rejects trailing dots, leading dots, empty labels, ports, userinfo, control chars,
/// whitespace, non-ASCII, and raw IP literals (enforcing domain-based egress routing).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalHost(String);

impl CanonicalHost {
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.len() > 253 {
            return Err(CasemateError::CanonicalizationFailed(
                "host length must be 1..=253".into(),
            ));
        }
        if raw.ends_with('.') || raw.starts_with('.') {
            return Err(CasemateError::CanonicalizationFailed(
                "host must not have leading or trailing dot".into(),
            ));
        }
        if raw
            .bytes()
            .any(|b| !b.is_ascii() || b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(CasemateError::CanonicalizationFailed(
                "host must be printable ASCII without whitespace".into(),
            ));
        }
        if raw.contains(':')
            || raw.contains('@')
            || raw.contains('/')
            || raw.contains('\\')
            || raw.contains('?')
            || raw.contains('#')
            || raw.contains('*')
        {
            return Err(CasemateError::CanonicalizationFailed(
                "host contains forbidden authority/URL characters".into(),
            ));
        }
        let lower = raw.to_ascii_lowercase();
        if lower.parse::<std::net::IpAddr>().is_ok() {
            return Err(CasemateError::CanonicalizationFailed(
                "raw IP literals are not permitted as canonical hostnames".into(),
            ));
        }
        let labels: Vec<&str> = lower.split('.').collect();
        if labels.len() < 2 {
            return Err(CasemateError::CanonicalizationFailed(
                "host must be a fully qualified domain with at least two labels".into(),
            ));
        }
        for label in &labels {
            if label.is_empty() || label.len() > 63 {
                return Err(CasemateError::CanonicalizationFailed(
                    "invalid DNS label length".into(),
                ));
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(CasemateError::CanonicalizationFailed(
                    "DNS label must not start or end with '-'".into(),
                ));
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(CasemateError::CanonicalizationFailed(
                    "DNS label contains invalid characters".into(),
                ));
            }
        }
        // Reject all-numeric TLD (prevents obfuscated IPv4 like 127.0.0.1 / decimal forms)
        if labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(CasemateError::CanonicalizationFailed(
                "all-numeric TLD is not permitted".into(),
            ));
        }
        Ok(Self(lower))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CanonicalHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Safe host allowlist pattern: either an exact FQDN (`api.cloudflare.com`)
/// or a single-label-plus leading wildcard (`*.pages.dev`).
/// Rejects bare `*`, multi-wildcards, trailing wildcards (`api.example.*`),
/// and substring matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPattern {
    Exact(CanonicalHost),
    WildcardSubdomain(CanonicalHost),
}

impl HostPattern {
    pub fn parse(raw: &str) -> Result<Self> {
        if let Some(rest) = raw.strip_prefix("*.") {
            let base = CanonicalHost::parse(rest)?;
            Ok(Self::WildcardSubdomain(base))
        } else {
            let exact = CanonicalHost::parse(raw)?;
            Ok(Self::Exact(exact))
        }
    }

    /// Strict domain-boundary match: `*.example.com` matches `a.example.com` and `a.b.example.com`,
    /// but NEVER `example.com`, `.example.com`, or `evil-example.com`.
    pub fn matches(&self, host: &CanonicalHost) -> bool {
        match self {
            Self::Exact(expected) => host.as_str() == expected.as_str(),
            Self::WildcardSubdomain(base) => {
                let h = host.as_str();
                let b = base.as_str();
                if h.len() <= b.len() + 1 {
                    return false;
                }
                if !h.ends_with(b) {
                    return false;
                }
                let prefix_len = h.len() - b.len();
                let boundary = h.as_bytes()[prefix_len - 1];
                if boundary != b'.' {
                    return false;
                }
                let prefix = &h[..prefix_len - 1];
                !prefix.is_empty() && !prefix.starts_with('.') && !prefix.ends_with('.')
            }
        }
    }
}

/// Strictly canonicalized HTTP request path.
/// Rejects path traversal (`..`, `.`), backslashes, duplicate slashes, query/fragment smuggling,
/// control chars, and percent-encoded dots/slashes/backslashes/NULs at ingress before any
/// policy check or upstream URL construction.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalPath(String);

impl CanonicalPath {
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || !raw.starts_with('/') {
            return Err(CasemateError::CanonicalizationFailed(
                "path must start with '/'".into(),
            ));
        }
        if raw.len() > 4096 {
            return Err(CasemateError::CanonicalizationFailed(
                "path exceeds 4096 bytes".into(),
            ));
        }
        if raw
            .bytes()
            .any(|b| b < 0x21 || b == 0x7f || b == b'\\' || b == b'?' || b == b'#')
        {
            return Err(CasemateError::CanonicalizationFailed(
                "path contains forbidden whitespace, control, backslash, query, or fragment char"
                    .into(),
            ));
        }
        if raw.contains("//") {
            return Err(CasemateError::CanonicalizationFailed(
                "path must not contain duplicate slashes '//'".into(),
            ));
        }
        // Reject percent-encoded traversal/separator/NUL sequences case-insensitively
        let bytes = raw.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len()
                    || !bytes[i + 1].is_ascii_hexdigit()
                    || !bytes[i + 2].is_ascii_hexdigit()
                {
                    return Err(CasemateError::CanonicalizationFailed(
                        "malformed percent-encoding in path".into(),
                    ));
                }
                let hi = (bytes[i + 1] as char).to_ascii_lowercase();
                let lo = (bytes[i + 2] as char).to_ascii_lowercase();
                match (hi, lo) {
                    ('0', '0') | ('2', 'e') | ('2', 'f') | ('5', 'c') | ('2', '5') => {
                        return Err(CasemateError::CanonicalizationFailed(
                            "forbidden percent-encoded traversal, separator, NUL, or double-encoding in path".into(),
                        ));
                    }
                    _ => {}
                }
                i += 3;
                continue;
            }
            i += 1;
        }
        for segment in raw.split('/').skip(1) {
            if segment == "." || segment == ".." {
                return Err(CasemateError::CanonicalizationFailed(
                    "path must not contain dot-segments '.' or '..'".into(),
                ));
            }
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Strict segment-aware prefix match: `/api/v1` matches `/api/v1` and `/api/v1/foo`,
    /// but NOT `/api/v10`.
    pub fn under_prefix(&self, prefix: &CanonicalPath) -> bool {
        let p = self.as_str();
        let pre = prefix.as_str().trim_end_matches('/');
        if pre.is_empty() {
            return true;
        }
        p == pre || (p.starts_with(pre) && p.as_bytes().get(pre.len()) == Some(&b'/'))
    }
}

impl fmt::Display for CanonicalPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parses JSON while rejecting duplicate object keys at every nesting level.
pub fn parse_json_no_duplicates(input: &str) -> Result<Value> {
    let mut de = serde_json::Deserializer::from_str(input);
    let val = NoDupValueSeed
        .deserialize(&mut de)
        .map_err(|e| CasemateError::CanonicalizationFailed(format!("json parse error: {e}")))?;
    de.end()
        .map_err(|e| CasemateError::CanonicalizationFailed(format!("trailing json data: {e}")))?;
    Ok(val)
}

struct NoDupValueSeed;

impl<'de> DeserializeSeed<'de> for NoDupValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(NoDupVisitor)
    }
}

struct NoDupVisitor;

impl<'de> Visitor<'de> for NoDupVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value without duplicate keys")
    }

    fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> std::result::Result<Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite float in JSON"))
    }

    fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> std::result::Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut vec = Vec::new();
        while let Some(elem) = seq.next_element_seed(NoDupValueSeed)? {
            vec.push(elem);
        }
        Ok(Value::Array(vec))
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut obj = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if obj.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate JSON key: '{key}'")));
            }
            let val = map.next_value_seed(NoDupValueSeed)?;
            obj.insert(key, val);
        }
        Ok(Value::Object(obj))
    }
}

/// Deterministic RFC 8785-style canonical JSON serialization (keys sorted by UTF-16 code units).
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(CasemateError::CanonicalizationFailed(
                        "non-finite number".into(),
                    ));
                }
            }
            let s = serde_json::to_string(n)
                .map_err(|e| CasemateError::CanonicalizationFailed(e.to_string()))?;
            out.extend_from_slice(s.as_bytes());
        }
        Value::String(s) => {
            let escaped = serde_json::to_string(s)
                .map_err(|e| CasemateError::CanonicalizationFailed(e.to_string()))?;
            out.extend_from_slice(escaped.as_bytes());
        }
        Value::Array(arr) => {
            out.push(b'[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 JCS sorts object property names by UTF-16 code unit sequence
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let escaped = serde_json::to_string(k)
                    .map_err(|e| CasemateError::CanonicalizationFailed(e.to_string()))?;
                out.extend_from_slice(escaped.as_bytes());
                out.push(b':');
                write_canonical(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Computes lowercase hex SHA-256 of the canonical JSON representation of a serializable value.
pub fn canonical_sha256_hex<T: serde::Serialize>(val: &T) -> Result<String> {
    use sha2::{Digest, Sha256};
    let json_val = serde_json::to_value(val)
        .map_err(|e| CasemateError::CanonicalizationFailed(e.to_string()))?;
    let bytes = canonical_json_bytes(&json_val)?;
    let digest = Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_rejects_trailing_dot_and_ip_and_substrings() {
        assert!(CanonicalHost::parse("api.cloudflare.com").is_ok());
        assert_eq!(
            CanonicalHost::parse("API.Cloudflare.COM").unwrap().as_str(),
            "api.cloudflare.com"
        );
        assert!(CanonicalHost::parse("api.cloudflare.com.").is_err());
        assert!(CanonicalHost::parse("127.0.0.1").is_err());
        assert!(CanonicalHost::parse("localhost").is_err());
        assert!(CanonicalHost::parse("user@api.cloudflare.com").is_err());
        assert!(CanonicalHost::parse("api.cloudflare.com:443").is_err());

        let pat = HostPattern::parse("*.pages.dev").unwrap();
        assert!(pat.matches(&CanonicalHost::parse("web-app.pages.dev").unwrap()));
        assert!(!pat.matches(&CanonicalHost::parse("pages.dev").unwrap()));
        assert!(!pat.matches(&CanonicalHost::parse("evil-pages.dev").unwrap()));
        assert!(!pat.matches(&CanonicalHost::parse("pages.dev.attacker.com").unwrap()));
        assert!(HostPattern::parse("*").is_err());
        assert!(HostPattern::parse("api.example.*").is_err());
    }

    #[test]
    fn path_rejects_traversal_and_encodings() {
        assert!(CanonicalPath::parse("/client/v4/accounts/abc/pages/projects/web-app").is_ok());
        assert!(CanonicalPath::parse("/x/../graphql").is_err());
        assert!(CanonicalPath::parse("/./graphql").is_err());
        assert!(CanonicalPath::parse("/a\\b").is_err());
        assert!(CanonicalPath::parse("/a//b").is_err());
        assert!(CanonicalPath::parse("/a/%2e%2e/b").is_err());
        assert!(CanonicalPath::parse("/a/%2F/b").is_err());
        assert!(CanonicalPath::parse("/a/%5c/b").is_err());
        assert!(CanonicalPath::parse("/a/%252e/b").is_err());
        assert!(CanonicalPath::parse("/a?foo=1").is_err());

        let pre = CanonicalPath::parse("/api/v1").unwrap();
        assert!(CanonicalPath::parse("/api/v1/items").unwrap().under_prefix(&pre));
        assert!(!CanonicalPath::parse("/api/v10/items").unwrap().under_prefix(&pre));
    }

    #[test]
    fn json_rejects_duplicates_and_canonicalizes() {
        assert!(parse_json_no_duplicates(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_json_no_duplicates(r#"{"x":{"a":1,"a":2}}"#).is_err());
        let v = parse_json_no_duplicates(r#"{"b":1,"a":[true,null,"hi"]}"#).unwrap();
        let c = String::from_utf8(canonical_json_bytes(&v).unwrap()).unwrap();
        assert_eq!(c, r#"{"a":[true,null,"hi"],"b":1}"#);
    }
}
