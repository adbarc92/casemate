use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use bulkhead_core::SecretString;
use bulkhead_guard::{Redactor, REDACTED_MARKER};

/// The general-purpose guard intentionally ignores 1–3 byte secrets. An
/// adapter knows these were supplied explicitly, so also cover short echoes.
pub(crate) struct ResponseRedactor {
    pub(crate) guard: Redactor,
    short: Vec<SecretString>,
}

impl ResponseRedactor {
    pub(crate) fn new(secrets: &[&SecretString]) -> Self {
        let mut short = Vec::new();
        for secret in secrets.iter().filter(|s| (1..4).contains(&s.len())) {
            let bytes = secret.as_bytes();
            short.push(secret.clone_secret());
            for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
                short.push(SecretString::new(engine.encode(bytes)));
            }
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            short.push(SecretString::new(hex.to_ascii_uppercase()));
            short.push(SecretString::new(hex));
            let encoded: String = url::form_urlencoded::byte_serialize(bytes).collect();
            short.push(SecretString::new(encoded.replace('+', "%20")));
            short.push(SecretString::new(encoded));
            let json = serde_json::Value::String(secret.expose().into()).to_string();
            short.push(SecretString::new(json[1..json.len() - 1].into()));
        }
        Self {
            guard: Redactor::from_secrets(secrets),
            short,
        }
    }

    pub(crate) fn redact_str(&self, text: &str) -> (String, usize) {
        self.finish(self.guard.redact_str(text))
    }

    pub(crate) fn finish(&self, (text, mut count): (String, usize)) -> (String, usize) {
        if self.short.is_empty() {
            return (text, count);
        }
        let mut output = String::new();
        let mut rest = text.as_str();
        while !rest.is_empty() {
            if let Some(after) = rest.strip_prefix(REDACTED_MARKER) {
                output.push_str(REDACTED_MARKER);
                rest = after;
                continue;
            }
            let longest = self
                .short
                .iter()
                .filter(|s| rest.starts_with(s.expose()))
                .map(SecretString::len)
                .max();
            if let Some(len) = longest {
                output.push_str(REDACTED_MARKER);
                count += 1;
                rest = &rest[len..];
            } else {
                let ch = rest.chars().next().expect("nonempty response text");
                output.push(ch);
                rest = &rest[ch.len_utf8()..];
            }
        }
        (output, count)
    }
}
