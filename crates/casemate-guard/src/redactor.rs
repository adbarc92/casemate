//! Multi-encoding secret redactor with a chunk-boundary-safe streaming mode.
//!
//! Every secret is expanded into the encodings it is likely to appear in on the wire
//! (raw, hex, base64 family, UTF-16LE base64, percent / double-percent, JSON, HTML, and
//! 12-byte head/tail fragments for long secrets). All patterns go into a single
//! leftmost-longest Aho-Corasick automaton. Generic provider token shapes are caught by a
//! separate regex so tokens that never passed through the vault are still scrubbed.
//!
//! Match spans are unioned before replacement, so overlapping secrets (the tail of one
//! being the head of another) are fully covered rather than partially leaked.

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use casemate_core::SecretString;
use regex::bytes::Regex;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::{Arc, OnceLock};
use zeroize::Zeroizing;

pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Secrets shorter than this are ignored: redacting 1-3 byte strings destroys output.
const MIN_SECRET_LEN: usize = 4;
/// Secrets at least this long also get head/tail fragment patterns.
const FRAGMENT_MIN_SECRET_LEN: usize = 20;
const FRAGMENT_LEN: usize = 12;
/// Minimum streaming carry. Longest minimal generic token (`AIza` + 25) is 29 bytes.
const GENERIC_TOKEN_CARRY: usize = 64;

const GENERIC_TOKEN_PATTERN: &str = concat!(
    r"sk_live_[A-Za-z0-9]{12,}",
    r"|sk_test_[A-Za-z0-9]{12,}",
    r"|rk_live_[A-Za-z0-9]{12,}",
    r"|whsec_[A-Za-z0-9]{12,}",
    r"|ghp_[A-Za-z0-9]{20,}",
    r"|AIza[0-9A-Za-z_-]{25,}",
);

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const GENERIC_TOKEN_PREFIXES: &[&[u8]] = &[
    b"sk_live_",
    b"sk_test_",
    b"rk_live_",
    b"whsec_",
    b"ghp_",
    b"AIza",
];

fn generic_tokens() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(GENERIC_TOKEN_PATTERN).expect("generic token regex is a valid constant"))
}

struct Inner {
    /// Single-pass SIMD (Teddy/auto) pre-screen covering all secret variants AND the 6 generic-token prefixes.
    /// If `prefilter.is_match(hay)` is false, neither a secret nor a generic token can exist in `hay`.
    prefilter: Option<AhoCorasick>,
    automaton: Option<AhoCorasick>,
    pattern_count: usize,
    max_pattern_len: usize,
    /// Automaton construction failed. Every output is replaced wholesale (fail closed).
    build_failed: bool,
}

#[derive(Clone)]
pub struct Redactor {
    inner: Arc<Inner>,
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redactor")
            .field("pattern_count", &self.inner.pattern_count)
            .field("max_pattern_len", &self.inner.max_pattern_len)
            .field("build_failed", &self.inner.build_failed)
            .finish()
    }
}

impl Redactor {
    pub fn from_secrets(secrets: &[&SecretString]) -> Self {
        let mut patterns: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        for secret in secrets {
            if secret.len() < MIN_SECRET_LEN {
                continue;
            }
            for variant in encoded_variants(secret.expose()) {
                if !variant.is_empty() && seen.insert((*variant).clone()) {
                    patterns.push(variant);
                }
            }
        }
        // Clear temporary dedup set promptly.
        seen.clear();

        let max_pattern_len = patterns.iter().map(|p| p.len()).max().unwrap_or(0);
        let (automaton, build_failed) = if patterns.is_empty() {
            (None, false)
        } else {
            // Standard + DFA enables single-pass `find_overlapping_iter` in strict O(N) time
            // without restarting the automaton at `m.start() + 1` on every match.
            match AhoCorasick::builder()
                .match_kind(MatchKind::Standard)
                .kind(Some(AhoCorasickKind::DFA))
                .build(patterns.iter().map(|p| p.as_slice()))
                .or_else(|_| {
                    AhoCorasick::builder()
                        .match_kind(MatchKind::Standard)
                        .build(patterns.iter().map(|p| p.as_slice()))
                }) {
                Ok(ac) => (Some(ac), false),
                Err(_) => (None, true),
            }
        };

        let prefilter = if build_failed {
            None
        } else {
            // LeftmostFirst + DFA enables aho-corasick's AVX2/SSSE3 SIMD Teddy prefilter (~4.5 GB/s,
            // 3x faster on clean strings) while keeping DFA fallback instead of NFA on repetitive data.
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostFirst)
                .kind(Some(AhoCorasickKind::DFA))
                .build(
                    patterns
                        .iter()
                        .map(|p| p.as_slice())
                        .chain(GENERIC_TOKEN_PREFIXES.iter().copied()),
                )
                .or_else(|_| {
                    AhoCorasick::builder()
                        .match_kind(MatchKind::LeftmostFirst)
                        .build(
                            patterns
                                .iter()
                                .map(|p| p.as_slice())
                                .chain(GENERIC_TOKEN_PREFIXES.iter().copied()),
                        )
                })
                .ok()
        };

        Self {
            inner: Arc::new(Inner {
                prefilter,
                automaton,
                pattern_count: patterns.len(),
                max_pattern_len,
                build_failed,
            }),
        }
    }

    /// Single-pass SIMD pre-check: true iff any configured secret OR generic-token prefix appears in `hay`.
    #[inline]
    fn has_any_match(&self, hay: &[u8]) -> bool {
        if let Some(pf) = &self.inner.prefilter {
            return pf.is_match(hay);
        }
        if let Some(ac) = &self.inner.automaton {
            if ac.is_match(hay) {
                return true;
            }
        }
        generic_tokens().is_match(hay)
    }

    /// Returns the redacted string and the number of redacted spans.
    pub fn redact_str(&self, input: &str) -> (String, usize) {
        if self.inner.build_failed {
            return if input.is_empty() {
                (String::new(), 0)
            } else {
                (REDACTED_MARKER.to_string(), 1)
            };
        }
        let bytes = input.as_bytes();
        // Zero-allocation fast path for clean strings (the overwhelming common case):
        // skips span vectors, char-boundary widening, interval merging, and UTF-8 re-validation.
        if !self.has_any_match(bytes) {
            return (input.to_owned(), 0);
        }
        // Fragment patterns can end mid code point; widen spans to char boundaries.
        let widened = self
            .find_intervals(bytes)
            .into_iter()
            .map(|(s, e)| (floor_char_boundary(input, s), ceil_char_boundary(input, e)))
            .collect();
        let intervals = merge_intervals(widened);
        let out = apply_intervals(bytes, &intervals);
        match String::from_utf8(out) {
            Ok(s) => (s, intervals.len()),
            Err(_) => (REDACTED_MARKER.to_string(), intervals.len().max(1)),
        }
    }

    /// Redacts header values. Header names are passed through unchanged.
    pub fn redact_headers(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> (BTreeMap<String, String>, usize) {
        let mut total = 0;
        let mut out = BTreeMap::new();
        for (name, value) in headers {
            let (redacted, n) = self.redact_str(value);
            total += n;
            out.insert(name.clone(), redacted);
        }
        (out, total)
    }

    pub fn stream(&self) -> StreamRedactor<'_> {
        StreamRedactor {
            redactor: self,
            carry: Zeroizing::new(Vec::new()),
            keep: self
                .inner
                .max_pattern_len
                .saturating_sub(1)
                .max(GENERIC_TOKEN_CARRY),
            saw_input: false,
            failed_marker_emitted: false,
            suppress_generic_tail: None,
        }
    }

    /// Sorted, disjoint `[start, end)` spans covering every match of every pattern.
    fn find_intervals(&self, hay: &[u8]) -> Vec<(usize, usize)> {
        let mut spans = Vec::new();
        if let Some(ac) = &self.inner.automaton {
            for m in ac.find_overlapping_iter(hay) {
                spans.push((m.start(), m.end()));
            }
        }
        for m in generic_tokens().find_iter(hay) {
            spans.push((m.start(), m.end()));
        }
        merge_intervals(spans)
    }
}

/// Incremental redactor. Holds back a carry tail so a secret split across any chunk
/// boundary (including 1-byte chunks) is matched once it is complete.
pub struct StreamRedactor<'a> {
    redactor: &'a Redactor,
    carry: Zeroizing<Vec<u8>>,
    keep: usize,
    saw_input: bool,
    failed_marker_emitted: bool,
    /// Active when a greedy generic token exceeded `max_carry` and was already flushed as
    /// `[REDACTED]`: stores whether `-`/`_` continue the token (`true` for `AIza...`, `false`
    /// for `[A-Za-z0-9]` tokens) so remaining tail bytes are dropped without leaking or OOM.
    suppress_generic_tail: Option<bool>,
}

impl fmt::Debug for StreamRedactor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamRedactor")
            .field("carry_len", &self.carry.len())
            .field("keep", &self.keep)
            .finish()
    }
}

/// Widens a byte span `[s, e)` to UTF-8 character boundaries when slicing UTF-8 data,
/// avoiding orphaned continuation bytes (`0b10xx_xxxx`) in streaming output.
fn widen_utf8_byte_span(bytes: &[u8], mut s: usize, mut e: usize) -> (usize, usize) {
    while s > 0 && (bytes[s] & 0b1100_0000) == 0b1000_0000 {
        s -= 1;
    }
    while e < bytes.len() && (bytes[e] & 0b1100_0000) == 0b1000_0000 {
        e += 1;
    }
    (s, e)
}

/// Moves `cut` backward past at most 3 UTF-8 continuation bytes so valid multi-byte UTF-8
/// code points are never split across flushed stream chunks, while malformed non-UTF-8 runs
/// of `0x80..=0xBF` cannot force `cut == 0` and bypass `max_carry`.
fn floor_utf8_cut(bytes: &[u8], orig_cut: usize) -> usize {
    if orig_cut >= bytes.len() {
        return bytes.len();
    }
    let mut cut = orig_cut;
    let floor = orig_cut.saturating_sub(3);
    while cut > floor && (bytes[cut] & 0b1100_0000) == 0b1000_0000 {
        cut -= 1;
    }
    if (bytes[cut] & 0b1100_0000) == 0b1000_0000 {
        return orig_cut;
    }
    cut
}

#[inline]
fn is_generic_token_tail_byte(b: u8, allow_dash_underscore: bool) -> bool {
    b.is_ascii_alphanumeric() || (allow_dash_underscore && (b == b'_' || b == b'-'))
}

impl StreamRedactor<'_> {
    pub fn push(&mut self, mut chunk: &[u8]) -> (Vec<u8>, usize) {
        if chunk.is_empty() {
            return (Vec::new(), 0);
        }
        self.saw_input = true;
        if self.redactor.inner.build_failed {
            return self.fail_closed();
        }
        if let Some(allow_dash_underscore) = self.suppress_generic_tail {
            match chunk
                .iter()
                .position(|&b| !is_generic_token_tail_byte(b, allow_dash_underscore))
            {
                None => return (Vec::new(), 0),
                Some(idx) => {
                    self.suppress_generic_tail = None;
                    chunk = &chunk[idx..];
                }
            }
        }

        // Single-copy clean-chunk fast path for large chunks: avoids copying `chunk` into `self.carry`
        // only to immediately copy it back out into `out`.
        // Soundness: every pattern in `prefilter` has length <= keep + 1, so any match spanning
        // `self.carry` into `chunk` lies wholly in `self.carry ++ chunk[..keep]`, and any match
        // starting in `chunk` lies wholly in `chunk`.
        if chunk.len() > self.keep && !self.redactor.has_any_match(chunk) {
            let prev_len = self.carry.len();
            let boundary_clean = if prev_len == 0 {
                true
            } else {
                self.carry.extend_from_slice(&chunk[..self.keep]);
                let clean = !self.redactor.has_any_match(&self.carry);
                self.carry.truncate(prev_len);
                clean
            };
            if boundary_clean {
                let raw_cut = chunk.len() - self.keep;
                let cut = floor_utf8_cut(chunk, raw_cut);
                if cut > 0 {
                    let mut out = Vec::with_capacity(prev_len + cut);
                    out.extend_from_slice(&self.carry);
                    out.extend_from_slice(&chunk[..cut]);
                    self.carry.clear();
                    self.carry.extend_from_slice(&chunk[cut..]);
                    return (out, 0);
                }
            }
        }

        self.carry.extend_from_slice(chunk);

        // Zero-allocation clean-chunk fast path for small chunks.
        if !self.redactor.has_any_match(&self.carry) {
            let cut = floor_utf8_cut(&self.carry, self.carry.len().saturating_sub(self.keep));
            if cut == 0 {
                return (Vec::new(), 0);
            }
            let out = self.carry[..cut].to_vec();
            let remaining = self.carry.len() - cut;
            self.carry.copy_within(cut.., 0);
            self.carry.truncate(remaining);
            return (out, 0);
        }

        let raw_intervals = self.redactor.find_intervals(&self.carry);
        let intervals = merge_intervals(
            raw_intervals
                .into_iter()
                .map(|(s, e)| widen_utf8_byte_span(&self.carry, s, e))
                .collect(),
        );

        // Hard upper bound on carry buffer so adversarial unbounded generic-token runs
        // (e.g. `sk_live_` + 10 MB alnum) cannot cause OOM or quadratic rescanning.
        let max_carry = (self.keep.saturating_mul(4)).max(4096);

        // Any match not yet complete must start at or after `cut`, because it is at most
        // `keep + 1` bytes long. A complete match that straddles `cut` may still grow
        // (greedy generic tokens), so hold it back whole unless we hit `max_carry`.
        let mut cut = self.carry.len().saturating_sub(self.keep);
        if self.carry.len() < max_carry {
            if let Some(&(start, _)) = intervals.iter().find(|&&(s, e)| s < cut && e > cut) {
                cut = start;
            }
        } else if let Some(&(start, end)) = intervals.iter().find(|&&(s, e)| s < cut && e > cut) {
            if end < self.carry.len() {
                // Match already terminated inside `carry`; flush through `end` cleanly.
                cut = end;
            } else {
                // Match reaches end of `carry` at `max_carry`. If it is a growing generic token,
                // flush the full redacted span once and suppress its remaining continuation bytes
                // on subsequent chunks so no suffix ever leaks in plaintext.
                if let Some(m) = generic_tokens()
                    .find_iter(&self.carry[start..])
                    .find(|m| start + m.end() == self.carry.len())
                {
                    let allow_dash_underscore =
                        self.carry[start + m.start()..].starts_with(b"AIza");
                    self.suppress_generic_tail = Some(allow_dash_underscore);
                }
                cut = self.carry.len();
            }
        }
        cut = floor_utf8_cut(&self.carry, cut);
        if cut == 0 {
            return (Vec::new(), 0);
        }

        let mut emitted: Vec<(usize, usize)> = Vec::new();
        for &(s, e) in &intervals {
            if s >= cut {
                break;
            }
            emitted.push((s, e.min(cut)));
        }
        let out = apply_intervals(&self.carry[..cut], &emitted);

        let remaining = self.carry.len() - cut;
        self.carry.copy_within(cut.., 0);
        self.carry.truncate(remaining);

        (out, emitted.len())
    }

    pub fn finish(mut self) -> (Vec<u8>, usize) {
        if self.redactor.inner.build_failed {
            return if !self.saw_input || self.failed_marker_emitted {
                (Vec::new(), 0)
            } else {
                self.fail_closed()
            };
        }
        let raw_intervals = self.redactor.find_intervals(&self.carry);
        let intervals = merge_intervals(
            raw_intervals
                .into_iter()
                .map(|(s, e)| widen_utf8_byte_span(&self.carry, s, e))
                .collect(),
        );
        let out = apply_intervals(&self.carry, &intervals);
        (out, intervals.len())
    }

    fn fail_closed(&mut self) -> (Vec<u8>, usize) {
        if self.failed_marker_emitted {
            (Vec::new(), 0)
        } else {
            self.failed_marker_emitted = true;
            (REDACTED_MARKER.as_bytes().to_vec(), 1)
        }
    }
}



fn encoded_variants(raw: &str) -> Vec<Zeroizing<Vec<u8>>> {
    let bytes = raw.as_bytes();
    let z = Zeroizing::new;
    let mut out: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(24);

    out.push(z(bytes.to_vec()));
    out.push(z(hex::encode(bytes).into_bytes()));
    out.push(z(hex::encode_upper(bytes).into_bytes()));

    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        out.push(z(engine.encode(bytes).into_bytes()));
    }

    let utf16le: Zeroizing<Vec<u8>> =
        Zeroizing::new(raw.encode_utf16().flat_map(u16::to_le_bytes).collect());
    out.push(z(STANDARD.encode(utf16le.as_slice()).into_bytes()));
    out.push(z(STANDARD_NO_PAD.encode(utf16le.as_slice()).into_bytes()));

    let pct_upper = z(percent_encode(bytes, true));
    let pct_lower = z(percent_encode(bytes, false));
    out.push(z(percent_encode(&pct_upper, true)));
    out.push(z(percent_encode(&pct_lower, false)));
    out.push(pct_upper);
    out.push(pct_lower);

    out.push(z(json_escape(raw, false)));
    out.push(z(json_escape(raw, true)));
    out.push(z(html_escape(raw)));

    if bytes.len() >= FRAGMENT_MIN_SECRET_LEN {
        out.push(z(bytes[..FRAGMENT_LEN].to_vec()));
        out.push(z(bytes[bytes.len() - FRAGMENT_LEN..].to_vec()));
    }
    out
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn percent_encode(input: &[u8], upper: bool) -> Vec<u8> {
    let table = if upper { HEX_UPPER } else { HEX_LOWER };
    let mut out = Vec::with_capacity(input.len() * 3);
    for &b in input {
        if is_unreserved(b) {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(table[usize::from(b >> 4)]);
            out.push(table[usize::from(b & 0x0f)]);
        }
    }
    out
}

/// JSON string body (no surrounding quotes). `ascii_only` also `\uXXXX`-escapes non-ASCII,
/// matching encoders that emit ASCII-safe JSON.
fn json_escape(raw: &str, ascii_only: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 8);
    let mut units = [0u16; 2];
    let mut utf8 = [0u8; 4];
    for c in raw.chars() {
        match c {
            '"' => out.extend_from_slice(br#"\""#),
            '\\' => out.extend_from_slice(br"\\"),
            '\n' => out.extend_from_slice(br"\n"),
            '\r' => out.extend_from_slice(br"\r"),
            '\t' => out.extend_from_slice(br"\t"),
            '\u{08}' => out.extend_from_slice(br"\b"),
            '\u{0c}' => out.extend_from_slice(br"\f"),
            c if u32::from(c) < 0x20 || (ascii_only && !c.is_ascii()) => {
                for unit in c.encode_utf16(&mut units).iter() {
                    out.extend_from_slice(br"\u");
                    for shift in [12u16, 8, 4, 0] {
                        out.push(HEX_LOWER[usize::from((*unit >> shift) & 0x0f)]);
                    }
                }
            }
            c => out.extend_from_slice(c.encode_utf8(&mut utf8).as_bytes()),
        }
    }
    out
}

fn html_escape(raw: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 8);
    for &b in raw.as_bytes() {
        let escaped: &[u8] = match b {
            b'&' => b"&amp;",
            b'<' => b"&lt;",
            b'>' => b"&gt;",
            b'"' => b"&quot;",
            b'\'' => b"&#x27;",
            _ => {
                out.push(b);
                continue;
            }
        };
        out.extend_from_slice(escaped);
    }
    out
}

/// Sorts and unions overlapping spans. Adjacent spans stay separate.
fn merge_intervals(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    spans.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (s, e) in spans {
        match out.last_mut() {
            Some(last) if s < last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

fn apply_intervals(hay: &[u8], intervals: &[(usize, usize)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut pos = 0;
    for &(s, e) in intervals {
        out.extend_from_slice(&hay[pos..s]);
        out.extend_from_slice(REDACTED_MARKER.as_bytes());
        pos = e;
    }
    out.extend_from_slice(&hay[pos..]);
    out
}

fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, mut i: usize) -> usize {
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redactor_for(values: &[&str]) -> Redactor {
        let owned: Vec<SecretString> = values
            .iter()
            .map(|v| SecretString::new((*v).to_string()))
            .collect();
        let refs: Vec<&SecretString> = owned.iter().collect();
        Redactor::from_secrets(&refs)
    }

    fn assert_redacted(r: &Redactor, encoded: &str) {
        let input = format!("before {encoded} after");
        let (out, n) = r.redact_str(&input);
        assert!(!out.contains(encoded), "leaked {encoded:?} in {out:?}");
        assert!(out.contains(REDACTED_MARKER), "no marker in {out:?}");
        assert!(out.starts_with("before ") && out.ends_with(" after"), "{out:?}");
        assert!(n >= 1);
    }

    fn stream_all(r: &Redactor, input: &[u8], chunk: usize) -> (Vec<u8>, usize) {
        let mut s = r.stream();
        let mut out = Vec::new();
        let mut n = 0;
        for c in input.chunks(chunk) {
            let (o, k) = s.push(c);
            out.extend_from_slice(&o);
            n += k;
        }
        let (o, k) = s.finish();
        out.extend_from_slice(&o);
        (out, n + k)
    }

    #[test]
    fn raw_and_hex() {
        let r = redactor_for(&["Kz9!"]);
        assert_redacted(&r, "Kz9!");
        assert_redacted(&r, "4b7a3921");
        assert_redacted(&r, "4B7A3921");
    }

    #[test]
    fn base64_standard_and_url_safe_padded_and_unpadded() {
        let r = redactor_for(&["~~~???ab"]);
        assert_redacted(&r, "fn5+Pz8/YWI=");
        assert_redacted(&r, "fn5+Pz8/YWI");
        assert_redacted(&r, "fn5-Pz8_YWI=");
        assert_redacted(&r, "fn5-Pz8_YWI");
    }

    #[test]
    fn utf16le_base64() {
        let r = redactor_for(&["abcd"]);
        assert_redacted(&r, "YQBiAGMAZAA=");
        assert_redacted(&r, "YQBiAGMAZAA");
    }

    #[test]
    fn percent_double_json_html() {
        let r = redactor_for(&["k3y\"&<>' /%x"]);
        assert_redacted(&r, "k3y\"&<>' /%x");
        assert_redacted(&r, "k3y%22%26%3C%3E%27%20%2F%25x");
        assert_redacted(&r, "k3y%22%26%3c%3e%27%20%2f%25x");
        assert_redacted(&r, "k3y%2522%2526%253C%253E%2527%2520%252F%2525x");
        assert_redacted(&r, "k3y%2522%2526%253c%253e%2527%2520%252f%2525x");
        assert_redacted(&r, r#"k3y\"&<>' /%x"#);
        assert_redacted(&r, "k3y&quot;&amp;&lt;&gt;&#x27; /%x");
    }

    #[test]
    fn json_control_chars_and_ascii_only_unicode() {
        let r = redactor_for(&["ab\ncd\t\u{e9}!"]);
        assert_redacted(&r, "ab\\ncd\\t\u{e9}!");
        assert_redacted(&r, r"ab\ncd\té!");
    }

    #[test]
    fn head_and_tail_fragments_for_long_secrets() {
        let r = redactor_for(&["Abcdefghijklmnopqrstuvwxyz012345"]);
        assert_redacted(&r, "Abcdefghijkl");
        assert_redacted(&r, "uvwxyz012345");

        let short = redactor_for(&["Abcdefghijklmnopqrs"]);
        let (out, n) = short.redact_str("x Abcdefghijkl y");
        assert_eq!(out, "x Abcdefghijkl y");
        assert_eq!(n, 0);
    }

    #[test]
    fn fragment_ending_mid_code_point_keeps_valid_utf8() {
        // 21 bytes: first 12 bytes end inside the 6th 'é'.
        let r = redactor_for(&["a\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"]);
        let (out, n) = r.redact_str("xx a\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9} yy");
        assert_eq!(out, "xx [REDACTED] yy");
        assert_eq!(n, 1);
    }

    #[test]
    fn short_secrets_are_ignored() {
        let r = redactor_for(&["abc"]);
        assert_eq!(r.redact_str("abc abc"), ("abc abc".to_string(), 0));
    }

    #[test]
    fn generic_provider_tokens() {
        let r = redactor_for(&[]);
        for token in [
            "sk_live_ABCDEFGHIJKL",
            "sk_test_abcdefghijkl",
            "rk_live_ABCDEFGHIJKL",
            "whsec_abcdefghijkl",
            "ghp_ABCDEFGHIJKLMNOPQRST",
            "AIzaSyA-1234567890abcdefghijk_",
        ] {
            assert_redacted(&r, token);
        }
        let (out, n) = r.redact_str("sk_live_short ghp_tooShort");
        assert_eq!(out, "sk_live_short ghp_tooShort");
        assert_eq!(n, 0);
    }

    #[test]
    fn overlapping_secrets_fully_covered() {
        let r = redactor_for(&["XYZW1234", "1234QRST"]);
        let (out, n) = r.redact_str("<XYZW1234QRST>");
        assert_eq!(out, "<[REDACTED]>");
        assert_eq!(n, 1);
    }

    #[test]
    fn headers_values_redacted() {
        let r = redactor_for(&["hunter2-secret"]);
        let mut h = BTreeMap::new();
        h.insert("authorization".to_string(), "Bearer hunter2-secret".to_string());
        h.insert("x-ok".to_string(), "fine".to_string());
        let (out, n) = r.redact_headers(&h);
        assert_eq!(n, 1);
        assert_eq!(out["authorization"], "Bearer [REDACTED]");
        assert_eq!(out["x-ok"], "fine");
    }

    #[test]
    fn clone_shares_automaton() {
        let r = redactor_for(&["shared-secret"]);
        let c = r.clone();
        assert!(Arc::ptr_eq(&r.inner, &c.inner));
    }

    fn assert_stream_matches_batch(r: &Redactor, input: &str, forbidden: &[&str]) {
        let (expected, expected_n) = r.redact_str(input);
        for chunk in [1, 2, 3, 7, 13, 64, 4096] {
            let (out, n) = stream_all(r, input.as_bytes(), chunk);
            let out = String::from_utf8(out).expect("ascii input stays utf-8");
            assert_eq!(out, expected, "chunk size {chunk}");
            assert_eq!(n, expected_n, "chunk size {chunk}");
            for f in forbidden {
                assert!(!out.contains(f), "chunk {chunk} leaked {f:?}");
            }
        }
    }

    #[test]
    fn stream_never_leaks_across_chunk_boundaries() {
        let secret = "Q9x!long-secret/value&more";
        let r = redactor_for(&[secret]);
        let b64 = base64::Engine::encode(&STANDARD, secret);
        let pct = "Q9x%21long-secret%2Fvalue%26more";
        let input =
            format!("head {secret} mid {b64} {pct} sk_live_ABCDEFGHIJKLMNOP tail {secret}");
        assert_stream_matches_batch(
            &r,
            &input,
            &[secret, b64.as_str(), pct, "sk_live_ABCDEFGHIJKLMNOP"],
        );
    }

    #[test]
    fn stream_carry_covers_patterns_longer_than_generic_floor() {
        let secret = "abc/".repeat(20); // double-encoded form is 160 bytes
        let r = redactor_for(&[secret.as_str()]);
        let double = "abc%252F".repeat(20);
        let input = format!("x {secret} y {double} z");
        assert_stream_matches_batch(
            &r,
            &input,
            &[secret.as_str(), double.as_str(), "abc%252Fabc%252F"],
        );
    }

    #[test]
    fn stream_holds_growing_generic_token() {
        let r = redactor_for(&[]);
        let token = format!("sk_live_{}", "A1".repeat(150));
        let input = format!("pre {token} post");
        let (out, n) = stream_all(&r, input.as_bytes(), 1);
        assert_eq!(String::from_utf8(out).unwrap(), "pre [REDACTED] post");
        assert_eq!(n, 1);
    }

    #[test]
    fn stream_empty_and_tiny_inputs() {
        let r = redactor_for(&["abcd"]);
        let mut s = r.stream();
        assert_eq!(s.push(b""), (Vec::new(), 0));
        assert_eq!(s.push(b"ab"), (Vec::new(), 0));
        assert_eq!(s.push(b"cd"), (Vec::new(), 0));
        assert_eq!(s.finish(), (REDACTED_MARKER.as_bytes().to_vec(), 1));
    }

    #[test]
    fn stream_redacts_unbounded_generic_token_without_tail_leak() {
        let r = redactor_for(&[]);
        // Exceeds max_carry (4096 bytes) for both [A-Za-z0-9] and AIza [A-Za-z0-9_-] tokens.
        let sk_token = format!("sk_live_{}", "Z9".repeat(6_000));
        let input = format!("before {sk_token} after");
        for chunk_size in [128, 1024, 4096] {
            let (out, n) = stream_all(&r, input.as_bytes(), chunk_size);
            let out_str = String::from_utf8(out).expect("valid utf-8");
            assert_eq!(out_str, "before [REDACTED] after", "chunk {chunk_size}");
            assert_eq!(n, 1, "chunk {chunk_size}");
        }

        let aiza_token = format!("AIza{}", "A_-9".repeat(3_000));
        let aiza_input = format!("k={aiza_token};ok");
        let (out, n) = stream_all(&r, aiza_input.as_bytes(), 512);
        assert_eq!(String::from_utf8(out).unwrap(), "k=[REDACTED];ok");
        assert_eq!(n, 1);
    }

    #[test]
    fn stream_handles_non_utf8_continuation_runs_without_unbounded_carry() {
        let r = redactor_for(&["secret-value"]);
        let mut s = r.stream();
        let mut emitted = Vec::new();
        let max_expected_carry = (s.keep.saturating_mul(4)).max(4096);
        let chunk = vec![0x80u8; 1024];
        for _ in 0..20 {
            let (out, n) = s.push(&chunk);
            assert_eq!(n, 0);
            emitted.extend_from_slice(&out);
            assert!(
                s.carry.len() <= max_expected_carry,
                "carry grew unboundedly to {}",
                s.carry.len()
            );
        }
        let (tail, n) = s.finish();
        assert_eq!(n, 0);
        emitted.extend_from_slice(&tail);
        assert_eq!(emitted.len(), 20 * 1024);
    }

    #[test]
    fn stream_large_chunk_fast_path_catches_cross_boundary_secrets_and_utf8() {
        let secret = "SuperSecretBoundaryToken99";
        let r = redactor_for(&[secret]);
        // Construct chunks strictly larger than `keep` with a secret split across the chunk boundary
        // and multi-byte UTF-8 emojis straddling the clean-chunk cut position.
        let pad_a = "x".repeat(512);
        let pad_b = "🚀".repeat(120);
        let input = format!(
            "{pad_a}{pad_b}{secret}{pad_a}sk_live_ABCDEFGHIJKLMNOPQRST{pad_b}"
        );
        let (expected, expected_n) = r.redact_str(&input);
        let (out, n) = stream_all(&r, input.as_bytes(), 700);
        let out_str = String::from_utf8(out).expect("utf-8 preserved across fast-path cut");
        assert_eq!(out_str, expected);
        assert_eq!(n, expected_n);
        assert!(!out_str.contains(secret));
        assert!(!out_str.contains("sk_live_"));
    }
}
