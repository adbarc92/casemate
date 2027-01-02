use super::{CanaryIssuer, VerifiedCanary, CANARY_MAX_LEN};
use base64::{engine::general_purpose::{STANDARD, STANDARD_NO_PAD}, Engine};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

const MAX_BYTES: usize = 64 * 1024;
const MAX_CHECKS: usize = 256;

impl CanaryIssuer {
    pub fn scan_stray(&self, text: &str) -> Vec<VerifiedCanary> {
        self.scan_stray_parts([text])
    }

    /// Share both limits across parts. Decoding is single-pass, never recursive.
    pub fn scan_stray_parts<'a>(&self, parts: impl IntoIterator<Item = &'a str>) -> Vec<VerifiedCanary> {
        let mut scan = Scan { issuer: self, checks: MAX_CHECKS, seen: BTreeSet::new(), hits: Vec::new() };
        let mut left = MAX_BYTES;
        for part in parts.into_iter().take(MAX_BYTES) {
            let bytes = &part.as_bytes()[..part.len().min(left)];
            left -= bytes.len();
            scan.text(bytes);
            if scan.checks > 0 && bytes.contains(&b'%') { scan.text(&percent_decode(bytes)); }
            if left == 0 || scan.checks == 0 { break; }
        }
        scan.hits
    }
}

struct Scan<'a> {
    issuer: &'a CanaryIssuer,
    checks: usize,
    seen: BTreeSet<String>,
    hits: Vec<VerifiedCanary>,
}

fn punctuation(b: u8) -> bool { b"._-".contains(&b) }

impl Scan<'_> {
    fn text(&mut self, bytes: &[u8]) {
        self.words(bytes);
        for (i, marker) in bytes.windows(6).enumerate() {
            if self.checks == 0 { break; }
            if !marker[..5].eq_ignore_ascii_case(b"basic") || !marker[5].is_ascii_whitespace() { continue; }
            let mut rest = &bytes[i+6..];
            while rest.first().is_some_and(u8::is_ascii_whitespace) { rest = &rest[1..]; }
            let len = rest.iter().take_while(|b| b.is_ascii_alphanumeric() || b"+/=".contains(b)).count();
            let encoded = &rest[..len];
            if let Ok(decoded) = STANDARD.decode(encoded).or_else(|_| STANDARD_NO_PAD.decode(encoded)) {
                let decoded = Zeroizing::new(decoded);
                for field in decoded.split(|&b| b == b':') { self.words(field); }
            }
        }
    }

    fn words(&mut self, bytes: &[u8]) {
        'words: for word in bytes.split(|&b| !b.is_ascii_alphanumeric() && !punctuation(b)) {
            if self.checks == 0 { break; }
            if word.len() < 32 { continue; }
            // Punctuation can also belong to a prefix or base64url suffix.
            let Some(start) = word.iter().position(u8::is_ascii_alphanumeric) else { continue };
            let end = word.iter().rposition(u8::is_ascii_alphanumeric).unwrap();
            for i in (end+1).saturating_sub(CANARY_MAX_LEN)..=start {
                for len in [32,36].into_iter().chain(48..=CANARY_MAX_LEN) {
                    if i+len <= end || i+len > word.len() { continue; }
                    let candidate = std::str::from_utf8(&word[i..i+len]).expect("ASCII word");
                    self.checks -= 1;
                    if let Some(hit) = self.issuer.verify(candidate) {
                        if self.seen.insert(hit.lease_fingerprint_hex.clone()) { self.hits.push(hit); }
                        continue 'words;
                    }
                    if self.checks == 0 { return; }
                }
            }
        }
    }
}

fn percent_decode(mut bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    while let Some((&first, rest)) = bytes.split_first() {
        bytes = rest;
        if first == b'%' && rest.len() >= 2 {
            let mut byte = [0];
            if hex::decode_to_slice(&rest[..2], &mut byte).is_ok() {
                out.push(byte[0]);
                bytes = &rest[2..];
                continue;
            }
        }
        out.push(first);
    }
    out
}
