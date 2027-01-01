use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use casemate_core::SecretString;
use casemate_guard::{Redactor, REDACTED_MARKER};

const SIZES: [usize; 13] = [1, 2, 3, 5, 7, 13, 63, 64, 65, 511, 4095, 4096, 4097];

#[derive(Clone, Copy, Debug)]
enum Schedule {
    Fixed(usize),
    Seed(u32),
}

impl Schedule {
    fn next(&mut self) -> usize {
        match self {
            Self::Fixed(n) => *n,
            Self::Seed(x) => {
                *x ^= *x << 13;
                *x ^= *x >> 17;
                *x ^= *x << 5;
                1 + (*x as usize % 127)
            }
        }
    }
}

fn check_streams(r: &Redactor, input: &[u8], expected: &[u8], hits: usize, equal_width: bool) {
    let schedules = SIZES
        .into_iter()
        .map(Schedule::Fixed)
        .chain([0x1234_5678, 0x2468_ace1, 0x3141_5926].map(Schedule::Seed));
    for schedule in schedules {
        let mut splits = schedule;
        let mut stream = r.stream();
        let mut offset = 0;
        let mut emitted = 0;
        let mut count = 0;
        let mut consume = |(bytes, n): (Vec<u8>, usize)| {
            let end = emitted + bytes.len();
            assert_eq!(
                expected.get(emitted..end),
                Some(bytes.as_slice()),
                "{schedule:?}, output offset {emitted}"
            );
            emitted = end;
            count += n;
            end
        };
        while offset < input.len() {
            let next = (offset + splits.next()).min(input.len());
            let written = consume(stream.push(&input[offset..next]));
            // With one output byte per input byte, the outstanding byte count
            // measures buffering without depending on private fields or Debug.
            if equal_width {
                assert!(
                    written <= next && next - written <= 4096,
                    "{schedule:?}: consumed {next}, emitted {written}"
                );
            }
            offset = next;
        }
        consume(stream.finish());
        assert_eq!((emitted, count), (expected.len(), hits), "{schedule:?}");
    }
}

#[test]
fn malformed_byte_runs_preserve_framing_and_make_progress() {
    const FIELD: &str = "tile-00000";
    assert_eq!(FIELD.len(), REDACTED_MARKER.len());
    let r = Redactor::from_secrets(&[&SecretString::new(FIELD.into())]);
    let mut input = Vec::new();
    let mut expected = Vec::new();
    let mut hits = 0;
    let mut record = |prefix: &[u8], suffix: &[u8]| {
        for (out, value) in [(&mut input, FIELD), (&mut expected, REDACTED_MARKER)] {
            out.extend_from_slice(prefix);
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(suffix);
            out.extend_from_slice(b"\0\xfe\xff");
        }
        hits += 1;
    };
    for len in 1..=200 {
        let run: Vec<u8> = (0..len).map(|i| 0x80 + ((i + len) % 64) as u8).collect();
        record(&run, &[]);
    }
    for ch in ['¢', '€', '🟩'] {
        let mut buf = [0; 4];
        let bytes = ch.encode_utf8(&mut buf).as_bytes();
        for len in 1..bytes.len() {
            record(&bytes[..len], &bytes[..len]);
        }
    }
    record(b"\xff\xfe\0", b"\0\xff\xfe");
    check_streams(&r, &input, &expected, hits, true);
}

#[test]
fn encoded_values_match_batch_and_independent_expected_output() {
    // Exactly 20 bytes. Both base64 alphabets and padding policies differ.
    let raw = "ab?cd>xy&<\"'\\\nΩ5678";
    assert_eq!(raw.len(), 20);
    let r = Redactor::from_secrets(&[&SecretString::new(raw.into())]);
    let wide: Vec<_> = raw.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let upper = "ab%3Fcd%3Exy%26%3C%22%27%5C%0A%CE%A95678";
    let lower = "ab%3fcd%3exy%26%3c%22%27%5c%0a%ce%a95678";
    let forms = [
        raw.to_owned(),
        hex::encode(raw),
        hex::encode_upper(raw),
        STANDARD.encode(raw),
        STANDARD_NO_PAD.encode(raw),
        URL_SAFE.encode(raw),
        URL_SAFE_NO_PAD.encode(raw),
        STANDARD.encode(&wide),
        STANDARD_NO_PAD.encode(&wide),
        upper.into(),
        lower.into(),
        upper.replace('%', "%25"),
        lower.replace('%', "%25"),
        r#"ab?cd>xy&<\"'\\\nΩ5678"#.into(),
        r#"ab?cd>xy&<\"'\\\n\u03a95678"#.into(),
        "ab?cd&gt;xy&amp;&lt;&quot;&#x27;\\\nΩ5678".into(),
        raw[..12].into(),
        raw[raw.len() - 12..].into(),
    ];
    // Place each representation across the 4095, 4096 and 4097 cuts.
    let padding = ".".repeat(4096 - 4);
    let expected = format!("{padding}{REDACTED_MARKER}|");
    for form in forms {
        let input = format!("{padding}{form}|");
        let (batch, n) = r.redact_str(&input);
        assert_eq!(n, 1, "batch count for {form:?}");
        assert!(batch == expected, "batch output for {form:?}");
        check_streams(&r, input.as_bytes(), expected.as_bytes(), 1, false);
    }
}

#[test]
fn max_carry_overlap_after_long_generic_token_never_leaks_secret_suffix() {
    let secret = "0123456789-SECRET!";
    assert!(secret.len() < 20, "below fragment floor so full overlap must match");
    let r = Redactor::from_secrets(&[&SecretString::new(secret.into())]);

    let sk_input = format!("pre sk_live_{}{} post", "A".repeat(4088), secret);
    let (batch_sk, batch_sk_n) = r.redact_str(&sk_input);
    assert_eq!(batch_sk, format!("pre {REDACTED_MARKER} post"));
    assert_eq!(batch_sk_n, 1);
    check_streams(&r, sk_input.as_bytes(), batch_sk.as_bytes(), 1, false);

    // Explicit chunk split right between `0123456789` and `-SECRET!` across >4096 bytes.
    let mut sr = r.stream();
    let mut out = Vec::new();
    let mut total_n = 0;
    let c1 = format!("pre sk_live_{}0123456789", "A".repeat(4088));
    let (p1, n1) = sr.push(c1.as_bytes());
    out.extend_from_slice(&p1);
    total_n += n1;
    let (p2, n2) = sr.push(b"-SECRET! post");
    out.extend_from_slice(&p2);
    total_n += n2;
    let (p3, n3) = sr.finish();
    out.extend_from_slice(&p3);
    total_n += n3;
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("SECRET"), "leaked secret suffix: {text}");
    assert_eq!(text, batch_sk);
    assert_eq!(total_n, 1);

    // Same for AIza (allows `-` and `_` inside generic token tail).
    let aiza_secret = "9876543210!AIZA_TAIL";
    let r2 = Redactor::from_secrets(&[&SecretString::new(aiza_secret.into())]);
    let aiza_input = format!("x AIza{}{} y", "B_".repeat(2050), aiza_secret);
    let (batch_aiza, _) = r2.redact_str(&aiza_input);
    assert_eq!(batch_aiza, format!("x {REDACTED_MARKER} y"));
    check_streams(&r2, aiza_input.as_bytes(), batch_aiza.as_bytes(), 1, false);
}

#[test]
fn max_carry_overlapping_configured_secrets_match_batch_without_leak_or_split() {
    let s1 = SecretString::new("AAAA".into());
    let s2 = SecretString::new("AAA_REAL_SECRET".into());
    let r = Redactor::from_secrets(&[&s1, &s2]);

    // 4096 'A's followed by `_REAL_SECRET` must emit one `[REDACTED]` and leak zero bytes.
    let input = format!("{}_REAL_SECRET!", "A".repeat(4096));
    let (batch, batch_n) = r.redact_str(&input);
    assert_eq!(batch, format!("{REDACTED_MARKER}!"));
    assert_eq!(batch_n, 1);
    check_streams(&r, input.as_bytes(), batch.as_bytes(), 1, false);

    // Pure repeated secret across >4096 bytes must stay a single replacement marker.
    let pure = "A".repeat(4100);
    let (batch_pure, n_pure) = r.redact_str(&pure);
    assert_eq!(batch_pure, REDACTED_MARKER);
    assert_eq!(n_pure, 1);
    check_streams(&r, pure.as_bytes(), batch_pure.as_bytes(), 1, false);
}

#[test]
fn malformed_trailing_continuation_byte_is_not_swallowed_by_ascii_match() {
    let r = Redactor::from_secrets(&[&SecretString::new("abcd".into())]);
    let input = b"abcd\x80z";
    let expected = [REDACTED_MARKER.as_bytes(), b"\x80z"].concat();
    check_streams(&r, input, &expected, 1, false);

    // Also verify when >keep trailing bytes force a mid-stream flush right at `\x80`.
    let tail = vec![b'z'; 128];
    let mut long_input = b"abcd\x80".to_vec();
    long_input.extend_from_slice(&tail);
    let mut long_expected = [REDACTED_MARKER.as_bytes(), b"\x80"].concat();
    long_expected.extend_from_slice(&tail);
    check_streams(&r, &long_input, &long_expected, 1, false);
}
