//! Stage F2 `os_abi::units` boundary, rounding-carry, overflow-rejection, and const-eval contracts.

use os_abi::units::{
    ByteFormatStyle, bytes_styled_width, duration_human_width, format_bytes_dual_parts,
    format_bytes_iec, format_bytes_raw, format_bytes_si, format_bytes_styled,
    format_duration_human, parse_byte_size, parse_duration_secs,
};

fn fmt_str(f: impl FnOnce(&mut [u8]) -> usize) -> String {
    let mut buf = [0u8; 64];
    let n = f(&mut buf);
    core::str::from_utf8(&buf[..n]).unwrap_or("").to_string()
}

// Compile-time const evaluation proof (MSRV-1.89 const fn).
const CONST_MIB: Option<u64> = parse_byte_size(b"1.5GiB");
const CONST_DUR: Option<u64> = parse_duration_secs(b"7d");
const _: () = {
    assert!(matches!(CONST_MIB, Some(1_610_612_736)));
    assert!(matches!(CONST_DUR, Some(604_800)));
    assert!(ByteFormatStyle::DualIec as u8 == 0);
};

#[test]
fn f2_iec_si_dual_raw_formatting_boundaries_and_rounding_carry() {
    assert_eq!(fmt_str(|b| format_bytes_iec(0, b, 0)), "0 B");
    assert_eq!(fmt_str(|b| format_bytes_iec(512, b, 0)), "512 B");
    assert_eq!(fmt_str(|b| format_bytes_iec(1023, b, 0)), "1023 B");
    assert_eq!(fmt_str(|b| format_bytes_iec(1024, b, 0)), "1.0 KiB");
    assert_eq!(fmt_str(|b| format_bytes_iec(643_072, b, 0)), "628.0 KiB");
    assert_eq!(fmt_str(|b| format_bytes_iec(1_036_288, b, 0)), "1012.0 KiB");
    assert_eq!(
        fmt_str(|b| format_bytes_iec(217_186_304, b, 0)),
        "207.1 MiB"
    );
    // Rounding carry across tier boundary: 1048575 B = 1023.999 KiB -> 1.0 MiB!
    assert_eq!(fmt_str(|b| format_bytes_iec(1_048_575, b, 0)), "1.0 MiB");
    // Exact u64::MAX without overflow: 2^64 - 1 = 16.0 EiB.
    assert_eq!(fmt_str(|b| format_bytes_iec(u64::MAX, b, 0)), "16.0 EiB");

    // SI 1000-based scaling + rounding carry.
    assert_eq!(fmt_str(|b| format_bytes_si(999, b, 0)), "999 B");
    assert_eq!(fmt_str(|b| format_bytes_si(1_000, b, 0)), "1.0 KB");
    assert_eq!(fmt_str(|b| format_bytes_si(999_999, b, 0)), "1.0 MB");
    assert_eq!(fmt_str(|b| format_bytes_si(217_186_304, b, 0)), "217.2 MB");
    assert_eq!(fmt_str(|b| format_bytes_si(u64::MAX, b, 0)), "18.4 EB");

    // DualIec omits redundant parens below 1024 B and includes exact raw bytes above.
    assert_eq!(
        fmt_str(|b| format_bytes_styled(512, ByteFormatStyle::DualIec, b, 0)),
        "512 B"
    );
    assert_eq!(
        fmt_str(|b| format_bytes_styled(217_186_304, ByteFormatStyle::DualIec, b, 0)),
        "207.1 MiB (217186304B)"
    );
    assert_eq!(
        fmt_str(|b| format_bytes_styled(217_186_304, ByteFormatStyle::DualSi, b, 0)),
        "217.2 MB (217186304B)"
    );
    assert_eq!(
        fmt_str(|b| format_bytes_raw(217_186_304, b, 0)),
        "217186304B"
    );

    // Split dual parts & width predictions match actual formatted output across every style.
    for &val in &[
        0u64,
        512,
        999,
        1000,
        1023,
        1024,
        643_072,
        1_048_575,
        217_186_304,
        u64::MAX,
    ] {
        for style in [
            ByteFormatStyle::DualIec,
            ByteFormatStyle::Iec,
            ByteFormatStyle::Si,
            ByteFormatStyle::Raw,
            ByteFormatStyle::DualSi,
        ] {
            let mut buf = [0u8; 64];
            let (p_end, t_end) = format_bytes_dual_parts(val, style, &mut buf, 0);
            assert!(p_end <= t_end);
            assert_eq!(
                bytes_styled_width(val, style),
                t_end,
                "width mismatch for val={val} style={style:?}"
            );
        }
    }
}

#[test]
fn f2_parse_byte_size_and_duration_with_decimal_and_overflow_rejection() {
    assert_eq!(parse_byte_size(b"0"), Some(0));
    assert_eq!(parse_byte_size(b"512B"), Some(512));
    assert_eq!(parse_byte_size(b"512kb"), Some(512_000));
    assert_eq!(parse_byte_size(b"1MiB"), Some(1_048_576));
    assert_eq!(parse_byte_size(b"256mib"), Some(268_435_456));
    assert_eq!(parse_byte_size(b"1.5GiB"), Some(1_610_612_736));
    assert_eq!(parse_byte_size(b"2.25MiB"), Some(2_359_296));
    assert_eq!(parse_byte_size(b"0.5KiB"), Some(512));
    assert_eq!(parse_byte_size(b"10GB"), Some(10_000_000_000));
    // Malformed & overflow rejections.
    assert_eq!(parse_byte_size(b""), None);
    assert_eq!(parse_byte_size(b".5GiB"), None);
    assert_eq!(parse_byte_size(b"1.GiB"), None);
    assert_eq!(parse_byte_size(b"1.5B"), None);
    assert_eq!(parse_byte_size(b"1.2345GiB"), None);
    assert_eq!(parse_byte_size(b"10XB"), None);
    assert_eq!(parse_byte_size(b"99999999PiB"), None);

    // Duration parsing & human formatting.
    assert_eq!(parse_duration_secs(b"45s"), Some(45));
    assert_eq!(parse_duration_secs(b"15M"), Some(900));
    assert_eq!(parse_duration_secs(b"24h"), Some(86_400));
    assert_eq!(parse_duration_secs(b"7d"), Some(604_800));
    assert_eq!(parse_duration_secs(b"999999999999999999d"), None);

    for &(secs, expected) in &[
        (0u64, "0s"),
        (45, "45s"),
        (60, "1m"),
        (725, "12m 05s"),
        (3_600, "1h"),
        (3_725, "1h 02m 05s"),
        (86_400, "1d"),
        (90_061, "1d 01h 01m"),
    ] {
        let s = fmt_str(|b| format_duration_human(secs, b, 0));
        assert_eq!(s, expected);
        assert_eq!(duration_human_width(secs), s.len());
    }
}
