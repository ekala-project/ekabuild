//! nlohmann `json::dump()` (compact, `ensure_ascii = false`), byte-exact.
//!
//! Used for the canonical `__json` of derivations
//! ([`crate::derivation::dump_canonical`]) and for the builder's
//! `.attrs.json` (`ekabuild-build::env`), whose bytes are part of the build
//! contract. Upstream produces it with nlohmann/json 3.12
//! (`nlohmann/detail/output/serializer.hpp`, `.../conversions/to_chars.hpp`,
//! MIT). Floats go through nlohmann's Grisu2, which is *not* always the
//! shortest round-trip form (Rust's `{}`/`{:e}` is), so it is ported here
//! verbatim rather than approximated.

use serde_json::{Map, Value};

/// `json::dump()` of a value.
pub fn dump(v: &Value) -> String {
    let mut out = String::new();
    dump_value(&mut out, v);
    out
}

/// `json::dump()` of an object.
pub fn dump_object(m: &Map<String, Value>) -> String {
    let mut out = String::new();
    dump_map(&mut out, m);
    out
}

fn dump_value(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(f) = n.as_f64() {
                dump_float(out, f);
            } else {
                out.push_str("null");
            }
        }
        Value::String(s) => dump_string(out, s),
        Value::Array(a) => {
            out.push('[');
            for (i, e) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                dump_value(out, e);
            }
            out.push(']');
        }
        Value::Object(m) => dump_map(out, m),
    }
}

/// Entries in `std::map<std::string, json>` order (bytewise keys).
pub fn sorted_entries(m: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut entries: Vec<_> = m.iter().collect();
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    entries
}

fn dump_map(out: &mut String, m: &Map<String, Value>) {
    out.push('{');
    for (i, (k, v)) in sorted_entries(m).into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        dump_string(out, k);
        out.push(':');
        dump_value(out, v);
    }
    out.push('}');
}

/// `serializer::dump_escaped(s, ensure_ascii = false)`.
fn dump_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) <= 0x1f => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `serializer::dump_float`: non-finite as `null`, else `to_chars`.
pub fn dump_float(out: &mut String, x: f64) {
    if !x.is_finite() {
        out.push_str("null");
        return;
    }
    out.push_str(&to_chars(x));
}

/// `nlohmann::detail::to_chars` for `double`.
pub fn to_chars(mut value: f64) -> String {
    let mut out = String::new();
    if value.is_sign_negative() {
        value = -value;
        out.push('-');
    }
    if value == 0.0 {
        out.push_str("0.0");
        return out;
    }
    let (digits, decimal_exponent) = grisu2(value);
    // kMinExp = -4, kMaxExp = digits10 = 15.
    format_buffer(&mut out, &digits, decimal_exponent, -4, 15);
    out
}

/// `diyfp`: `f * 2^e`.
#[derive(Clone, Copy)]
struct DiyFp {
    f: u64,
    e: i32,
}

impl DiyFp {
    fn sub(x: Self, y: Self) -> Self {
        debug_assert!(x.e == y.e && x.f >= y.f);
        Self {
            f: x.f - y.f,
            e: x.e,
        }
    }

    /// The upper 64 bits of the product, rounded (ties up).
    fn mul(x: Self, y: Self) -> Self {
        let (u_lo, u_hi) = (x.f & 0xFFFF_FFFF, x.f >> 32);
        let (v_lo, v_hi) = (y.f & 0xFFFF_FFFF, y.f >> 32);
        let p0 = u_lo * v_lo;
        let p1 = u_lo * v_hi;
        let p2 = u_hi * v_lo;
        let p3 = u_hi * v_hi;
        let mut q = (p0 >> 32) + (p1 & 0xFFFF_FFFF) + (p2 & 0xFFFF_FFFF);
        q += 1 << 31;
        let h = p3 + (p2 >> 32) + (p1 >> 32) + (q >> 32);
        Self {
            f: h,
            e: x.e + y.e + 64,
        }
    }

    fn normalize(mut x: Self) -> Self {
        debug_assert!(x.f != 0);
        while x.f >> 63 == 0 {
            x.f <<= 1;
            x.e -= 1;
        }
        x
    }

    fn normalize_to(x: Self, target_exponent: i32) -> Self {
        let delta = x.e - target_exponent;
        debug_assert!(delta >= 0 && ((x.f << delta) >> delta) == x.f);
        Self {
            f: x.f << delta,
            e: target_exponent,
        }
    }
}

/// `compute_boundaries<double>`: `(w, w-, w+)`.
fn compute_boundaries(value: f64) -> (DiyFp, DiyFp, DiyFp) {
    const PRECISION: i32 = 53;
    const BIAS: i32 = 1024 - 1 + (PRECISION - 1);
    const MIN_EXP: i32 = 1 - BIAS;
    const HIDDEN_BIT: u64 = 1 << (PRECISION - 1);
    let bits = value.to_bits();
    let e = bits >> (PRECISION - 1);
    let f = bits & (HIDDEN_BIT - 1);
    let v = if e == 0 {
        DiyFp { f, e: MIN_EXP }
    } else {
        DiyFp {
            f: f + HIDDEN_BIT,
            e: e as i32 - BIAS,
        }
    };
    let lower_boundary_is_closer = f == 0 && e > 1;
    let m_plus = DiyFp {
        f: 2 * v.f + 1,
        e: v.e - 1,
    };
    let m_minus = if lower_boundary_is_closer {
        DiyFp {
            f: 4 * v.f - 1,
            e: v.e - 2,
        }
    } else {
        DiyFp {
            f: 2 * v.f - 1,
            e: v.e - 1,
        }
    };
    let w_plus = DiyFp::normalize(m_plus);
    let w_minus = DiyFp::normalize_to(m_minus, w_plus.e);
    (DiyFp::normalize(v), w_minus, w_plus)
}

const ALPHA: i32 = -60;

/// `(f, e, k)`: `f * 2^e ≈ 10^k`, every 8th power from `10^-300`.
const CACHED_POWERS: [(u64, i32, i32); 79] = [
    (0xAB70FE17C79AC6CA, -1060, -300),
    (0xFF77B1FCBEBCDC4F, -1034, -292),
    (0xBE5691EF416BD60C, -1007, -284),
    (0x8DD01FAD907FFC3C, -980, -276),
    (0xD3515C2831559A83, -954, -268),
    (0x9D71AC8FADA6C9B5, -927, -260),
    (0xEA9C227723EE8BCB, -901, -252),
    (0xAECC49914078536D, -874, -244),
    (0x823C12795DB6CE57, -847, -236),
    (0xC21094364DFB5637, -821, -228),
    (0x9096EA6F3848984F, -794, -220),
    (0xD77485CB25823AC7, -768, -212),
    (0xA086CFCD97BF97F4, -741, -204),
    (0xEF340A98172AACE5, -715, -196),
    (0xB23867FB2A35B28E, -688, -188),
    (0x84C8D4DFD2C63F3B, -661, -180),
    (0xC5DD44271AD3CDBA, -635, -172),
    (0x936B9FCEBB25C996, -608, -164),
    (0xDBAC6C247D62A584, -582, -156),
    (0xA3AB66580D5FDAF6, -555, -148),
    (0xF3E2F893DEC3F126, -529, -140),
    (0xB5B5ADA8AAFF80B8, -502, -132),
    (0x87625F056C7C4A8B, -475, -124),
    (0xC9BCFF6034C13053, -449, -116),
    (0x964E858C91BA2655, -422, -108),
    (0xDFF9772470297EBD, -396, -100),
    (0xA6DFBD9FB8E5B88F, -369, -92),
    (0xF8A95FCF88747D94, -343, -84),
    (0xB94470938FA89BCF, -316, -76),
    (0x8A08F0F8BF0F156B, -289, -68),
    (0xCDB02555653131B6, -263, -60),
    (0x993FE2C6D07B7FAC, -236, -52),
    (0xE45C10C42A2B3B06, -210, -44),
    (0xAA242499697392D3, -183, -36),
    (0xFD87B5F28300CA0E, -157, -28),
    (0xBCE5086492111AEB, -130, -20),
    (0x8CBCCC096F5088CC, -103, -12),
    (0xD1B71758E219652C, -77, -4),
    (0x9C40000000000000, -50, 4),
    (0xE8D4A51000000000, -24, 12),
    (0xAD78EBC5AC620000, 3, 20),
    (0x813F3978F8940984, 30, 28),
    (0xC097CE7BC90715B3, 56, 36),
    (0x8F7E32CE7BEA5C70, 83, 44),
    (0xD5D238A4ABE98068, 109, 52),
    (0x9F4F2726179A2245, 136, 60),
    (0xED63A231D4C4FB27, 162, 68),
    (0xB0DE65388CC8ADA8, 189, 76),
    (0x83C7088E1AAB65DB, 216, 84),
    (0xC45D1DF942711D9A, 242, 92),
    (0x924D692CA61BE758, 269, 100),
    (0xDA01EE641A708DEA, 295, 108),
    (0xA26DA3999AEF774A, 322, 116),
    (0xF209787BB47D6B85, 348, 124),
    (0xB454E4A179DD1877, 375, 132),
    (0x865B86925B9BC5C2, 402, 140),
    (0xC83553C5C8965D3D, 428, 148),
    (0x952AB45CFA97A0B3, 455, 156),
    (0xDE469FBD99A05FE3, 481, 164),
    (0xA59BC234DB398C25, 508, 172),
    (0xF6C69A72A3989F5C, 534, 180),
    (0xB7DCBF5354E9BECE, 561, 188),
    (0x88FCF317F22241E2, 588, 196),
    (0xCC20CE9BD35C78A5, 614, 204),
    (0x98165AF37B2153DF, 641, 212),
    (0xE2A0B5DC971F303A, 667, 220),
    (0xA8D9D1535CE3B396, 694, 228),
    (0xFB9B7CD9A4A7443C, 720, 236),
    (0xBB764C4CA7A44410, 747, 244),
    (0x8BAB8EEFB6409C1A, 774, 252),
    (0xD01FEF10A657842C, 800, 260),
    (0x9B10A4E5E9913129, 827, 268),
    (0xE7109BFBA19C0C9D, 853, 276),
    (0xAC2820D9623BF429, 880, 284),
    (0x80444B5E7AA7CF85, 907, 292),
    (0xBF21E44003ACDD2D, 933, 300),
    (0x8E679C2F5E44FF8F, 960, 308),
    (0xD433179D9C8CB841, 986, 316),
    (0x9E19DB92B4E31BA9, 1013, 324),
];

/// `get_cached_power_for_binary_exponent`.
fn cached_power(e: i32) -> (u64, i32, i32) {
    let f = ALPHA - e - 1;
    // C++ `/` truncates towards zero, as Rust's does.
    let k = (f * 78913) / (1 << 18) + i32::from(f > 0);
    let index = (300 + k + 7) / 8;
    CACHED_POWERS[index as usize]
}

/// `find_largest_pow10`: `(k, 10^(k-1))` with `10^(k-1) <= n < 10^k`.
fn find_largest_pow10(n: u32) -> (i32, u32) {
    let mut pow10 = 1_000_000_000u32;
    let mut k = 10;
    while k > 1 && n < pow10 {
        pow10 /= 10;
        k -= 1;
    }
    (k, pow10)
}

fn grisu2_round(buf: &mut [u8], dist: u64, delta: u64, mut rest: u64, ten_k: u64) {
    let last = buf.len() - 1;
    while rest < dist
        && delta - rest >= ten_k
        && (rest + ten_k < dist || dist - rest > rest + ten_k - dist)
    {
        buf[last] -= 1;
        rest += ten_k;
    }
}

/// `grisu2_digit_gen`: digits of `V` with `M- <= V <= M+`, adjusting
/// `decimal_exponent`.
fn grisu2_digit_gen(
    decimal_exponent: &mut i32,
    m_minus: DiyFp,
    w: DiyFp,
    m_plus: DiyFp,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(17);
    let mut delta = DiyFp::sub(m_plus, m_minus).f;
    let mut dist = DiyFp::sub(m_plus, w).f;
    let one_e = m_plus.e;
    let one_f = 1u64 << -one_e;
    let mut p1 = (m_plus.f >> -one_e) as u32;
    let mut p2 = m_plus.f & (one_f - 1);

    let (k, mut pow10) = find_largest_pow10(p1);
    let mut n = k;
    while n > 0 {
        let d = p1 / pow10;
        let r = p1 % pow10;
        buf.push(b'0' + d as u8);
        p1 = r;
        n -= 1;
        let rest = (u64::from(p1) << -one_e) + p2;
        if rest <= delta {
            *decimal_exponent += n;
            let ten_n = u64::from(pow10) << -one_e;
            grisu2_round(&mut buf, dist, delta, rest, ten_n);
            return buf;
        }
        pow10 /= 10;
    }

    let mut m = 0;
    loop {
        p2 *= 10;
        let d = p2 >> -one_e;
        let r = p2 & (one_f - 1);
        buf.push(b'0' + d as u8);
        p2 = r;
        m += 1;
        delta *= 10;
        dist *= 10;
        if p2 <= delta {
            break;
        }
    }
    *decimal_exponent -= m;
    grisu2_round(&mut buf, dist, delta, p2, one_f);
    buf
}

/// `grisu2(buf, len, decimal_exponent, value)` for a finite `value > 0`:
/// the digits and the decimal exponent (`value ≈ digits * 10^exp`).
fn grisu2(value: f64) -> (Vec<u8>, i32) {
    let (v, m_minus, m_plus) = compute_boundaries(value);
    let (cf, ce, ck) = cached_power(m_plus.e);
    let c_minus_k = DiyFp { f: cf, e: ce };
    let w = DiyFp::mul(v, c_minus_k);
    let w_minus = DiyFp::mul(m_minus, c_minus_k);
    let w_plus = DiyFp::mul(m_plus, c_minus_k);
    let m_minus = DiyFp {
        f: w_minus.f + 1,
        e: w_minus.e,
    };
    let m_plus = DiyFp {
        f: w_plus.f - 1,
        e: w_plus.e,
    };
    let mut decimal_exponent = -ck;
    let digits = grisu2_digit_gen(&mut decimal_exponent, m_minus, w, m_plus);
    (digits, decimal_exponent)
}

/// `format_buffer`: fixed notation for `10^min_exp <= v < 10^max_exp`,
/// else exponential with at least two exponent digits.
fn format_buffer(
    out: &mut String,
    digits: &[u8],
    decimal_exponent: i32,
    min_exp: i32,
    max_exp: i32,
) {
    let digits = std::str::from_utf8(digits).unwrap_or_default();
    let k = digits.len() as i32;
    let n = k + decimal_exponent;
    if k <= n && n <= max_exp {
        out.push_str(digits);
        out.extend(std::iter::repeat_n('0', (n - k) as usize));
        out.push_str(".0");
    } else if 0 < n && n <= max_exp {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if min_exp < n && n <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-n) as usize));
        out.push_str(digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        let e = n - 1;
        out.push(if e < 0 { '-' } else { '+' });
        let e = e.unsigned_abs();
        if e < 10 {
            out.push('0');
        }
        out.push_str(&e.to_string());
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn floats_basic() {
        for (x, s) in [
            (1.5, "1.5"),
            (1.0, "1.0"),
            (100.0, "100.0"),
            (0.001, "0.001"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1e14, "100000000000000.0"),
            (1e15, "1e+15"),
            (1.25e100, "1.25e+100"),
            (-2.5, "-2.5"),
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (123.456, "123.456"),
            (5e-324, "5e-324"),
            (f64::MAX, "1.7976931348623157e+308"),
        ] {
            assert_eq!(to_chars(x), s, "{x:e}");
        }
    }

    /// `testdata/nlohmann-floats.txt`: `<f64 bits> <nlohmann dump>` for
    /// doubles including ones where Grisu2 is not the shortest form; the
    /// canonical `__json` dump and `.attrs.json` share this printer.
    #[test]
    fn nlohmann_float_vectors() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/nlohmann-floats.txt");
        let text = std::fs::read_to_string(path).unwrap();
        let mut n = 0;
        for line in text.lines() {
            let (bits, want) = line.split_once(' ').unwrap();
            let x = f64::from_bits(u64::from_str_radix(bits, 16).unwrap());
            assert_eq!(to_chars(x), want, "{bits}");
            if x.is_finite() {
                let v = Value::from(x);
                assert_eq!(
                    crate::derivation::dump_canonical(&v),
                    want,
                    "dump_canonical {bits}"
                );
                // Correctly rounded parsing (`float_roundtrip`).
                let parsed: Value = serde_json::from_str(want).unwrap();
                assert_eq!(
                    parsed.as_f64().unwrap().to_bits(),
                    x.to_bits(),
                    "parse {want}"
                );
            }
            n += 1;
        }
        assert!(n >= 3000);
    }

    #[test]
    fn strings_and_order() {
        let v = serde_json::json!({"b": "x\u{1}\u{7f}/é\"\\\n", "a": [1, -2, true, null, 0.5]});
        assert_eq!(
            dump(&v),
            "{\"a\":[1,-2,true,null,0.5],\"b\":\"x\\u0001\u{7f}/é\\\"\\\\\\n\"}"
        );
    }
}
