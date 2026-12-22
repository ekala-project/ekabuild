//! Nix's base-32 encoding.
//!
//! The alphabet omits `e`, `o`, `t` and `u`, and the encoding reads the
//! input from its *last* bit, so it is not RFC 4648 base32. Mirrors
//! `nix::BaseNix32` in upstream `libutil`.

/// Nix base-32 alphabet.
pub const ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// Length of the nix32 encoding of `len` bytes.
pub const fn encoded_len(len: usize) -> usize {
    if len == 0 { 0 } else { (len * 8 - 1) / 5 + 1 }
}

/// Error decoding a nix32 string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("nix32 string has length {got}, expected {expected}")]
    Length { got: usize, expected: usize },
    #[error("invalid nix32 character {0:?}")]
    Character(char),
    #[error("nix32 string has bits set beyond the decoded length")]
    Overflow,
}

/// Encode bytes as nix32.
pub fn encode(bytes: &[u8]) -> String {
    (0..encoded_len(bytes.len()))
        .rev()
        .map(|n| {
            let b = n * 5;
            let (i, j) = (b / 8, b % 8);
            let lo = bytes[i] >> j;
            let hi = match bytes.get(i + 1) {
                Some(&next) if j > 3 => next << (8 - j),
                _ => 0,
            };
            char::from(ALPHABET[usize::from((lo | hi) & 0x1f)])
        })
        .collect()
}

fn digit(c: u8) -> Option<u8> {
    ALPHABET.iter().position(|&a| a == c).map(|p| p as u8)
}

/// Decode a nix32 string into exactly `len` bytes.
pub fn decode(s: &str, len: usize) -> Result<Vec<u8>, DecodeError> {
    let expected = encoded_len(len);
    if s.len() != expected {
        return Err(DecodeError::Length {
            got: s.len(),
            expected,
        });
    }
    let mut out = vec![0u8; len];
    for (n, c) in s.bytes().rev().enumerate() {
        let d = digit(c).ok_or(DecodeError::Character(char::from(c)))?;
        let b = n * 5;
        let (i, j) = (b / 8, b % 8);
        let v = u16::from(d) << j;
        out[i] |= v as u8;
        let carry = (v >> 8) as u8;
        match out.get_mut(i + 1) {
            Some(next) => *next |= carry,
            None if carry != 0 => return Err(DecodeError::Overflow),
            None => {}
        }
    }
    Ok(out)
}

/// Whether `s` consists only of nix32 characters.
pub fn is_nix32(s: &str) -> bool {
    s.bytes().all(|c| digit(c).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn known_vector() {
        // `nix hash convert --to nix32 sha256-Kfq38z2JwPPa59Si5B/CZOEl8BQo5TtA6ZQRFaSn9Dw=`
        let bytes = data_encoding::HEXLOWER
            .decode(b"29fab7f33d89c0f3dae7d4a2e41fc264e125f01428e53b40e9941115a4a7f43c")
            .unwrap();
        let s = "0g7llyj1a4clx503pr982kq2bqb4q8gy98nlwzdg7h497prvgyi9";
        assert_eq!(encode(&bytes), s);
        assert_eq!(decode(s, 32).unwrap(), bytes);
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(
            decode("0g7llyj1a4clx503pr982kq2bqb4q8gy98nlwzdg7h497prvgyie", 32),
            Err(DecodeError::Character('e'))
        );
        assert_eq!(
            decode("zg7llyj1a4clx503pr982kq2bqb4q8gy98nlwzdg7h497prvgyi9", 32),
            Err(DecodeError::Overflow)
        );
        assert!(matches!(decode("abc", 32), Err(DecodeError::Length { .. })));
    }

    #[test]
    fn lengths() {
        assert_eq!(encoded_len(16), 26);
        assert_eq!(encoded_len(20), 32);
        assert_eq!(encoded_len(32), 52);
        assert_eq!(encoded_len(64), 103);
    }

    proptest! {
        #[test]
        fn round_trip(bytes in proptest::collection::vec(any::<u8>(), 1..80)) {
            let s = encode(&bytes);
            prop_assert_eq!(s.len(), encoded_len(bytes.len()));
            prop_assert_eq!(decode(&s, bytes.len()).unwrap(), bytes);
        }
    }
}
