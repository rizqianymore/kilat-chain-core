//! Minimal BIP-350 Bech32m encoder/decoder for `klt1...` error-detecting addresses.

use crate::error::{ChainError, ChainResult};

pub const BECH32M_HRP: &str = "klt";
const BECH32M_CONST: u32 = 0x2bc830a3;
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn create_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0u8; 6]);
    let pm = polymod(&values) ^ BECH32M_CONST;
    let mut out = [0u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ((pm >> (5 * (5 - i))) & 31) as u8;
    }
    out
}

fn verify_checksum(hrp: &str, data: &[u8]) -> bool {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    polymod(&values) == BECH32M_CONST
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> ChainResult<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut ret = Vec::new();
    let maxv: u32 = (1 << to) - 1;
    for &value in data {
        let v = u32::from(value);
        if (v >> from) != 0 {
            return Err(ChainError::InvalidAddress("invalid bit value".into()));
        }
        acc = (acc << from) | v;
        bits += from;
        while bits >= to {
            bits -= to;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            ret.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return Err(ChainError::InvalidAddress("invalid bech32m padding".into()));
    }
    Ok(ret)
}

/// Encodes a 32-byte public key into a checksummed `klt1...` Bech32m address.
pub fn encode_klt1(pubkey: &[u8; 32]) -> ChainResult<String> {
    let data = convert_bits(pubkey, 8, 5, true)?;
    let checksum = create_checksum(BECH32M_HRP, &data);
    let mut out = String::with_capacity(BECH32M_HRP.len() + 1 + data.len() + 6);
    out.push_str(BECH32M_HRP);
    out.push('1');
    for &d in data.iter().chain(checksum.iter()) {
        out.push(CHARSET[d as usize] as char);
    }
    Ok(out)
}

/// Decodes and checksum-verifies a `klt1...` Bech32m address back to 32 bytes.
pub fn decode_klt1(addr: &str) -> ChainResult<[u8; 32]> {
    // BIP-350: a fully uppercase form is valid, but mixed case is ambiguous and
    // must be rejected rather than silently lowercased.
    let has_upper = addr.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = addr.chars().any(|c| c.is_ascii_lowercase());
    if has_upper && has_lower {
        return Err(ChainError::InvalidAddress(
            "mixed-case bech32m address".into(),
        ));
    }
    let lower = addr.to_ascii_lowercase();
    let (hrp, rest) = lower
        .rsplit_once('1')
        .ok_or_else(|| ChainError::InvalidAddress("missing bech32m separator '1'".into()))?;
    if hrp != BECH32M_HRP || rest.len() < 6 {
        return Err(ChainError::InvalidAddress("invalid klt1 prefix".into()));
    }
    let mut data = Vec::with_capacity(rest.len());
    for b in rest.bytes() {
        let pos = CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or_else(|| ChainError::InvalidAddress("invalid bech32m character".into()))?;
        data.push(pos as u8);
    }
    if !verify_checksum(hrp, &data) {
        return Err(ChainError::InvalidAddress(
            "invalid bech32m checksum".into(),
        ));
    }
    let payload = convert_bits(&data[..data.len() - 6], 5, 8, false)?;
    payload
        .try_into()
        .map_err(|_| ChainError::InvalidAddress("decoded key must be 32 bytes".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bech32m_roundtrip_and_detects_typo() {
        let pubkey = [0x42u8; 32];
        let encoded = encode_klt1(&pubkey).unwrap();
        assert!(encoded.starts_with("klt1"));
        assert_eq!(decode_klt1(&encoded).unwrap(), pubkey);

        // Flip a single character and verify checksum rejects it.
        let mut chars: Vec<char> = encoded.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'q' { 'p' } else { 'q' };
        let typo: String = chars.into_iter().collect();
        assert!(decode_klt1(&typo).is_err());

        // All-uppercase is valid, mixed case is not.
        assert_eq!(decode_klt1(&encoded.to_ascii_uppercase()).unwrap(), pubkey);
        let mut mixed: Vec<char> = encoded.chars().collect();
        mixed[0] = 'K';
        let mixed: String = mixed.into_iter().collect();
        assert!(decode_klt1(&mixed).is_err());
    }
}
