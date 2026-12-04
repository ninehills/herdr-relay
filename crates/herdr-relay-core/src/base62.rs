use serde::Deserialize;

use crate::error::CoreError;
use crate::types::{PAIRING_VERSION, PairingPayload};

pub const MAX_PAIRING_STRING_BYTES: usize = 8 * 1024;
const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn decode_digit(byte: u8) -> Result<u32, CoreError> {
    match byte {
        b'0'..=b'9' => Ok(u32::from(byte - b'0')),
        b'A'..=b'Z' => Ok(u32::from(byte - b'A') + 10),
        b'a'..=b'z' => Ok(u32::from(byte - b'a') + 36),
        _ => Err(CoreError::InvalidInput(
            "pairing string contains non-base62 character".to_owned(),
        )),
    }
}

fn divmod_62(num: &[u8]) -> Result<(Vec<u8>, usize), CoreError> {
    let mut remainder: u32 = 0;
    let mut next = Vec::with_capacity(num.len());
    for &byte in num {
        let acc = (remainder << 8) | u32::from(byte);
        let q = acc / 62;
        remainder = acc % 62;
        if next.is_empty() && q == 0 {
            continue;
        }
        let q_byte = u8::try_from(q)
            .map_err(|_| CoreError::InvalidInput("base62 quotient overflow".to_owned()))?;
        next.push(q_byte);
    }
    let rem_idx = usize::try_from(remainder)
        .map_err(|_| CoreError::InvalidInput("base62 remainder overflow".to_owned()))?;
    Ok((next, rem_idx))
}

pub fn encode(input: &[u8]) -> Result<String, CoreError> {
    if input.is_empty() {
        return Err(CoreError::InvalidInput(
            "cannot base62-encode empty input".to_owned(),
        ));
    }
    let mut num = input.to_vec();
    let mut digits = Vec::with_capacity(input.len() * 2);

    while !num.is_empty() {
        let (next, rem_idx) = divmod_62(&num)?;
        let ch = ALPHABET
            .get(rem_idx)
            .copied()
            .ok_or_else(|| CoreError::InvalidInput("base62 digit out of range".to_owned()))?;
        digits.push(ch);
        num = next;
    }

    digits.reverse();
    String::from_utf8(digits)
        .map_err(|err| CoreError::InvalidInput(format!("base62 utf8 error: {err}")))
}

pub fn decode(encoded: &str) -> Result<Vec<u8>, CoreError> {
    if encoded.is_empty() {
        return Err(CoreError::InvalidInput(
            "pairing string must not be empty".to_owned(),
        ));
    }
    if encoded.len() > MAX_PAIRING_STRING_BYTES {
        return Err(CoreError::PayloadTooLarge {
            size: encoded.len(),
            max: MAX_PAIRING_STRING_BYTES,
        });
    }

    let mut bytes: Vec<u8> = Vec::with_capacity(encoded.len());
    for ch in encoded.bytes() {
        let mut carry = decode_digit(ch)?;
        for byte in bytes.iter_mut().rev() {
            let val = u32::from(*byte) * 62 + carry;
            let low = u8::try_from(val & 0xff)
                .map_err(|_| CoreError::InvalidInput("base62 byte overflow".to_owned()))?;
            *byte = low;
            carry = val >> 8;
        }
        while carry > 0 {
            let low = u8::try_from(carry & 0xff)
                .map_err(|_| CoreError::InvalidInput("base62 carry overflow".to_owned()))?;
            bytes.insert(0, low);
            carry >>= 8;
        }
    }

    if bytes.is_empty() {
        bytes.push(0);
    }
    Ok(bytes)
}

#[derive(Deserialize)]
struct VersionHeader {
    v: u32,
}

pub fn encode_pairing(payload: &PairingPayload) -> Result<String, CoreError> {
    if payload.v != PAIRING_VERSION {
        return Err(CoreError::VersionMismatch {
            expected: PAIRING_VERSION,
            actual: payload.v,
        });
    }
    if payload.code.is_empty() {
        return Err(CoreError::InvalidInput(
            "pairing code must not be empty".to_owned(),
        ));
    }
    let json = serde_json::to_vec(payload)?;
    if json.len() > MAX_PAIRING_STRING_BYTES {
        return Err(CoreError::PayloadTooLarge {
            size: json.len(),
            max: MAX_PAIRING_STRING_BYTES,
        });
    }
    let encoded = encode(&json)?;
    if encoded.len() > MAX_PAIRING_STRING_BYTES {
        return Err(CoreError::PayloadTooLarge {
            size: encoded.len(),
            max: MAX_PAIRING_STRING_BYTES,
        });
    }
    Ok(encoded)
}

pub fn decode_pairing(encoded: &str) -> Result<PairingPayload, CoreError> {
    let bytes = decode(encoded)?;
    let header: VersionHeader = serde_json::from_slice(&bytes)?;
    if header.v != PAIRING_VERSION {
        return Err(CoreError::VersionMismatch {
            expected: PAIRING_VERSION,
            actual: header.v,
        });
    }
    let payload: PairingPayload = serde_json::from_slice(&bytes)?;
    if payload.code.is_empty() {
        return Err(CoreError::InvalidInput(
            "pairing code must not be empty".to_owned(),
        ));
    }
    if payload.host.is_empty() {
        return Err(CoreError::InvalidInput(
            "pairing host name must not be empty".to_owned(),
        ));
    }
    Ok(payload)
}
