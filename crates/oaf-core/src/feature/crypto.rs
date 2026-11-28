// SPDX-License-Identifier: MIT
//! XTEA-CTR obfuscation and CRC-32 for the OAF-Rust feature database.
//!
//! The container format is this project's own design. XTEA (Wheeler & Needham,
//! 1997) and CRC-32 are standard, publicly documented algorithms; the key below
//! is this project's own symmetric key and provides obfuscation only — it is
//! not a security boundary.
//!
//! Header (32 bytes, little-endian except the magic):
//! | offset | size | field      |
//! |--------|------|------------|
//! | 0      | 4    | magic "OAF1"|
//! | 4      | 2    | version (1) |
//! | 6      | 2    | algorithm (1 = XTEA-CTR) |
//! | 8      | 8    | plain_len   |
//! | 16     | 4    | crc32(plain)|
//! | 20     | 4    | reserved (0)|
//! | 24     | 8    | nonce       |
//! | 32     | ...  | ciphertext  |

use crate::{OafError, Result};

pub const MAGIC: [u8; 4] = *b"OAF1";
pub const FORMAT_VERSION: u16 = 1;
pub const ALGORITHM_XTEA_CTR: u16 = 1;
pub const HEADER_SIZE: usize = 32;

/// This project's own symmetric key (obfuscation only).
const KEY: [u32; 4] = [0x1a2b_3c4d, 0x5e6f_7081, 0x92a3_b4c5, 0xd6e7_f809];
const XTEA_DELTA: u32 = 0x9e37_79b9;
const XTEA_ROUNDS: u32 = 32;

/// Standard reflected CRC-32 (poly 0xEDB88320).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

/// One XTEA round block encryption over `[u32; 2]` (32 rounds).
fn xtea_encrypt_block(block: &mut [u32; 2]) {
    let mut v0 = block[0];
    let mut v1 = block[1];
    let mut sum: u32 = 0;
    for _ in 0..XTEA_ROUNDS {
        v0 = v0.wrapping_add(
            (((v1 << 4) ^ (v1 >> 5)).wrapping_add(v1))
                ^ (sum.wrapping_add(KEY[(sum & 3) as usize])),
        );
        sum = sum.wrapping_add(XTEA_DELTA);
        v1 = v1.wrapping_add(
            (((v0 << 4) ^ (v0 >> 5)).wrapping_add(v0))
                ^ (sum.wrapping_add(KEY[((sum >> 11) & 3) as usize])),
        );
    }
    block[0] = v0;
    block[1] = v1;
}

/// XTEA in counter mode. Encrypting and decrypting are the same operation.
fn xtea_ctr_crypt(data: &mut [u8], nonce: u64) {
    let mut counter = nonce;
    let mut offset = 0usize;
    while offset < data.len() {
        let mut block = [counter as u32, (counter >> 32) as u32];
        xtea_encrypt_block(&mut block);
        let mut stream = [0u8; 8];
        stream[..4].copy_from_slice(&block[0].to_le_bytes());
        stream[4..].copy_from_slice(&block[1].to_le_bytes());
        for b in stream {
            if offset >= data.len() {
                break;
            }
            data[offset] ^= b;
            offset += 1;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Decrypt an encrypted feature database, returning the plaintext bytes.
pub fn decrypt_feature_file(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() < HEADER_SIZE {
        return Err(OafError::Crypto("file smaller than 32-byte header".into()));
    }
    if bytes[..4] != MAGIC {
        return Err(OafError::Crypto("bad magic (expected \"OAF1\")".into()));
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != FORMAT_VERSION {
        return Err(OafError::Crypto(format!(
            "unsupported format version {version}"
        )));
    }
    let algorithm = u16::from_le_bytes([bytes[6], bytes[7]]);
    if algorithm != ALGORITHM_XTEA_CTR {
        return Err(OafError::Crypto(format!(
            "unsupported algorithm {algorithm} (expected XTEA-CTR)"
        )));
    }
    let plain_len = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes")) as usize;
    let expected_crc = u32::from_le_bytes(bytes[16..20].try_into().expect("4 bytes"));
    let nonce = u64::from_le_bytes(bytes[24..32].try_into().expect("8 bytes"));
    if plain_len == 0 {
        return Err(OafError::Crypto("plain_len is zero".into()));
    }
    if bytes.len() != HEADER_SIZE + plain_len {
        return Err(OafError::Crypto(format!(
            "length mismatch: header says {plain_len} bytes but file has {}",
            bytes.len() - HEADER_SIZE
        )));
    }
    let mut plain = bytes[HEADER_SIZE..].to_vec();
    xtea_ctr_crypt(&mut plain, nonce);
    if crc32(&plain) != expected_crc {
        return Err(OafError::Crypto(
            "CRC-32 mismatch (corrupt or wrong key)".into(),
        ));
    }
    Ok(plain)
}

/// Encrypt plaintext into the feature database layout using the given nonce.
pub fn encrypt_feature_file(plaintext: &[u8], nonce: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_SIZE + plaintext.len());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&ALGORITHM_XTEA_CTR.to_le_bytes());
    out.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
    out.extend_from_slice(&crc32(plaintext).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    out.extend_from_slice(&nonce.to_le_bytes());
    let mut cipher = plaintext.to_vec();
    xtea_ctr_crypt(&mut cipher, nonce);
    out.extend_from_slice(&cipher);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_known_vector() {
        // Standard CRC-32 check value for "123456789".
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let plain = b"version 1.0.0\nclass 1 Chat\napp 1001 1 Facebook tcp:443:facebook.com:*:*\n";
        let nonce = 0xdead_beef_cafe_f00d;
        let enc = encrypt_feature_file(plain, nonce);
        assert_eq!(&enc[..4], b"OAF1");
        assert_eq!(u16::from_le_bytes([enc[4], enc[5]]), FORMAT_VERSION);
        assert_eq!(u16::from_le_bytes([enc[6], enc[7]]), ALGORITHM_XTEA_CTR);
        let dec = decrypt_feature_file(&enc).expect("decrypt must succeed");
        assert_eq!(dec, plain);
    }

    #[test]
    fn decrypt_rejects_corrupt_crc() {
        let plain = b"hello feature db";
        let mut enc = encrypt_feature_file(plain, 42);
        let last = enc.len() - 1;
        enc[last] ^= 0xff; // flip a ciphertext byte -> decrypted CRC changes
        assert!(decrypt_feature_file(&enc).is_err());
    }

    #[test]
    fn decrypt_rejects_bad_magic() {
        let mut enc = encrypt_feature_file(b"x", 1);
        enc[0] = b'X';
        assert!(decrypt_feature_file(&enc).is_err());
    }
}
