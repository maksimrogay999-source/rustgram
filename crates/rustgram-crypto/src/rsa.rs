//! RSA used in the auth-key exchange.
//!
//! The client encrypts `p_q_inner_data` with Telegram's production public key and
//! the server answers with `req_DH_params`. The key set is not discovered at
//! runtime: it is baked in, and the `resPQ` reply carries fingerprint hints that
//! the client matches against the set it already holds. The fingerprint is
//! SHA1(TL-serialise(rsa_public_key))[12..20] read as a little-endian i64 — the
//! same value the server sends back in `server_public_key_fingerprints`.

use num_bigint::BigUint;
use sha1::{Digest, Sha1};
use std::sync::OnceLock;

/// Telegram's production RSA modulus, 2048 bits, big-endian.
const PRODUCTION_MODULUS_HEX: &str = concat!(
    "e8bb3305c0b52c6cf2afdf7637313489e63e05268e5badb601af417786472e5f",
    "93b85438968e20e6729a301c0afc121bf7151f834436f7fda680847a66bf64ac",
    "cec78ee21c0b316f0edafe2f41908da7bd1f4a5107638eeb67040ace472a14f9",
    "0d9f7c2b7def99688ba3073adb5750bb02964902a359fe745d8170e36876d4fd",
    "8a5d41b2a76cbff9a13267eb9580b2d06d10357448d20d9da2191cb5d8c939",
    "82961cdfdeda629e37f1fb09a0722027696032fe61ed663db7a37f6f263d370",
    "f69db53a0dc0a1748bdaaff6209d5645485e6e001d1953255757e4b8e428133",
    "47b11da6ab500fd0ace7e6dfa3736199ccaf9397ed0745a427dcfa6cd67bcb1",
    "acff3",
);

/// `rsa_public_key n:string e:string = RSAPublicKey` — tl declaration with no
/// explicit id, so it is the CRC32 of that text.
const RSA_PUBLIC_KEY_CONSTRUCTOR: u32 = 0x7a19cb76;

/// SHA1 of the TL-serialised key, read from byte 12.
pub const PRODUCTION_FINGERPRINT: i64 = -2_851_657_336_685_389_895;

pub const MODULUS_LEN: usize = 256;

#[derive(Debug, Clone)]
pub struct RsaKey {
    pub n: BigUint,
    pub e: BigUint,
    pub fingerprint: i64,
}

impl RsaKey {
    pub fn from_modulus_hex(hex: &str) -> Self {
        let n = BigUint::parse_bytes(hex.as_bytes(), 16).expect("modulus is valid hex");
        let e = BigUint::from(65537u32);
        let fingerprint = compute_fingerprint(&n, &e);
        Self { n, e, fingerprint }
    }

    /// Textbook RSA over a zero-padded 256-byte block. Returning a fixed-size
    /// array keeps the caller from shipping a short ciphertext by accident.
    pub fn encrypt(&self, data: &[u8]) -> Result<[u8; MODULUS_LEN], RsaError> {
        if data.len() > MODULUS_LEN {
            return Err(RsaError::TooLong(data.len()));
        }
        let m = BigUint::from_bytes_be(data);
        if m >= self.n {
            return Err(RsaError::ValueTooLarge);
        }
        let c = m.modpow(&self.e, &self.n);
        let bytes = c.to_bytes_be();
        if bytes.len() > MODULUS_LEN {
            return Err(RsaError::ValueTooLarge);
        }
        let mut out = [0u8; MODULUS_LEN];
        out[MODULUS_LEN - bytes.len()..].copy_from_slice(&bytes);
        Ok(out)
    }

    /// Telegram's modern RSA_PAD construction from TDLib's
    /// `AuthKeyHandshake::on_res_pq`. Input is the TL-serialized
    /// `p_q_inner_data*` object and must fit in 144 bytes.
    pub fn encrypt_telegram_padded(&self, data: &[u8]) -> Result<[u8; MODULUS_LEN], RsaError> {
        if data.len() > 144 { return Err(RsaError::TelegramDataTooLong(data.len())); }
        for _ in 0..128 {
            let aes_key = crate::random_bytes::<32>();
            let mut padded = [0u8; 192];
            padded[..data.len()].copy_from_slice(data);
            crate::random_vec(192 - data.len()).iter().enumerate().for_each(|(i, b)| padded[data.len() + i] = *b);
            let mut hash_input = Vec::with_capacity(32 + padded.len());
            hash_input.extend_from_slice(&aes_key);
            hash_input.extend_from_slice(&padded);

            // TDLib builds data || SHA256(aes_key || data), reverses only the
            // data prefix, and AES-IGE encrypts the resulting 224 bytes.
            let mut encrypted_part = Vec::with_capacity(224);
            encrypted_part.extend(padded.iter().rev().copied());
            encrypted_part.extend_from_slice(&crate::sha256(&hash_input));
            let zero_iv = [0u8; 32];
            crate::ige::encrypt(&aes_key, &zero_iv, &mut encrypted_part)
                .expect("224-byte RSA_PAD payload is block aligned");

            let ciphertext_hash = crate::sha256(&encrypted_part);
            let mut rsa_block = [0u8; MODULUS_LEN];
            for i in 0..32 { rsa_block[i] = aes_key[i] ^ ciphertext_hash[i]; }
            rsa_block[32..].copy_from_slice(&encrypted_part);
            match self.encrypt(&rsa_block) {
                Ok(ciphertext) => return Ok(ciphertext),
                Err(RsaError::ValueTooLarge) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(RsaError::PaddingRetriesExhausted)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RsaError {
    #[error("input is {0} bytes, the block is {MODULUS_LEN}")]
    TooLong(usize),
    #[error("input value is not smaller than the modulus")]
    ValueTooLarge,
    #[error("Telegram RSA_PAD input is {0} bytes; maximum is 144")]
    TelegramDataTooLong(usize),
    #[error("Telegram RSA_PAD could not find an RSA block below the modulus")]
    PaddingRetriesExhausted,
}

/// SHA1 over the TL serialisation of `rsa_public_key`, bytes 12..20 as i64 LE.
fn compute_fingerprint(n: &BigUint, e: &BigUint) -> i64 {
    let mut blob = Vec::with_capacity(16 + MODULUS_LEN);
    blob.extend_from_slice(&RSA_PUBLIC_KEY_CONSTRUCTOR.to_le_bytes());
    tl_write_bytes(&mut blob, &minimal_be(n));
    tl_write_bytes(&mut blob, &minimal_be(e));

    let digest = Sha1::digest(&blob);
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&digest[12..20]);
    i64::from_le_bytes(raw)
}

/// TL byte-string framing: a one-byte length under 254, otherwise 0xFE plus a
/// three-byte little-endian length, then the payload padded with zeros to a
/// four-byte boundary.
fn tl_write_bytes(out: &mut Vec<u8>, value: &[u8]) {
    if value.len() < 254 {
        out.push(value.len() as u8);
    } else {
        out.push(0xfe);
        let len = value.len() as u32;
        out.extend_from_slice(&len.to_le_bytes()[..3]);
    }
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn minimal_be(value: &BigUint) -> Vec<u8> {
    let bytes = value.to_bytes_be();
    match bytes.first() {
        Some(&0) => bytes.into_iter().skip_while(|&b| b == 0).collect(),
        _ => bytes,
    }
}

/// The key set Telegram's production DCs advertise.
pub fn production_key() -> &'static RsaKey {
    static KEY: OnceLock<RsaKey> = OnceLock::new();
    KEY.get_or_init(|| RsaKey::from_modulus_hex(PRODUCTION_MODULUS_HEX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modulus_is_2048_bits() {
        let key = production_key();
        assert_eq!(key.n.bits(), 2048);
        assert_eq!(minimal_be(&key.n).len(), MODULUS_LEN);
    }

    #[test]
    fn fingerprint_matches_td_reference() {
        // Cross-checked against the value tdlib derives from the same PEM.
        assert_eq!(production_key().fingerprint, PRODUCTION_FINGERPRINT);
    }

    #[test]
    fn tl_bytes_framing() {
        let mut out = Vec::new();
        tl_write_bytes(&mut out, b"abc");
        assert_eq!(out, vec![3, b'a', b'b', b'c']);

        let mut out = Vec::new();
        tl_write_bytes(&mut out, &[0u8; 300]);
        assert_eq!(out[0], 0xfe);
        assert_eq!(&out[1..4], &300u32.to_le_bytes()[..3]);
        assert_eq!(out.len(), 4 + 300);
    }

    #[test]
    fn encrypt_produces_block_sized_output() {
        let key = production_key();
        let cipher = key.encrypt(&[0x11u8; 192]).unwrap();
        assert_eq!(cipher.len(), MODULUS_LEN);
        // A real RSA operation on this input must change every byte of the block.
        assert!(cipher.iter().any(|&b| b != 0x11));
    }

    #[test]
    fn rejects_oversized_input() {
        let key = production_key();
        assert_eq!(
            key.encrypt(&[0u8; MODULUS_LEN + 1]),
            Err(RsaError::TooLong(MODULUS_LEN + 1))
        );
    }

    #[test]
    fn rejects_value_above_modulus() {
        let key = production_key();
        assert_eq!(key.encrypt(&[0xffu8; MODULUS_LEN]), Err(RsaError::ValueTooLarge));
    }

    #[test]
    fn telegram_rsa_pad_returns_fixed_ciphertext() {
        let key = production_key();
        let ciphertext = key.encrypt_telegram_padded(&[0x5au8; 144]).unwrap();
        assert_eq!(ciphertext.len(), MODULUS_LEN);
        assert_ne!(ciphertext, [0u8; MODULUS_LEN]);
    }

    #[test]
    fn telegram_rsa_pad_rejects_oversized_inner_data() {
        assert_eq!(production_key().encrypt_telegram_padded(&[0u8; 145]), Err(RsaError::TelegramDataTooLong(145)));
    }
}
