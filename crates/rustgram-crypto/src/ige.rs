//! AES-256-IGE, the block mode every encrypted MTProto message is wrapped in.
//!
//! IGE is not a chained mode in the CBC sense. Each block is transformed
//! independently of its own previous state: the input to AES is XORed with the
//! *previous plaintext* block and the output is XORed with the *previous
//! ciphertext* block. That is why the IV is 32 bytes — it seeds both registers.
//! A single corrupted ciphertext block therefore corrupts exactly two plaintext
//! blocks, which is what makes the mode resynchronise after a dropped packet.
//!
//!   encrypt: C_i = AES(P_i ^ P_{i-1}) ^ C_{i-1}
//!   decrypt: P_i = AES^-1(C_i ^ C_{i-1}) ^ P_{i-1}

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes256;

pub const KEY_LEN: usize = 32;
pub const IV_LEN: usize = 32;
pub const BLOCK_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IgeError {
    #[error("length {0} is not a multiple of the 16-byte block")]
    NotBlockAligned(usize),
}

/// Encrypts `data` in place. Fails closed on a length that is not block aligned,
/// because the caller's packet layout would otherwise be silently wrong.
pub fn encrypt(key: &[u8; KEY_LEN], iv: &[u8; IV_LEN], data: &mut [u8]) -> Result<(), IgeError> {
    if data.len() % BLOCK_LEN != 0 {
        return Err(IgeError::NotBlockAligned(data.len()));
    }

    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut prev_plain = [0u8; BLOCK_LEN];
    let mut prev_cipher = [0u8; BLOCK_LEN];
    prev_plain.copy_from_slice(&iv[..BLOCK_LEN]);
    prev_cipher.copy_from_slice(&iv[BLOCK_LEN..]);

    for chunk in data.chunks_exact_mut(BLOCK_LEN) {
        let mut plain = [0u8; BLOCK_LEN];
        plain.copy_from_slice(chunk);

        let mut block = plain;
        for i in 0..BLOCK_LEN {
            block[i] ^= prev_plain[i];
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut block));
        for i in 0..BLOCK_LEN {
            block[i] ^= prev_cipher[i];
        }

        chunk.copy_from_slice(&block);
        prev_plain = plain;
        prev_cipher = block;
    }
    Ok(())
}

/// Decrypts `data` in place.
pub fn decrypt(key: &[u8; KEY_LEN], iv: &[u8; IV_LEN], data: &mut [u8]) -> Result<(), IgeError> {
    if data.len() % BLOCK_LEN != 0 {
        return Err(IgeError::NotBlockAligned(data.len()));
    }

    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut prev_plain = [0u8; BLOCK_LEN];
    let mut prev_cipher = [0u8; BLOCK_LEN];
    prev_plain.copy_from_slice(&iv[..BLOCK_LEN]);
    prev_cipher.copy_from_slice(&iv[BLOCK_LEN..]);

    for chunk in data.chunks_exact_mut(BLOCK_LEN) {
        let mut cipher_block = [0u8; BLOCK_LEN];
        cipher_block.copy_from_slice(chunk);

        let mut block = cipher_block;
        for i in 0..BLOCK_LEN {
            block[i] ^= prev_cipher[i];
        }
        cipher.decrypt_block(GenericArray::from_mut_slice(&mut block));
        for i in 0..BLOCK_LEN {
            block[i] ^= prev_plain[i];
        }

        chunk.copy_from_slice(&block);
        prev_plain = block;
        prev_cipher = cipher_block;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AES-256 block vector from FIPS-197 Appendix C.3, checked here so a broken
    /// AES provider shows up as this test and not as a mysterious handshake
    /// failure three layers up.
    #[test]
    fn aes256_matches_fips_197() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let plain: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        let expect: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89,
        ];
        let mut block = plain;
        Aes256::new(GenericArray::from_slice(&key))
            .encrypt_block(GenericArray::from_mut_slice(&mut block));
        assert_eq!(block, expect);
    }

    #[test]
    fn rejects_unaligned_input() {
        let key = [0u8; KEY_LEN];
        let iv = [0u8; IV_LEN];
        let mut data = [0u8; 17];
        assert_eq!(encrypt(&key, &iv, &mut data), Err(IgeError::NotBlockAligned(17)));
        assert_eq!(decrypt(&key, &iv, &mut data), Err(IgeError::NotBlockAligned(17)));
    }

    #[test]
    fn round_trip_restores_plaintext() {
        let key: [u8; KEY_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(7));
        let iv: [u8; IV_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(3));
        let original: Vec<u8> = (0..160u32).map(|i| (i * 31 % 251) as u8).collect();

        let mut data = original.clone();
        encrypt(&key, &iv, &mut data).unwrap();
        assert_ne!(data, original);
        decrypt(&key, &iv, &mut data).unwrap();
        assert_eq!(data, original);
    }

    /// Two blocks: the second ciphertext block must depend on the first
    /// plaintext block even though AES never sees it directly.
    #[test]
    fn first_block_depends_only_on_iv() {
        let key = [0u8; KEY_LEN];
        let iv = [0u8; IV_LEN];

        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        b[16] = 0xff;

        encrypt(&key, &iv, &mut a).unwrap();
        encrypt(&key, &iv, &mut b).unwrap();
        assert_eq!(a[..16], b[..16], "first block must not see the second block");

        b[16] = 0;
        b[0] = 0x01;
        encrypt(&key, &iv, &mut b).unwrap();
        assert_ne!(a[..16], b[..16]);
        assert_ne!(a[16..], b[16..], "second block must fold in the first plaintext block");
    }
}
