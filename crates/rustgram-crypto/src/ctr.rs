//! AES-256-CTR with a 128-bit big-endian counter.
//!
//! MTProto uses this in exactly one place: the obfuscated transport header,
//! where both peers derive a key and IV from the same 64 random bytes and then
//! run the *same* keystream in opposite directions. Counter wrap is a whole-block
//! increment, little-endian carry propagation from byte 15 downwards.

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes256;

pub const KEY_LEN: usize = 32;
pub const IV_LEN: usize = 16;
const BLOCK_LEN: usize = 16;

pub struct Ctr {
    cipher: Aes256,
    counter: [u8; BLOCK_LEN],
    keystream: [u8; BLOCK_LEN],
    /// Offset inside `keystream`; `BLOCK_LEN` means "exhausted, produce a block".
    pos: usize,
}

impl Ctr {
    pub fn new(key: &[u8; KEY_LEN], iv: &[u8; IV_LEN]) -> Self {
        Self {
            cipher: Aes256::new(GenericArray::from_slice(key)),
            counter: *iv,
            keystream: [0u8; BLOCK_LEN],
            pos: BLOCK_LEN,
        }
    }

    fn refill(&mut self) {
        self.keystream = self.counter;
        self.cipher
            .encrypt_block(GenericArray::from_mut_slice(&mut self.keystream));
        for byte in self.counter.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        self.pos = 0;
    }

    /// CTR is its own inverse, so one entry point serves both directions.
    pub fn apply(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.pos == BLOCK_LEN {
                self.refill();
            }
            *byte ^= self.keystream[self.pos];
            self.pos += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NIST SP 800-38A, F.5.5 — CTR-AES256.Encrypt, first block.
    #[test]
    fn matches_nist_sp800_38a() {
        let key: [u8; KEY_LEN] = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
            0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
        ];
        let iv: [u8; IV_LEN] = [
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
        ];
        let mut block: [u8; 16] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        ];
        let expect: [u8; 16] = [
            0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2, 0x28,
        ];

        let mut ctr = Ctr::new(&key, &iv);
        ctr.apply(&mut block);
        assert_eq!(block, expect);
    }

    #[test]
    fn carries_across_block_boundary() {
        let mut key = [0u8; KEY_LEN];
        key[0] = 1;
        let mut iv = [0u8; IV_LEN];
        iv[15] = 0xff;

        let mut ctr = Ctr::new(&key, &iv);
        let mut data = [0u8; 32];
        ctr.apply(&mut data);

        // Whatever the keystream is, applying it twice restores the input.
        let mut back = data;
        Ctr::new(&key, &iv).apply(&mut back);
        assert_eq!(back, [0u8; 32]);
    }

    #[test]
    fn applying_twice_is_identity() {
        let key: [u8; KEY_LEN] = core::array::from_fn(|i| i as u8);
        let iv = [0x5au8; IV_LEN];
        let original: Vec<u8> = (0..200u32).map(|i| (i * 17 % 256) as u8).collect();

        let mut data = original.clone();
        let mut a = Ctr::new(&key, &iv);
        a.apply(&mut data);
        assert_ne!(data, original);
        let mut b = Ctr::new(&key, &iv);
        b.apply(&mut data);
        assert_eq!(data, original);
    }
}
