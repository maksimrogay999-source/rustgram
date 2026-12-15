//! Cryptography for MTProto 2.0.
//!
//! The pieces here are the ones that have exactly one correct answer and are
//! expensive to debug at the protocol layer: AES-IGE for message bodies,
//! AES-CTR for the obfuscated transport, the DH exchange, the RSA step of the
//! auth-key handshake, and the factoring of the `pq` the server offers. The key
//! derivations that depend on those primitives live in `rustgram-mtproto`.

pub mod ctr;
pub mod dh;
pub mod ige;
pub mod pq;
pub mod rsa;

pub use sha1::Sha1;
pub use sha2::Sha256;

use rand::rngs::OsRng;
use rand::RngCore;
use sha1::Digest as _;

/// `auth_key_id` is bytes 12..20 of SHA1(auth_key) read little-endian — the same
/// value the peer puts in the packet header, and the only thing identifying the
/// key on the wire.
pub fn auth_key_id(auth_key: &[u8]) -> i64 {
    let digest = Sha1::digest(auth_key);
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&digest[12..20]);
    i64::from_le_bytes(raw)
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let digest = <Sha1 as sha1::Digest>::digest(data);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest);
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = <Sha256 as sha2::Digest>::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Fills `out` from the operating system's CSPRNG. Panics rather than returning
/// predictable bytes: a handshake built on a fixed nonce leaks the session.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn random_vec(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    OsRng.fill_bytes(&mut out);
    out
}

/// Constant-time comparison for MAC-sized secrets. Length mismatch is not
/// secret-dependent in this protocol, so an early return is safe here.
pub fn eq_constant_time(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_hash_vectors() {
        assert_eq!(
            sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
            ]
        );
        assert_eq!(
            sha1(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c,
                0x9c, 0xd0, 0xd8, 0x9d,
            ]
        );
    }

    #[test]
    fn auth_key_id_is_a_middle_slice_of_sha1() {
        let key = [0x42u8; 256];
        let digest = sha1(&key);
        let mut expected = [0u8; 8];
        expected.copy_from_slice(&digest[12..20]);
        assert_eq!(auth_key_id(&key), i64::from_le_bytes(expected));
    }

    #[test]
    fn constant_time_comparison_agrees_with_eq() {
        assert!(eq_constant_time(b"abcd", b"abcd"));
        assert!(!eq_constant_time(b"abcd", b"abce"));
        assert!(!eq_constant_time(b"abcd", b"abc"));
    }

    #[test]
    fn random_bytes_are_not_constant() {
        let a: [u8; 32] = random_bytes();
        let b: [u8; 32] = random_bytes();
        assert_ne!(a, b);
    }
}
