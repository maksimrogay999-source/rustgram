//! The Diffie-Hellman half of the auth-key exchange.
//!
//! The server offers a 2048-bit safe prime `dh_prime` and a small generator `g`;
//! the client picks a secret exponent, sends `g^b mod p`, receives `g^a mod p`,
//! and both sides land on `g^(ab) mod p` as the 256-byte auth key. The checks in
//! `DhHandshake::new` are not politeness: a composite prime or an out-of-range
//! `g_a` lets a peer place the shared secret in a small subgroup, so they fail
//! closed before any key material is produced.

use num_bigint::BigUint;
use rand::rngs::OsRng;
use rand::RngCore;

pub const PRIME_BITS: usize = 2048;
pub const KEY_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DhError {
    #[error("dh_prime is {0} bytes, expected 256")]
    BadPrimeLength(usize),
    #[error("dh_prime is not 2048 bits")]
    BadPrimeBits,
    #[error("g = {0} is outside 2..=7")]
    BadGenerator(u32),
    #[error("g = {g} is not a generator of the (p-1)/2 subgroup for this prime")]
    BadGeneratorForPrime { g: u32 },
    #[error("dh_prime or (dh_prime - 1) / 2 is composite")]
    CompositePrime,
    #[error("g_a is not in the safe interval (2^1984, p - 2^1984)")]
    UnsafePublicValue,
    #[error("g_b or the shared key did not fit in 256 bytes")]
    KeyTooWide,
}

pub struct DhHandshake {
    prime: BigUint,
    generator: u32,
    exponent: BigUint,
    g_b: BigUint,
}

// The exponent is the shared-secret seed; a derived Debug would print it into
// any log line that formats the handshake.
impl core::fmt::Debug for DhHandshake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DhHandshake")
            .field("generator", &self.generator)
            .field("prime_bits", &self.prime.bits())
            .field("exponent", &"<redacted>")
            .finish()
    }
}

impl DhHandshake {
    /// Validates the server's parameters and generates the client exponent.
    pub fn new(generator: u32, dh_prime: &[u8]) -> Result<Self, DhError> {
        if dh_prime.len() != KEY_LEN {
            return Err(DhError::BadPrimeLength(dh_prime.len()));
        }
        let prime = BigUint::from_bytes_be(dh_prime);
        if prime.bits() != PRIME_BITS as u64 {
            return Err(DhError::BadPrimeBits);
        }
        check_generator(generator, &prime)?;
        let q = (&prime - BigUint::from(1u32)) >> 1usize;
        if !is_probable_prime(&prime) || !is_probable_prime(&q) {
            return Err(DhError::CompositePrime);
        }

        let mut seed = vec![0u8; KEY_LEN];
        OsRng.fill_bytes(&mut seed);
        let mut exponent = BigUint::from_bytes_be(&seed);
        // Keep the exponent in the top half of the range so it cannot be tiny.
        exponent |= BigUint::from(1u32) << (PRIME_BITS - 1);

        let g_b = BigUint::from(generator).modpow(&exponent, &prime);
        check_public_value(&g_b, &prime)?;
        Ok(Self {
            prime,
            generator,
            exponent,
            g_b,
        })
    }

    pub fn generator(&self) -> u32 {
        self.generator
    }

    /// `g^b mod p`, always widened to 256 bytes.
    pub fn g_b_bytes(&self) -> [u8; KEY_LEN] {
        to_fixed(&self.g_b)
    }

    /// The shared key `g_a^b mod p`, in the 256-byte form the server hashes.
    pub fn compute_auth_key(&self, g_a: &[u8]) -> Result<[u8; KEY_LEN], DhError> {
        let g_a = BigUint::from_bytes_be(g_a);
        check_public_value(&g_a, &self.prime)?;
        Ok(to_fixed(&g_a.modpow(&self.exponent, &self.prime)))
    }
}

/// g must generate the prime-order subgroup (p-1)/2, i.e. be a quadratic
/// residue mod p. For the small generators Telegram uses this reduces to a
/// congruence, which is far cheaper than a Legendre symbol computation.
fn check_generator(g: u32, prime: &BigUint) -> Result<(), DhError> {
    if !(2..=7).contains(&g) {
        return Err(DhError::BadGenerator(g));
    }
    let modulus = BigUint::from(g * 4);
    let residue = prime % &modulus;
    let ok = match g {
        2 => residue == BigUint::from(7u32),
        3 => prime % BigUint::from(3u32) == BigUint::from(2u32),
        4 => true,
        5 => residue == BigUint::from(1u32) || residue == BigUint::from(4u32),
        6 => prime % BigUint::from(24u32) == BigUint::from(19u32)
            || prime % BigUint::from(24u32) == BigUint::from(23u32),
        7 => {
            let r = prime % BigUint::from(7u32);
            r == BigUint::from(3u32) || r == BigUint::from(5u32) || r == BigUint::from(6u32)
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(DhError::BadGeneratorForPrime { g })
    }
}

/// Both exchanged values must sit strictly inside 2^1984 .. p - 2^1984. An
/// attacker who can force a small value gets a shared secret in a small set.
fn check_public_value(value: &BigUint, prime: &BigUint) -> Result<(), DhError> {
    let low = BigUint::from(1u32) << (PRIME_BITS - 64);
    let high = prime - &low;
    if value < &low || value > &high {
        return Err(DhError::UnsafePublicValue);
    }
    Ok(())
}

fn to_fixed(value: &BigUint) -> [u8; KEY_LEN] {
    let bytes = value.to_bytes_be();
    let mut out = [0u8; KEY_LEN];
    out[KEY_LEN - bytes.len()..].copy_from_slice(&bytes);
    out
}

/// Miller–Rabin probable-prime test. A 2048-bit candidate is checked against
/// 32 small prime bases; Telegram's prime is stable and may be cached by the
/// caller after this first validation.
fn is_probable_prime(n: &BigUint) -> bool {
    const BASES: [u64; 32] = [
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
        59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131,
    ];
    let two = BigUint::from(2u32);
    if n < &two { return false; }
    for p in BASES {
        let p_big = BigUint::from(p);
        if n == &p_big { return true; }
        if n % &p_big == BigUint::from(0u32) { return false; }
    }

    let n_minus_one = n - BigUint::from(1u32);
    let mut d = n_minus_one.clone();
    let mut s = 0u32;
    while (&d & BigUint::from(1u32)) == BigUint::from(0u32) {
        d >>= 1usize;
        s += 1;
    }

    'base: for base in BASES {
        let a = BigUint::from(base);
        let mut x = a.modpow(&d, n);
        if x == BigUint::from(1u32) || x == n_minus_one { continue; }
        for _ in 1..s {
            x = (&x * &x) % n;
            if x == n_minus_one { continue 'base; }
        }
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Telegram's production dh_prime, the one every client sees in
    /// `server_DH_inner_data`.
    const PRODUCTION_PRIME_HEX: &str = concat!(
        "c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f",
        "48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c37",
        "20fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f64",
        "2477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4",
        "a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754",
        "fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4",
        "e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f",
        "0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b",
    );

    fn production_prime() -> Vec<u8> {
        let mut hex = PRODUCTION_PRIME_HEX.to_string();
        assert_eq!(hex.len(), 512, "prime must be 256 bytes");
        let mut bytes = Vec::with_capacity(256);
        let chars: Vec<char> = hex.drain(..).collect();
        for pair in chars.chunks(2) {
            let s: String = pair.iter().collect();
            bytes.push(u8::from_str_radix(&s, 16).unwrap());
        }
        bytes
    }

    #[test]
    fn accepts_the_production_prime_for_g_3() {
        // dh_prime mod 3 == 2 for this prime, which is what g = 3 requires.
        let prime = BigUint::from_bytes_be(&production_prime());
        assert_eq!(prime % BigUint::from(3u32), BigUint::from(2u32));
        assert!(DhHandshake::new(3, &production_prime()).is_ok());
    }

    #[test]
    fn rejects_wrong_generator_for_prime() {
        // The production prime is not 7 mod 8, so g = 2 is invalid for it.
        let prime = BigUint::from_bytes_be(&production_prime());
        if prime % BigUint::from(8u32) != BigUint::from(7u32) {
            assert_eq!(
                DhHandshake::new(2, &production_prime()).unwrap_err(),
                DhError::BadGeneratorForPrime { g: 2 }
            );
        }
    }

    #[test]
    fn rejects_short_prime() {
        assert_eq!(
            DhHandshake::new(3, &[0u8; 128]).unwrap_err(),
            DhError::BadPrimeLength(128)
        );
    }

    #[test]
    fn rejects_generator_outside_range() {
        assert_eq!(
            DhHandshake::new(1, &production_prime()).unwrap_err(),
            DhError::BadGenerator(1)
        );
        assert_eq!(
            DhHandshake::new(8, &production_prime()).unwrap_err(),
            DhError::BadGenerator(8)
        );
    }

    /// Two independent handshakes over the same prime must agree on the key —
    /// this is the whole protocol in one assertion.
    #[test]
    fn both_sides_derive_the_same_key() {
        let prime = production_prime();
        let client = DhHandshake::new(3, &prime).unwrap();
        let server = DhHandshake::new(3, &prime).unwrap();

        let client_key = client.compute_auth_key(&server.g_b_bytes()).unwrap();
        let server_key = server.compute_auth_key(&client.g_b_bytes()).unwrap();

        assert_eq!(client_key, server_key);
        assert_ne!(client_key, [0u8; KEY_LEN]);
    }

    #[test]
    fn rejects_public_value_in_the_small_subgroup() {
        let prime = production_prime();
        let client = DhHandshake::new(3, &prime).unwrap();
        assert_eq!(
            client.compute_auth_key(&[0u8; 256]).unwrap_err(),
            DhError::UnsafePublicValue
        );
        let mut one = [0u8; 256];
        one[255] = 1;
        assert_eq!(
            client.compute_auth_key(&one).unwrap_err(),
            DhError::UnsafePublicValue
        );
    }
}
