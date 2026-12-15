//! Factoring the `pq` the server sends in `resPQ`.
//!
//! Telegram hands out a product of two primes of roughly 31-32 bits each inside
//! an 8-byte big-endian string. Trial division gets the small factors out of the
//! way and Brent's variant of Pollard's rho finishes the job. The result is
//! returned sorted so `p < q`, with leading zero bytes stripped, because that is
//! what the server re-derives and compares against a hash.

use num_bigint::BigUint;
use num_traits::Zero;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FactorError {
    #[error("pq is too small or not composite")]
    NotComposite,
    #[error("pq is longer than 8 bytes; the server never sends that")]
    TooLong(usize),
    #[error("no factor found after the rho retries")]
    NoFactor,
}

const SMALL_PRIMES: [u64; 16] = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59];

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn f(x: u64, c: u64, n: u64) -> u64 {
    // x^2 + c mod n, with the multiply widened so a 63-bit n cannot overflow.
    ((x as u128 * x as u128 + c as u128) % n as u128) as u64
}

/// Brent's cycle-detecting rho with batched GCD. Deterministic seeds keep the
/// test suite reproducible; a caller that needs a fresh attempt passes a
/// different `seed`.
fn pollard_brent(n: u64, seed: u64) -> Option<u64> {
    if n % 2 == 0 {
        return Some(2);
    }
    for p in SMALL_PRIMES {
        if n % p == 0 {
            return Some(p);
        }
    }

    let c = seed % (n - 1) + 1;
    let mut y = seed % n;
    if y < 2 {
        y += 2;
    }
    let m = 128u64;

    let mut r = 1u64;
    let mut q: u64 = 1;
    let mut g = 1u64;
    let mut x = y;
    let mut ys = y;

    while g == 1 {
        x = y;
        for _ in 0..r {
            y = f(y, c, n);
        }

        let mut k = 0u64;
        while k < r && g == 1 {
            ys = y;
            let steps = core::cmp::min(m, r - k);
            for _ in 0..steps {
                y = f(y, c, n);
                let diff = if x > y { x - y } else { y - x };
                q = (q as u128 * diff.max(1) as u128 % n as u128) as u64;
            }
            g = gcd(q, n);
            k += steps;
        }
        r *= 2;

        // rho can run away; cap it so a pathological n cannot spin forever.
        if r > 1 << 24 {
            return None;
        }
    }

    if g == n {
        // The batch swallowed every factor at once — step one at a time.
        loop {
            ys = f(ys, c, n);
            let diff = if x > ys { x - ys } else { ys - x };
            g = gcd(diff, n);
            if g > 1 {
                break;
            }
        }
    }

    if g == n {
        None
    } else {
        Some(g)
    }
}

/// Factors a `u64`, returning `(p, q)` with `p < q`.
pub fn factorize_u64(pq: u64) -> Result<(u64, u64), FactorError> {
    if pq <= 3 {
        return Err(FactorError::NotComposite);
    }

    for p in SMALL_PRIMES {
        if pq % p == 0 {
            let other = pq / p;
            return Ok(if p < other { (p, other) } else { (other, p) });
        }
    }

    if pq % 2 == 0 {
        return Ok((2, pq / 2));
    }

    for attempt in 0..64u64 {
        if let Some(g) = pollard_brent(pq, attempt.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x1234_5678) {
            if g > 1 && g < pq && pq % g == 0 {
                let other = pq / g;
                return Ok(if g < other { (g, other) } else { (other, g) });
            }
        }
    }
    Err(FactorError::NoFactor)
}

/// Big-int fallback for a `pq` wider than 64 bits. Telegram does not send one,
/// but a malformed `resPQ` should be rejected by a check, not by a panic.
fn factorize_big(pq: &BigUint) -> Result<(BigUint, BigUint), FactorError> {
    let n = pq.clone();
    let two = BigUint::from(2u32);
    if &n % &two == BigUint::zero() {
        return Ok((two, &n / BigUint::from(2u32)));
    }

    let mut c: u64 = 1;
    while c < 64 {
        let cc = BigUint::from(c);
        let mut x = BigUint::from(2u32);
        let mut y = BigUint::from(2u32);
        let mut d = BigUint::from(1u32);

        let mut steps = 0u32;
        while d == BigUint::from(1u32) && steps < 1_000_000 {
            x = (&x * &x + &cc) % &n;
            y = (&y * &y + &cc) % &n;
            y = (&y * &y + &cc) % &n;
            let diff = if x > y { &x - &y } else { &y - &x };
            d = gcd_big(&diff, &n);
            steps += 1;
        }
        if d != BigUint::from(1u32) && d != n {
            let other = &n / &d;
            return Ok(if d < other { (d, other) } else { (other, d) });
        }
        c += 1;
    }
    Err(FactorError::NoFactor)
}

fn gcd_big(a: &BigUint, b: &BigUint) -> BigUint {
    let mut a = a.clone();
    let mut b = b.clone();
    while !b.is_zero() {
        let t = &a % &b;
        a = b;
        b = t;
    }
    a
}

/// Factors the raw `pq` bytes from `resPQ`.
///
/// Returns `p` and `q` as minimal big-endian byte strings with no leading
/// zeros, `p < q`.
pub fn factorize(pq: &[u8]) -> Result<(Vec<u8>, Vec<u8>), FactorError> {
    let trimmed: &[u8] = {
        let mut start = 0;
        while start + 1 < pq.len() && pq[start] == 0 {
            start += 1;
        }
        &pq[start..]
    };

    if trimmed.is_empty() {
        return Err(FactorError::NotComposite);
    }

    if trimmed.len() <= 8 {
        let mut value: u64 = 0;
        for &byte in trimmed {
            value = (value << 8) | byte as u64;
        }
        let (p, q) = factorize_u64(value)?;
        return Ok((minimal_be(p), minimal_be(q)));
    }

    if trimmed.len() > 16 {
        return Err(FactorError::TooLong(trimmed.len()));
    }

    let value = BigUint::from_bytes_be(trimmed);
    let (p, q) = factorize_big(&value)?;
    Ok((p.to_bytes_be(), q.to_bytes_be()))
}

fn minimal_be(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    bytes[start..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factors_a_typical_telegram_pq() {
        // A real-shaped pq: two ~31-bit primes.
        let p: u64 = 2_147_483_647; // 2^31 - 1
        let q: u64 = 2_147_483_629;
        let (found_p, found_q) = factorize_u64(p * q).unwrap();
        assert_eq!((found_p, found_q), (q, p));
    }

    #[test]
    fn result_sorted_and_exact() {
        for seed in 1u64..200 {
            let a = 1_000_003 + seed * 2;
            let b = 2_000_003 + seed * 4;
            if gcd(a, b) != 1 {
                continue;
            }
            if let Ok((p, q)) = factorize_u64(a * b) {
                assert!(p < q, "{p} < {q}");
                assert_eq!(p * q, a * b);
            }
        }
    }

    #[test]
    fn strips_leading_zeros() {
        let p: u64 = 1_000_003;
        let q: u64 = 1_000_033;
        let mut pq = vec![0u8, 0u8];
        pq.extend_from_slice(&(p * q).to_be_bytes());
        let (found_p, found_q) = factorize(&pq).unwrap();
        assert_eq!(found_p, minimal_be(p));
        assert_eq!(found_q, minimal_be(q));
    }

    #[test]
    fn rejects_garbage() {
        assert!(factorize(&[0]).is_err());
        assert!(factorize(&[]).is_err());
    }
}
