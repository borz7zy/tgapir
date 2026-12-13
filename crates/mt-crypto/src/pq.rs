//! Factorization of the 64-bit `pq` from `resPQ` (Pollard's rho, Brent's variant).

#[inline]
fn mulmod(a: u64, b: u64, m: u64) -> u64 {
    ((a as u128 * b as u128) % m as u128) as u64
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

fn brent(n: u64, c: u64) -> u64 {
    let f = |x: u64| (mulmod(x, x, n) + c) % n;
    let (mut y, m) = (2u64, 128u64);
    let (mut g, mut r, mut q) = (1u64, 1u64, 1u64);
    let (mut x, mut ys) = (0u64, 0u64);
    while g == 1 {
        x = y;
        for _ in 0..r {
            y = f(y);
        }
        let mut k = 0;
        while k < r && g == 1 {
            ys = y;
            for _ in 0..m.min(r - k) {
                y = f(y);
                q = mulmod(q, x.abs_diff(y), n);
            }
            g = gcd(q, n);
            k += m;
        }
        r *= 2;
    }
    if g == n {
        loop {
            ys = f(ys);
            g = gcd(x.abs_diff(ys), n);
            if g > 1 {
                break;
            }
        }
    }
    g
}

/// Split `pq` into its two prime factors `(p, q)` with `p < q`.
pub fn factorize(pq: u64) -> Option<(u32, u32)> {
    if pq < 4 {
        return None;
    }
    if pq.is_multiple_of(2) {
        let q = pq / 2;
        return u32::try_from(q).ok().map(|q| (2, q));
    }
    for c in 1..32 {
        let d = brent(pq, c);
        if d != 1 && d != pq {
            let (a, b) = (d.min(pq / d), d.max(pq / d));
            return Some((u32::try_from(a).ok()?, u32::try_from(b).ok()?));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn known() {
        // From the MTProto documentation.
        assert_eq!(super::factorize(0x17ED48941A08F981), Some((0x494C553B, 0x53911073)));
        assert_eq!(super::factorize(1_000_000_007u64 * 998_244_353), Some((998_244_353, 1_000_000_007)));
    }
}
