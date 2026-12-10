//! Hostile inputs for robustness tests: random bytes and damaged copies of
//! valid messages, from a fixed seed so a failure reproduces. Used by the
//! tests of every parser that reads data from outside (DNS answers from
//! the network, kernel messages, ETW records, the helper's frames): none may
//! panic, hang or allocate without bound, whatever arrives.

/// xorshift64*: small, fast, deterministic; not for anything but tests.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.max(1))
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number below `n` (`n` > 0).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }
}

/// `count` inputs: random bytes of up to `max_len`, and copies of each of
/// `valid` with bytes flipped, set to edge values (0, 0xff, 0xc0: a DNS
/// pointer), cut short, extended, or with a run repeated.
pub fn inputs(valid: &[Vec<u8>], max_len: usize, count: usize, seed: u64) -> Vec<Vec<u8>> {
    let mut rng = Rng::new(seed);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        if valid.is_empty() || i % 4 == 0 {
            let len = rng.below(max_len + 1);
            out.push(rng.bytes(len));
            continue;
        }
        let mut m = valid[rng.below(valid.len())].clone();
        for _ in 0..1 + rng.below(4) {
            if m.is_empty() {
                m.push(rng.next_u64() as u8);
                continue;
            }
            let at = rng.below(m.len());
            match rng.below(6) {
                0 => m[at] ^= 1 << rng.below(8),
                1 => m[at] = [0x00, 0xff, 0xc0, 0x80, 0x3f][rng.below(5)],
                2 => m.truncate(at),
                3 => {
                    let len = 1 + rng.below(16);
                    m.extend(rng.bytes(len));
                }
                4 => {
                    let end = (at + 1 + rng.below(8)).min(m.len());
                    let run = m[at..end].to_vec();
                    m.splice(at..at, run);
                }
                _ => m[at] = rng.next_u64() as u8,
            }
        }
        out.push(m);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inputs_are_reproducible_and_varied() {
        let valid = vec![b"hello world".to_vec()];
        let a = inputs(&valid, 64, 200, 7);
        assert_eq!(a, inputs(&valid, 64, 200, 7));
        assert_ne!(a, inputs(&valid, 64, 200, 8));
        assert!(a.iter().any(|m| m.is_empty() || m.len() < valid[0].len()));
        assert!(a.iter().any(|m| m.len() > valid[0].len()));
    }
}
