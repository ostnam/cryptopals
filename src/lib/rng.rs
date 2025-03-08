#[derive(PartialEq, Eq, Debug)]
pub struct MTCtx {
    buf: [u32; 624],
    idx: i64, // value contained in the range (0..Self::N)
}

impl MTCtx {
    pub const UMASK: u32 = 0xffffffff << Self::R;
    pub const LMASK: u32 = 0xffffffff >> (Self::W - Self::R);
    pub const N: i64 = 624;
    pub const M: i64 = 397;
    pub const W: u32 = 32;
    pub const R: u32 = 31;
    pub const A: u32 = 0x9908b0df;
    pub const U: u32 = 11;
    pub const S: u32 = 7;
    pub const T: u32 = 15;
    pub const L: u32 = 18;
    pub const B: u32 = 0x9d2c5680;
    pub const C: u32 = 0xefc60000;
    pub const F: u32 = 1812433253;

    pub fn new(seed: u32) -> Self {
        // simplified version of the wikipedia implementation
        let mut buf = [0; Self::N as usize];
        let mut val = seed;
        for i in 0..buf.len() as u32 {
            buf[i as usize] = val;
            val = Self::F
                .wrapping_mul(val ^ (val >> (Self::W - 2)))
                .wrapping_add(i + 1);
        }

        MTCtx { buf, idx: 0 }
    }

    pub fn sample(&mut self) -> u32 {
        // simplified version of the wikipedia implementation
        let idx_next = (self.idx + 1) % Self::N;
        let x = (self.buf[self.idx as usize] & Self::UMASK)
            | (self.buf[idx_next as usize] & Self::LMASK);
        let mut x_a = x >> 1;
        if (x & 1) != 0 {
            x_a ^= Self::A;
        }
        let j = (self.idx + Self::M) % Self::N;
        let mut x = self.buf[j as usize] ^ x_a;

        self.buf[self.idx as usize] = x;
        self.idx = idx_next;
        x ^= x >> Self::U;
        x ^= (x << Self::S) & Self::B;
        x ^= (x << Self::T) & Self::C;
        x ^= x >> Self::L;
        x
    }

    pub fn with_state(buf: [u32; 624], idx: i64) -> Option<Self> {
        if !(0..Self::N).contains(&idx) {
            return None;
        }
        Some(Self { buf, idx })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_mt::Mt;
    use rayon::iter::{IntoParallelIterator, ParallelIterator};

    #[test]
    fn compare_impl() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;

        for seed in [0, 100, 10_000, now, u32::MAX] {
            let mut ctx = MTCtx::new(seed);
            let mut ctx_ref = Mt::new(seed);
            for _ in 0..1000 {
                assert_eq!(ctx.sample(), ctx_ref.next_u32());
            }
        }

        (now - 10_000..now + 10_000)
            .into_par_iter()
            .for_each(|x| assert_eq!(MTCtx::new(x).sample(), Mt::new(x).next_u32()));
    }
}
