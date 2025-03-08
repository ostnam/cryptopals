pub struct MTCtx {
    buf: [u32; 624],
    idx: usize,
}

impl MTCtx {
    const UMASK: u32 = 0xffffffff << Self::R;
    const LMASK: u32 = 0xffffffff >> (Self::W - Self::R);
    const N: i64 = 624;
    const M: i64 = 397;
    const W: u32 = 32;
    const R: u32 = 31;
    const A: u32 = 0x9908b0df;
    const U: u32 = 11;
    const S: u32 = 7;
    const T: u32 = 15;
    const L: u32 = 18;
    const B: u32 = 0x9d2c5680;
    const C: u32 = 0xefc60000;
    const F: u32 = 1812433253;

    pub fn new(seed: u32) -> Self {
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
        let mut k = self.idx as i64;
        let mut j = k - (Self::N - 1);
        if j < 0 {
            j += Self::N;
        }
        let mut x = (self.buf[self.idx] & Self::UMASK) | (self.buf[j as usize] & Self::LMASK);
        let mut x_a = x >> 1;
        if (x & 1) != 0 {
            x_a ^= Self::A;
        }
        j = k - (Self::N - Self::M);
        if j < 0 {
            j += Self::N;
        }
        x = self.buf[j as usize] ^ x_a;
        self.buf[k as usize] = x;
        k += 1;
        if k >= Self::N {
            k = 0;
        }
        self.idx = k as usize;
        let mut y = x ^ (x >> Self::U);
        y ^= (y << Self::S) & Self::B;
        y ^= (y << Self::T) & Self::C;
        y ^ (y >> Self::L)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_mt::Mt;
    use rayon::iter::{IntoParallelIterator, ParallelIterator};

    #[test]
    fn compare_impl() {
        for seed in [0, 100, 10_000, u32::MAX] {
            let mut ctx = MTCtx::new(seed);
            let mut ctx_ref = Mt::new(seed);
            for _ in 0..1000 {
                assert_eq!(ctx.sample(), ctx_ref.next_u32());
            }
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        (now - 10_000..now + 10_000)
            .into_par_iter()
            .for_each(|x| assert_eq!(MTCtx::new(x).sample(), Mt::new(x).next_u32()));
    }
}
