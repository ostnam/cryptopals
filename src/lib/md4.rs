// The API of the module isn't great, especially the 'n_previously_hashed_bits'
// which is a quick hack needed for challenge 4-30.
#[derive(PartialEq, Eq, Debug)]
pub struct MD4 {
    pub a: u32,
    pub b: u32,
    pub c: u32,
    pub d: u32,
    pub n_previously_hashed_bits: usize,
}

impl Default for MD4 {
    fn default() -> Self {
        Self {
            a: Self::A,
            b: Self::B,
            c: Self::C,
            d: Self::D,
            n_previously_hashed_bits: 0,
        }
    }
}

impl MD4 {
    const A: u32 = 0x67452301;
    const B: u32 = 0xefcdab89;
    const C: u32 = 0x98badcfe;
    const D: u32 = 0x10325476;

    fn f(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (!x & z)
    }

    fn g(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (x & z) | (y & z)
    }

    fn h(x: u32, y: u32, z: u32) -> u32 {
        x ^ y ^ z
    }

    pub fn pad(&mut self, src: &[u8]) -> Vec<u8> {
        let bits_len = src.len() * 8 + self.n_previously_hashed_bits;
        self.n_previously_hashed_bits = bits_len;
        let mut src = src.to_vec();
        src.push(128);
        while src.len() % 64 != 56 {
            src.push(0);
        }
        src.extend_from_slice(&bits_len.to_le_bytes());
        src
    }

    pub fn hash(&mut self, src: &[u8]) -> [u8; 16] {
        // pad src
        let src = self
            .pad(src)
            .into_iter()
            .array_chunks()
            .map(|x| u32::from_le_bytes(x))
            .collect::<Vec<u32>>();

        for x in src.chunks(16) {
            let aa = self.a;
            let bb = self.b;
            let cc = self.c;
            let dd = self.d;

            // round 1
            let op = |a: &mut u32, b, c, d, i, s| {
                *a = a
                    .wrapping_add(Self::f(b, c, d))
                    .wrapping_add(x[i])
                    .rotate_left(s)
            };
            op(&mut self.a, self.b, self.c, self.d, 0, 3);
            op(&mut self.d, self.a, self.b, self.c, 1, 7);
            op(&mut self.c, self.d, self.a, self.b, 2, 11);
            op(&mut self.b, self.c, self.d, self.a, 3, 19);
            op(&mut self.a, self.b, self.c, self.d, 4, 3);
            op(&mut self.d, self.a, self.b, self.c, 5, 7);
            op(&mut self.c, self.d, self.a, self.b, 6, 11);
            op(&mut self.b, self.c, self.d, self.a, 7, 19);
            op(&mut self.a, self.b, self.c, self.d, 8, 3);
            op(&mut self.d, self.a, self.b, self.c, 9, 7);
            op(&mut self.c, self.d, self.a, self.b, 10, 11);
            op(&mut self.b, self.c, self.d, self.a, 11, 19);
            op(&mut self.a, self.b, self.c, self.d, 12, 3);
            op(&mut self.d, self.a, self.b, self.c, 13, 7);
            op(&mut self.c, self.d, self.a, self.b, 14, 11);
            op(&mut self.b, self.c, self.d, self.a, 15, 19);

            // round 2
            let op = |a: &mut u32, b, c, d, i, s| {
                *a = (a
                    .wrapping_add(Self::g(b, c, d))
                    .wrapping_add(x[i])
                    .wrapping_add(0x5A827999))
                .rotate_left(s)
            };
            op(&mut self.a, self.b, self.c, self.d, 0, 3);
            op(&mut self.d, self.a, self.b, self.c, 4, 5);
            op(&mut self.c, self.d, self.a, self.b, 8, 9);
            op(&mut self.b, self.c, self.d, self.a, 12, 13);
            op(&mut self.a, self.b, self.c, self.d, 1, 3);
            op(&mut self.d, self.a, self.b, self.c, 5, 5);
            op(&mut self.c, self.d, self.a, self.b, 9, 9);
            op(&mut self.b, self.c, self.d, self.a, 13, 13);
            op(&mut self.a, self.b, self.c, self.d, 2, 3);
            op(&mut self.d, self.a, self.b, self.c, 6, 5);
            op(&mut self.c, self.d, self.a, self.b, 10, 9);
            op(&mut self.b, self.c, self.d, self.a, 14, 13);
            op(&mut self.a, self.b, self.c, self.d, 3, 3);
            op(&mut self.d, self.a, self.b, self.c, 7, 5);
            op(&mut self.c, self.d, self.a, self.b, 11, 9);
            op(&mut self.b, self.c, self.d, self.a, 15, 13);

            // round 3
            let op = |a: &mut u32, b, c, d, i, s| {
                *a = (a
                    .wrapping_add(Self::h(b, c, d))
                    .wrapping_add(x[i])
                    .wrapping_add(0x6ED9EBA1))
                .rotate_left(s)
            };
            op(&mut self.a, self.b, self.c, self.d, 0, 3);
            op(&mut self.d, self.a, self.b, self.c, 8, 9);
            op(&mut self.c, self.d, self.a, self.b, 4, 11);
            op(&mut self.b, self.c, self.d, self.a, 12, 15);
            op(&mut self.a, self.b, self.c, self.d, 2, 3);
            op(&mut self.d, self.a, self.b, self.c, 10, 9);
            op(&mut self.c, self.d, self.a, self.b, 6, 11);
            op(&mut self.b, self.c, self.d, self.a, 14, 15);
            op(&mut self.a, self.b, self.c, self.d, 1, 3);
            op(&mut self.d, self.a, self.b, self.c, 9, 9);
            op(&mut self.c, self.d, self.a, self.b, 5, 11);
            op(&mut self.b, self.c, self.d, self.a, 13, 15);
            op(&mut self.a, self.b, self.c, self.d, 3, 3);
            op(&mut self.d, self.a, self.b, self.c, 11, 9);
            op(&mut self.c, self.d, self.a, self.b, 7, 11);
            op(&mut self.b, self.c, self.d, self.a, 15, 15);

            self.a = self.a.wrapping_add(aa);
            self.b = self.b.wrapping_add(bb);
            self.c = self.c.wrapping_add(cc);
            self.d = self.d.wrapping_add(dd);
        }

        let a = self.a.to_le_bytes();
        let b = self.b.to_le_bytes();
        let c = self.c.to_le_bytes();
        let d = self.d.to_le_bytes();
        [
            a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3], c[0], c[1], c[2], c[3], d[0], d[1],
            d[2], d[3],
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_vectors() {
        // all cases taken from the original MD4 paper
        assert_eq!(
            MD4::default().hash(b"").to_vec(),
            hex::decode("31d6cfe0d16ae931b73c59d7e0c089c0").unwrap(),
        );
        assert_eq!(
            MD4::default().hash(b"a").to_vec(),
            hex::decode("bde52cb31de33e46245e05fbdbd6fb24").unwrap(),
        );
        assert_eq!(
            MD4::default().hash(b"abc").to_vec(),
            hex::decode("a448017aaf21d8525fc10ae87aa6729d").unwrap(),
        );
        assert_eq!(
            MD4::default().hash(b"message digest").to_vec(),
            hex::decode("d9130a8164549fe818874806e1c7014b").unwrap(),
        );
        assert_eq!(
            MD4::default().hash(b"abcdefghijklmnopqrstuvwxyz").to_vec(),
            hex::decode("d79e1c308aa5bbcdeea8ed63df412da9").unwrap(),
        );
    }
}
