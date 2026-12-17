//! Pure `#![no_std]`, zero-allocation SHA-256 (FIPS 180-4) and constant-time equality.

const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Pure `#![no_std]` incremental SHA-256 hasher (zero allocations, zero `unsafe`).
#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                let Some(dst) = self.buf.get_mut(self.buf_len..self.buf_len + data.len()) else {
                    return;
                };
                dst.copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            let Some((head, rest)) = data.split_at_checked(need) else {
                return;
            };
            let Some(dst) = self.buf.get_mut(self.buf_len..64) else {
                return;
            };
            dst.copy_from_slice(head);
            let block = self.buf;
            sha256_compress_block(&mut self.state, &block);
            self.buf_len = 0;
            data = rest;
        }
        let (blocks, rem) = data.as_chunks::<64>();
        for block in blocks {
            sha256_compress_block(&mut self.state, block);
        }
        if !rem.is_empty() {
            let Some(dst) = self.buf.get_mut(..rem.len()) else {
                return;
            };
            dst.copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    #[must_use]
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            sha256_compress_block(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        sha256_compress_block(&mut self.state, &block);
        let mut out = [0u8; 32];
        let (chunks, _) = out.as_chunks_mut::<4>();
        for (chunk, word) in chunks.iter_mut().zip(self.state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Single 64-byte FIPS 180-4 SHA-256 block compression function (`#![no_std]`, zero `unsafe`).
pub fn sha256_compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    macro_rules! r {
        ($a:expr, $b:expr, $c:expr, $d:expr, $e:expr, $f:expr, $g:expr, $h:expr, $wk:expr) => {{
            let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
            let ch = ($e & $f) ^ ((!$e) & $g);
            let t1 = $h.wrapping_add(s1).wrapping_add(ch).wrapping_add($wk);
            let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
            let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
            $d = $d.wrapping_add(t1);
            $h = t1.wrapping_add(s0.wrapping_add(maj));
        }};
    }
    macro_rules! sw_ro {
        ($w:expr, $i:literal) => {{
            let w15 = $w[($i + 1) & 15];
            let w2 = $w[($i + 14) & 15];
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            $w[$i]
                .wrapping_add(s0)
                .wrapping_add($w[($i + 9) & 15])
                .wrapping_add(s1)
        }};
    }
    macro_rules! sw {
        ($w:expr, $i:literal) => {{
            let n = sw_ro!($w, $i);
            $w[$i] = n;
            n
        }};
    }
    macro_rules! r16 {
        ($w:expr, $k:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $last:tt) => {{
            let x = sw!($w, 0);
            r!($a, $b, $c, $d, $e, $f, $g, $h, $k[0].wrapping_add(x));
            let x = sw!($w, 1);
            r!($h, $a, $b, $c, $d, $e, $f, $g, $k[1].wrapping_add(x));
            let x = sw!($w, 2);
            r!($g, $h, $a, $b, $c, $d, $e, $f, $k[2].wrapping_add(x));
            let x = sw!($w, 3);
            r!($f, $g, $h, $a, $b, $c, $d, $e, $k[3].wrapping_add(x));
            let x = sw!($w, 4);
            r!($e, $f, $g, $h, $a, $b, $c, $d, $k[4].wrapping_add(x));
            let x = sw!($w, 5);
            r!($d, $e, $f, $g, $h, $a, $b, $c, $k[5].wrapping_add(x));
            let x = sw!($w, 6);
            r!($c, $d, $e, $f, $g, $h, $a, $b, $k[6].wrapping_add(x));
            let x = sw!($w, 7);
            r!($b, $c, $d, $e, $f, $g, $h, $a, $k[7].wrapping_add(x));
            let x = sw!($w, 8);
            r!($a, $b, $c, $d, $e, $f, $g, $h, $k[8].wrapping_add(x));
            let x = sw!($w, 9);
            r!($h, $a, $b, $c, $d, $e, $f, $g, $k[9].wrapping_add(x));
            let x = sw!($w, 10);
            r!($g, $h, $a, $b, $c, $d, $e, $f, $k[10].wrapping_add(x));
            let x = sw!($w, 11);
            r!($f, $g, $h, $a, $b, $c, $d, $e, $k[11].wrapping_add(x));
            let x = sw!($w, 12);
            r!($e, $f, $g, $h, $a, $b, $c, $d, $k[12].wrapping_add(x));
            let x = sw!($w, 13);
            r!($d, $e, $f, $g, $h, $a, $b, $c, $k[13].wrapping_add(x));
            let x = $last!($w, 14);
            r!($c, $d, $e, $f, $g, $h, $a, $b, $k[14].wrapping_add(x));
            let x = $last!($w, 15);
            r!($b, $c, $d, $e, $f, $g, $h, $a, $k[15].wrapping_add(x));
        }};
    }
    let mut w = [0u32; 16];
    let (chunks, _) = block.as_chunks::<4>();
    for i in 0..16 {
        w[i] = u32::from_be_bytes(chunks[i]);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    // Rounds 0..16 (compile-time constant indices -> zero bounds checks).
    r!(a, b, c, d, e, f, g, h, K[0].wrapping_add(w[0]));
    r!(h, a, b, c, d, e, f, g, K[1].wrapping_add(w[1]));
    r!(g, h, a, b, c, d, e, f, K[2].wrapping_add(w[2]));
    r!(f, g, h, a, b, c, d, e, K[3].wrapping_add(w[3]));
    r!(e, f, g, h, a, b, c, d, K[4].wrapping_add(w[4]));
    r!(d, e, f, g, h, a, b, c, K[5].wrapping_add(w[5]));
    r!(c, d, e, f, g, h, a, b, K[6].wrapping_add(w[6]));
    r!(b, c, d, e, f, g, h, a, K[7].wrapping_add(w[7]));
    r!(a, b, c, d, e, f, g, h, K[8].wrapping_add(w[8]));
    r!(h, a, b, c, d, e, f, g, K[9].wrapping_add(w[9]));
    r!(g, h, a, b, c, d, e, f, K[10].wrapping_add(w[10]));
    r!(f, g, h, a, b, c, d, e, K[11].wrapping_add(w[11]));
    r!(e, f, g, h, a, b, c, d, K[12].wrapping_add(w[12]));
    r!(d, e, f, g, h, a, b, c, K[13].wrapping_add(w[13]));
    r!(c, d, e, f, g, h, a, b, K[14].wrapping_add(w[14]));
    r!(b, c, d, e, f, g, h, a, K[15].wrapping_add(w[15]));

    // Rounds 16..64 (rolling 16-word schedule: -192 B stack, compile-time indices, 0 checks).
    r16!(w, &K[16..32], a, b, c, d, e, f, g, h, sw);
    r16!(w, &K[32..48], a, b, c, d, e, f, g, h, sw);
    r16!(w, &K[48..64], a, b, c, d, e, f, g, h, sw_ro);

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Precomputed FIPS 180-4 SHA-256 digest of the empty byte slice `b""`.
pub const SHA256_EMPTY: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

#[inline(always)]
fn state_to_bytes(state: [u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let (chunks, _) = out.as_chunks_mut::<4>();
    for (chunk, word) in chunks.iter_mut().zip(state) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// One-shot SHA-256 over `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Direct 2-block RFC 6962 internal node hash (`SHA-256(0x01 || left[32] || right[32])`),
/// bypassing `Sha256` framing/padding state overhead (100% bit-identical to `sha256`).
#[must_use]
pub fn sha256_rfc6962_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut state = H0;
    let mut b0 = [0u8; 64];
    b0[0] = 0x01;
    b0[1..33].copy_from_slice(left);
    b0[33..64].copy_from_slice(&right[..31]);
    sha256_compress_block(&mut state, &b0);

    let mut b1 = [0u8; 64];
    b1[0] = right[31];
    b1[1] = 0x80;
    // 65 bytes = 520 bits = 0x0208.
    b1[62] = 0x02;
    b1[63] = 0x08;
    sha256_compress_block(&mut state, &b1);
    state_to_bytes(state)
}

/// Direct 2-block RFC 6962 leaf hash over a 96-byte audit record (`SHA-256(0x00 || raw[96])`).
#[must_use]
pub fn sha256_rfc6962_leaf_96(raw: &[u8; 96]) -> [u8; 32] {
    let mut state = H0;
    let mut b0 = [0u8; 64];
    b0[0] = 0x00;
    b0[1..64].copy_from_slice(&raw[..63]);
    sha256_compress_block(&mut state, &b0);

    let mut b1 = [0u8; 64];
    b1[0..33].copy_from_slice(&raw[63..96]);
    b1[33] = 0x80;
    // 97 bytes = 776 bits = 0x0308.
    b1[62] = 0x03;
    b1[63] = 0x08;
    sha256_compress_block(&mut state, &b1);
    state_to_bytes(state)
}

/// Domain-separated SHA-256 (`H(domain || 0x00 || data)`).
#[must_use]
pub fn domain_hash(domain: &[u8], data: &[u8]) -> [u8; 32] {
    let total = domain.len().saturating_add(1).saturating_add(data.len());
    if total <= 55 {
        let mut block = [0u8; 64];
        block[..domain.len()].copy_from_slice(domain);
        block[domain.len()] = 0;
        let data_start = domain.len() + 1;
        block[data_start..total].copy_from_slice(data);
        block[total] = 0x80;
        block[56..64].copy_from_slice(&((total as u64) * 8).to_be_bytes());
        let mut state = H0;
        sha256_compress_block(&mut state, &block);
        let mut out = [0u8; 32];
        let (chunks, _) = out.as_chunks_mut::<4>();
        for (chunk, word) in chunks.iter_mut().zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        return out;
    }
    let mut h = Sha256::new();
    h.update(domain);
    h.update(&[0u8]);
    h.update(data);
    h.finalize()
}

/// Constant-time equality for secrets (nonces, MAC comparisons).
/// Uses branch-free 8-byte word accumulation followed by tail byte accumulation.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff64 = 0u64;
    let mut i = 0usize;
    while i + 8 <= a.len() {
        let wa = u64::from_ne_bytes([
            a[i],
            a[i + 1],
            a[i + 2],
            a[i + 3],
            a[i + 4],
            a[i + 5],
            a[i + 6],
            a[i + 7],
        ]);
        let wb = u64::from_ne_bytes([
            b[i],
            b[i + 1],
            b[i + 2],
            b[i + 3],
            b[i + 4],
            b[i + 5],
            b[i + 6],
            b[i + 7],
        ]);
        diff64 |= wa ^ wb;
        i += 8;
    }
    let mut diff8 = 0u8;
    while i < a.len() {
        diff8 |= a[i] ^ b[i];
        i += 1;
    }
    (diff64 == 0) & (diff8 == 0)
}

/// Reject all-zero or single-byte-repeated entropy/nonce buffers.
#[must_use]
pub fn is_entropy_healthy(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return false;
    };
    let mut any_nonzero = false;
    let mut any_diff = false;
    for &b in bytes {
        any_nonzero |= b != 0;
        any_diff |= b != first;
    }
    any_nonzero && any_diff
}

/// Decode a single ASCII hexadecimal nibble.
#[inline]
#[must_use]
pub const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
