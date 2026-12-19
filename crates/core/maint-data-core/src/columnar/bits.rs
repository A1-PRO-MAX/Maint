use alloc::vec::Vec;

/// Zero-panic MSB-first bit writer.
#[derive(Debug, Default)]
pub struct BitWriter {
    buf: Vec<u8>,
    acc: u8,
    bits_in_acc: u8,
}

impl BitWriter {
    #[must_use]
    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(bytes),
            acc: 0,
            bits_in_acc: 0,
        }
    }

    #[inline]
    pub fn write_bit(&mut self, bit: bool) {
        self.acc = (self.acc << 1) | u8::from(bit);
        self.bits_in_acc += 1;
        if self.bits_in_acc == 8 {
            self.buf.push(self.acc);
            self.acc = 0;
            self.bits_in_acc = 0;
        }
    }

    #[inline]
    pub fn write_bits(&mut self, value: u64, count: u8) {
        let n = count.min(64);
        if self.bits_in_acc == 0 {
            if n == 64 {
                self.buf.extend_from_slice(&value.to_be_bytes());
                return;
            }
            if n == 32 {
                self.buf.extend_from_slice(&(value as u32).to_be_bytes());
                return;
            }
        }
        for shift in (0..n).rev() {
            self.write_bit(((value >> shift) & 1) != 0);
        }
    }

    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        if self.bits_in_acc > 0 {
            self.acc <<= 8 - self.bits_in_acc;
            self.buf.push(self.acc);
        }
        self.buf
    }
}

/// Zero-panic MSB-first bit reader with explicit bounds checking.
#[derive(Debug, Clone, Copy)]
pub struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
    total_bits: usize,
}

impl<'a> BitReader<'a> {
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            bit_pos: 0,
            total_bits: data.len().saturating_mul(8),
        }
    }

    #[inline]
    #[must_use]
    pub fn read_bit(&mut self) -> Option<bool> {
        if self.bit_pos >= self.total_bits {
            return None;
        }
        let byte = self.data[self.bit_pos >> 3];
        let shift = 7 - (self.bit_pos & 7);
        self.bit_pos += 1;
        Some(((byte >> shift) & 1) != 0)
    }

    #[inline]
    #[must_use]
    pub fn read_bits(&mut self, count: u8) -> Option<u64> {
        let n = count.min(64);
        if self.bit_pos.saturating_add(usize::from(n)) > self.total_bits {
            return None;
        }
        if (self.bit_pos & 7) == 0 {
            let byte_pos = self.bit_pos >> 3;
            if n == 64 {
                let slice = self.data.get(byte_pos..byte_pos + 8)?;
                let mut arr = [0u8; 8];
                arr.copy_from_slice(slice);
                self.bit_pos += 64;
                return Some(u64::from_be_bytes(arr));
            }
            if n == 32 {
                let slice = self.data.get(byte_pos..byte_pos + 4)?;
                let mut arr = [0u8; 4];
                arr.copy_from_slice(slice);
                self.bit_pos += 32;
                return Some(u64::from(u32::from_be_bytes(arr)));
            }
        }
        let mut out = 0u64;
        for _ in 0..n {
            let b = self.read_bit()?;
            out = (out << 1) | u64::from(b);
        }
        Some(out)
    }
}
