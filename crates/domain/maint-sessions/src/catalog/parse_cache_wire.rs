//! Low-level bounds-checked binary TLV reader/writer primitives for `session_parse_cache` (`MCB1`).

pub(super) const MAX_BIN_SLICE_ITEMS: usize = 65_536;

pub(super) struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    pub(super) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub(super) const fn pos(&self) -> usize {
        self.pos
    }

    pub(super) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    pub(super) fn read_u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    pub(super) fn read_u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(super) fn read_u64(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub(super) fn read_i64(&mut self) -> Option<i64> {
        self.read_u64().map(|v| v as i64)
    }

    pub(super) fn read_f64(&mut self) -> Option<f64> {
        self.read_u64().map(f64::from_bits)
    }

    pub(super) fn read_str(&mut self) -> Option<String> {
        let len = self.read_u32()? as usize;
        if len == 0 {
            return Some(String::new());
        }
        let b = self.take(len)?;
        std::str::from_utf8(b).ok().map(str::to_owned)
    }

    pub(super) fn read_opt_str(&mut self) -> Option<Option<String>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => self.read_str().map(Some),
            _ => None,
        }
    }

    pub(super) fn read_str_u64_u64_vec(&mut self) -> Option<Vec<(String, u64, u64)>> {
        let n = self.read_u32()? as usize;
        if n > MAX_BIN_SLICE_ITEMS {
            return None;
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push((self.read_str()?, self.read_u64()?, self.read_u64()?));
        }
        Some(out)
    }

    pub(super) fn read_opt_tr(&mut self) -> Option<Option<(String, u64, u64, bool)>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => Some(Some((
                self.read_str()?,
                self.read_u64()?,
                self.read_u64()?,
                self.read_u8()? != 0,
            ))),
            _ => None,
        }
    }
}

pub(super) fn push_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let len = u32::try_from(b.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&b[..len as usize]);
}

pub(super) fn push_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            push_str(out, v);
        }
    }
}

pub(super) fn push_str_u64_u64_vec(out: &mut Vec<u8>, items: &[(String, u64, u64)]) {
    let n = u32::try_from(items.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&n.to_le_bytes());
    for (s, a, b) in items.iter().take(n as usize) {
        push_str(out, s);
        out.extend_from_slice(&a.to_le_bytes());
        out.extend_from_slice(&b.to_le_bytes());
    }
}

pub(super) fn push_opt_tr(out: &mut Vec<u8>, v: Option<&(String, u64, u64, bool)>) {
    match v {
        None => out.push(0),
        Some((s, a, b, f)) => {
            out.push(1);
            push_str(out, s);
            out.extend_from_slice(&a.to_le_bytes());
            out.extend_from_slice(&b.to_le_bytes());
            out.push(u8::from(*f));
        }
    }
}
