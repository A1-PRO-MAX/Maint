//! Redacted bounded Ring 2 console command-head history and ANSI control-character escaper.

use os_abi::error::KernelErrorCode;

/// Escape ASCII control / ESC sequences so Ring 2 UI rendering never suffers ANSI terminal injection.
pub fn escape_control_chars(input: &[u8], out: &mut [u8]) -> Result<usize, KernelErrorCode> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut pos = 0usize;
    for &b in input {
        if b < 0x20 || b == 0x7F {
            if pos + 4 > out.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            out[pos] = b'\\';
            out[pos + 1] = b'x';
            out[pos + 2] = HEX[usize::from(b >> 4)];
            out[pos + 3] = HEX[usize::from(b & 0x0F)];
            pos += 4;
        } else {
            if pos >= out.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            out[pos] = b;
            pos += 1;
        }
    }
    Ok(pos)
}

/// Bounded redacted command-head history cleared automatically on session/catalog epoch transitions.
#[derive(Debug, Clone)]
pub struct ConsoleHistory<const N: usize = 16> {
    heads: [[u8; 48]; N],
    lens: [u8; N],
    head: usize,
    len: usize,
    bound_session_badge: u64,
    bound_catalog_epoch: u64,
}

impl<const N: usize> Default for ConsoleHistory<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ConsoleHistory<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            heads: [[0u8; 48]; N],
            lens: [0u8; N],
            head: 0,
            len: 0,
            bound_session_badge: 0,
            bound_catalog_epoch: 0,
        }
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
        self.lens = [0u8; N];
    }

    /// Reconcile history against active `(session_badge, catalog_epoch)` and wipe on switch.
    pub fn sync_context(&mut self, session_badge: u64, catalog_epoch: u64) -> bool {
        if self.bound_session_badge != session_badge || self.bound_catalog_epoch != catalog_epoch {
            self.clear();
            self.bound_session_badge = session_badge;
            self.bound_catalog_epoch = catalog_epoch;
            return true;
        }
        false
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn record_redacted_head(&mut self, command_head: &str) {
        if N == 0 {
            return;
        }
        let bytes = command_head.as_bytes();
        let copy_len = bytes.len().min(48);
        let slot = (self.head + self.len) % N;
        self.heads[slot] = [0u8; 48];
        self.heads[slot][..copy_len].copy_from_slice(&bytes[..copy_len]);
        self.lens[slot] = copy_len as u8;
        if self.len == N {
            self.head = (self.head + 1) % N;
        } else {
            self.len += 1;
        }
    }

    #[must_use]
    pub fn get(&self, index: usize) -> Option<&str> {
        if index >= self.len || N == 0 {
            return None;
        }
        let slot = (self.head + index) % N;
        let n = usize::from(self.lens[slot]).min(48);
        core::str::from_utf8(&self.heads[slot][..n]).ok()
    }
}
