use maint_core::math::round_n;
use serde::{Deserialize, Serialize};

/// Compact storage/audit finding shared across `probe_engine`, `scan_zones`, and `audit_findings`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub id: String,
    pub name: String,
    pub path: String,
    pub bytes: u64,
    pub gb: f64,
    pub mb: f64,
    pub approval: String,
    pub elevate: bool,
    pub cleanable: bool,
    #[serde(rename = "runningLock")]
    pub running_lock: bool,
    pub note: String,
}

/// Struct-of-Arrays (SoA) hot-column layout for [`AuditFinding`] reducing stride during cleanable/lock aggregations.
#[derive(Debug, Clone, Default)]
pub struct AuditFindingTableSoA {
    pub bytes: Vec<u64>,
    /// Bit 0 = cleanable, Bit 1 = elevate, Bit 2 = running_lock.
    pub flags: Vec<u8>,
}

/// Compact 24-byte metadata descriptor for a single finding row inside [`AuditFindingArena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditFindingSpan {
    pub path_off: u32,
    pub path_len: u32,
    pub id_sym: maint_core::SymId,
    pub name_sym: maint_core::SymId,
    pub approval_sym: maint_core::SymId,
    pub note_sym: maint_core::SymId,
}

/// Source-level Data-Oriented Design (DOD) flat arena storing audit findings without per-row `String` allocations.
#[derive(Debug, Default)]
pub struct AuditFindingArena {
    pub bytes: Vec<u64>,
    /// Bit 0 = cleanable, Bit 1 = elevate, Bit 2 = running_lock.
    pub flags: Vec<u8>,
    pub cleanable_mask: maint_core::BitSet64,
    pub spans: Vec<AuditFindingSpan>,
    pub path_slab: Vec<u8>,
    pub interner: maint_core::StringInterner,
}

impl AuditFindingArena {
    #[must_use]
    pub fn with_capacity(rows: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(rows),
            flags: Vec::with_capacity(rows),
            cleanable_mask: maint_core::BitSet64::default(),
            spans: Vec::with_capacity(rows),
            path_slab: Vec::with_capacity(rows.saturating_mul(48)),
            interner: maint_core::StringInterner::with_capacity(
                rows.saturating_mul(16),
                rows.min(1024),
            ),
        }
    }

    // ALLOW_REASON: zero-allocation flat arena row insertion mirrors AuditFinding fields without intermediate struct.
    #[allow(clippy::too_many_arguments)]
    pub fn push(
        &mut self,
        id: &str,
        name: &str,
        path: &str,
        bytes: u64,
        approval: &str,
        elevate: bool,
        cleanable: bool,
        running_lock: bool,
        note: &str,
    ) {
        let path_off = u32::try_from(self.path_slab.len()).unwrap_or(u32::MAX);
        let path_bytes = path.as_bytes();
        let path_len = u32::try_from(path_bytes.len()).unwrap_or(0);
        if path_off != u32::MAX && path_len as usize == path_bytes.len() {
            self.path_slab.extend_from_slice(path_bytes);
        }
        let id_sym = self.interner.intern(id);
        let name_sym = self.interner.intern(name);
        let approval_sym = self.interner.intern(approval);
        let note_sym = self.interner.intern(note);
        let fl = u8::from(cleanable) | (u8::from(elevate) << 1) | (u8::from(running_lock) << 2);
        self.bytes.push(bytes);
        self.flags.push(fl);
        self.cleanable_mask.push(cleanable);
        self.spans.push(AuditFindingSpan {
            path_off,
            path_len,
            id_sym,
            name_sym,
            approval_sym,
            note_sym,
        });
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Sparse word-at-a-time cleanable byte sum using [`maint_core::BitSet64::iter_ones`].
    #[must_use]
    pub fn sum_cleanable_bytes(&self) -> u64 {
        let mut total = 0u64;
        for idx in self.cleanable_mask.iter_ones() {
            if let Some(&b) = self.bytes.get(idx) {
                total = total.saturating_add(b);
            }
        }
        total
    }

    #[inline]
    #[must_use]
    pub fn cleanable_count(&self) -> usize {
        self.cleanable_mask.count_ones()
    }

    #[inline]
    #[must_use]
    pub fn path_str(&self, idx: usize) -> &str {
        let Some(sp) = self.spans.get(idx) else {
            return "";
        };
        let start = sp.path_off as usize;
        let end = start.saturating_add(sp.path_len as usize);
        self.path_slab
            .get(start..end)
            .and_then(|s| std::str::from_utf8(s).ok())
            .unwrap_or("")
    }

    /// Materialize boundary [`AuditFinding`] structs only when emitting JSON payloads.
    #[must_use]
    pub fn to_findings_vec(&self) -> Vec<AuditFinding> {
        let mut out = Vec::with_capacity(self.len());
        for i in 0..self.len() {
            let b = self.bytes[i];
            let fl = self.flags[i];
            let sp = self.spans[i];
            out.push(AuditFinding {
                id: self.interner.resolve(sp.id_sym).to_owned(),
                name: self.interner.resolve(sp.name_sym).to_owned(),
                path: self.path_str(i).to_owned(),
                bytes: b,
                gb: round_n(b as f64 / 1_073_741_824.0, 2),
                mb: round_n(b as f64 / 1_048_576.0, 2),
                approval: self.interner.resolve(sp.approval_sym).to_owned(),
                elevate: (fl & 2) != 0,
                cleanable: (fl & 1) != 0,
                running_lock: (fl & 4) != 0,
                note: self.interner.resolve(sp.note_sym).to_owned(),
            });
        }
        out
    }

    /// Approximate total heap footprint in bytes across all backing slabs.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.bytes.len().saturating_mul(8)
            + self.flags.len()
            + self.cleanable_mask.heap_bytes()
            + self
                .spans
                .len()
                .saturating_mul(std::mem::size_of::<AuditFindingSpan>())
            + self.path_slab.len()
    }
}

impl AuditFindingTableSoA {
    #[must_use]
    pub fn from_findings(findings: &[AuditFinding]) -> Self {
        let mut bytes = Vec::with_capacity(findings.len());
        let mut flags = Vec::with_capacity(findings.len());
        for f in findings {
            bytes.push(f.bytes);
            flags.push(
                u8::from(f.cleanable)
                    | (u8::from(f.elevate) << 1)
                    | (u8::from(f.running_lock) << 2),
            );
        }
        Self { bytes, flags }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[must_use]
    pub fn sum_cleanable_bytes(&self) -> u64 {
        self.bytes
            .iter()
            .zip(self.flags.iter())
            .filter_map(|(&b, &fl)| ((fl & 1) != 0).then_some(b))
            .sum()
    }
}
