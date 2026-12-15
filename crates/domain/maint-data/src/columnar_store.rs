//! File-backed columnar cold-segment store wrapping `MAINT_COL1` inside `MFR1` CRC32C frames.

use maint_core::error::{MaintError, Result};
use maint_core::sync::write_atomic_bytes;
use maint_data_core::{
    ColumnarTelemetryBatch, FRAME_FLAG_COLUMNAR, decode_telemetry_payload,
    encode_telemetry_block_mfr1, for_each_framed_record_recovering,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Crash-safe append-only `.mcol` columnar telemetry store with torn-tail CRC32C recovery.
#[derive(Debug, Clone)]
pub struct ColumnarSegmentStore {
    path: PathBuf,
}

impl ColumnarSegmentStore {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Atomically replace the `.mcol` segment with one encoded `MAINT_COL1` block.
    pub fn write_batch_atomic(&self, batch: &ColumnarTelemetryBatch) -> Result<usize> {
        let framed = encode_telemetry_block_mfr1(batch)
            .map_err(|e| MaintError::InvalidConfig(e.to_string()))?;
        write_atomic_bytes(&self.path, &framed)?;
        Ok(framed.len())
    }

    /// Append one `MAINT_COL1` block to an existing `.mcol` segment file (creating parents if needed).
    pub fn append_batch(&self, batch: &ColumnarTelemetryBatch) -> Result<usize> {
        let framed = encode_telemetry_block_mfr1(batch)
            .map_err(|e| MaintError::InvalidConfig(e.to_string()))?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|source| MaintError::IoPath {
                path: self.path.clone(),
                source,
            })?;
        f.write_all(&framed).map_err(|source| MaintError::IoPath {
            path: self.path.clone(),
            source,
        })?;
        Ok(framed.len())
    }

    /// Zero-copy frame scan + decode of all intact `MAINT_COL1` blocks (safe against torn tails).
    pub fn read_all_batches(&self) -> Result<Vec<ColumnarTelemetryBatch>> {
        if !self.path.is_file() {
            return Ok(Vec::new());
        }
        let raw = fs::read(&self.path).map_err(|source| MaintError::IoPath {
            path: self.path.clone(),
            source,
        })?;
        let mut out = Vec::new();
        let _ = for_each_framed_record_recovering(&raw, |frame| {
            if (frame.flags & FRAME_FLAG_COLUMNAR) != 0
                && let Some(batch) = decode_telemetry_payload(frame.payload)
            {
                out.push(batch);
            }
        });
        Ok(out)
    }
}
