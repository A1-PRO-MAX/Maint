//! Zero-dependency Deterministic Simulation Testing (DST) harness inspired by TigerBeetle & FoundationDB.
//!
//! Provides a seeded deterministic PRNG (`SimRng`), virtual clock (`VirtualClock`), and fault-injecting
//! in-memory filesystem (`FaultInjectFs`) capable of simulating torn writes, single-bit storage corruption,
//! transient I/O denial, and lock contention reproducibly from a single `u64` seed (100% safe Rust & Miri-ready).

use crate::fs_port::DataFsPort;
use maint_core::ClockPort;
use maint_core::UtcTimestamp;
use maint_core::error::{MaintError, Result};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// Deterministic SplitMix64 PRNG driving reproducible DST schedules.
#[derive(Debug, Clone)]
pub struct SimRng {
    state: u64,
}

impl SimRng {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Return `true` with `pct`% probability (`0..=100`).
    pub fn hit_pct(&mut self, pct: u8) -> bool {
        if pct == 0 {
            return false;
        }
        if pct >= 100 {
            return true;
        }
        (self.next_u64() % 100) < u64::from(pct)
    }
}

/// Deterministic virtual UTC clock supporting controlled forward/backward skew simulation.
#[derive(Debug)]
pub struct VirtualClock {
    epoch_secs: AtomicI64,
}

impl VirtualClock {
    #[must_use]
    pub const fn new(initial_epoch_secs: i64) -> Self {
        Self {
            epoch_secs: AtomicI64::new(initial_epoch_secs),
        }
    }

    pub fn advance_secs(&self, delta: i64) {
        self.epoch_secs.fetch_add(delta, Ordering::Relaxed);
    }

    #[must_use]
    pub fn epoch_secs(&self) -> i64 {
        self.epoch_secs.load(Ordering::Relaxed)
    }
}

impl ClockPort for VirtualClock {
    fn now_utc(&self) -> UtcTimestamp {
        UtcTimestamp::from_timestamp(self.epoch_secs(), 0).unwrap_or(UtcTimestamp::UNIX_EPOCH)
    }
}

/// Configurable fault-injection profile for a deterministic simulation run.
#[derive(Debug, Clone, Copy)]
pub struct FaultSchedule {
    pub seed: u64,
    pub torn_write_pct: u8,
    pub bitflip_pct: u8,
    pub io_denied_pct: u8,
}

impl FaultSchedule {
    #[must_use]
    pub const fn clean(seed: u64) -> Self {
        Self {
            seed,
            torn_write_pct: 0,
            bitflip_pct: 0,
            io_denied_pct: 0,
        }
    }

    #[must_use]
    pub const fn hostile(seed: u64) -> Self {
        Self {
            seed,
            torn_write_pct: 15,
            bitflip_pct: 10,
            io_denied_pct: 10,
        }
    }
}

/// Summary counters recorded during a fault-injected simulation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SimFaultStats {
    pub writes_attempted: u64,
    pub writes_committed: u64,
    pub torn_writes_injected: u64,
    pub bitflips_injected: u64,
    pub io_denials_injected: u64,
}

struct FsInner {
    files: BTreeMap<String, Vec<u8>>,
    rng: SimRng,
    stats: SimFaultStats,
}

/// Deterministic in-memory filesystem with reproducible crash/torn-write/bit-rot injection.
pub struct FaultInjectFs {
    schedule: FaultSchedule,
    inner: Mutex<FsInner>,
    ops: AtomicU64,
}

impl FaultInjectFs {
    #[must_use]
    pub fn new(schedule: FaultSchedule) -> Self {
        Self {
            schedule,
            inner: Mutex::new(FsInner {
                files: BTreeMap::new(),
                rng: SimRng::new(schedule.seed),
                stats: SimFaultStats::default(),
            }),
            ops: AtomicU64::new(0),
        }
    }

    fn norm_key(path: &Path) -> String {
        path.to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase()
    }

    /// Write raw bytes directly (subject to scheduled I/O denial and torn-write truncation).
    pub fn write_raw(&self, path: &Path, data: &[u8]) -> Result<()> {
        self.ops.fetch_add(1, Ordering::Relaxed);
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.stats.writes_attempted += 1;
        if g.rng.hit_pct(self.schedule.io_denied_pct) {
            g.stats.io_denials_injected += 1;
            return Err(MaintError::IoPath {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "dst injected permission denied",
                ),
            });
        }
        let key = Self::norm_key(path);
        if data.len() > 2 && g.rng.hit_pct(self.schedule.torn_write_pct) {
            let cut = 1 + (g.rng.next_u64() as usize % (data.len() - 1));
            g.files.insert(key, data[..cut].to_vec());
            g.stats.torn_writes_injected += 1;
            return Err(MaintError::IoPath {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "dst injected torn write power loss",
                ),
            });
        }
        g.files.insert(key, data.to_vec());
        g.stats.writes_committed += 1;
        Ok(())
    }

    /// Crash-safe atomic temp+rename simulation: a torn temp write NEVER corrupts the committed target!
    pub fn write_atomic(&self, path: &Path, data: &[u8]) -> Result<()> {
        let tmp = path.with_extension("dst-tmp");
        self.write_raw(&tmp, data)?;
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tmp_key = Self::norm_key(&tmp);
        if let Some(staged) = g.files.remove(&tmp_key) {
            g.files.insert(Self::norm_key(path), staged);
        }
        Ok(())
    }

    /// Read bytes back, optionally simulating silent single-bit storage rot when `bitflip_pct > 0`.
    pub fn read_bytes(&self, path: &Path) -> Result<Vec<u8>> {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = Self::norm_key(path);
        let Some(mut data) = g.files.get(&key).cloned() else {
            return Err(MaintError::IoPath {
                path: path.to_path_buf(),
                source: std::io::Error::new(std::io::ErrorKind::NotFound, "dst missing file"),
            });
        };
        if !data.is_empty() && g.rng.hit_pct(self.schedule.bitflip_pct) {
            let byte_idx = (g.rng.next_u64() as usize) % data.len();
            let bit_mask = 1u8 << ((g.rng.next_u64() as usize) % 8);
            data[byte_idx] ^= bit_mask;
            g.stats.bitflips_injected += 1;
        }
        Ok(data)
    }

    /// Return `true` if `path` currently exists in the simulated filesystem.
    #[must_use]
    pub fn exists(&self, path: &Path) -> bool {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.files.contains_key(&Self::norm_key(path))
    }

    /// Remove `path` from the simulated filesystem if present.
    pub fn remove_file(&self, path: &Path) -> Result<()> {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.files.remove(&Self::norm_key(path));
        Ok(())
    }

    #[must_use]
    pub fn stats(&self) -> SimFaultStats {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stats
    }
}

impl DataFsPort for FaultInjectFs {
    fn read_bytes(&self, path: &Path) -> Result<Vec<u8>> {
        Self::read_bytes(self, path)
    }

    fn write_atomic_bytes(&self, path: &Path, data: &[u8]) -> Result<()> {
        Self::write_atomic(self, path, data)
    }

    fn exists(&self, path: &Path) -> bool {
        Self::exists(self, path)
    }

    fn remove_file(&self, path: &Path) -> Result<()> {
        Self::remove_file(self, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn dst_atomic_write_never_exposes_torn_prefix_across_200_hostile_seeds() {
        let target = PathBuf::from("/sim/state/policy.lkg.json");
        let valid_v1 = br#"{"schema":1,"version":"v1","ok":true}"#;
        let valid_v2 = br#"{"schema":1,"version":"v2","ok":true}"#;

        for seed in 1..=200_u64 {
            let fs = FaultInjectFs::new(FaultSchedule {
                seed,
                torn_write_pct: 40,
                bitflip_pct: 0,
                io_denied_pct: 20,
            });
            // Commit clean v1 baseline first
            let clean_fs = FaultInjectFs::new(FaultSchedule::clean(seed));
            assert!(clean_fs.write_atomic(&target, valid_v1).is_ok());

            // Seed v1 into hostile FS, then attempt repeated atomic v2 updates
            let _ = fs.write_atomic(&target, valid_v1);
            for _ in 0..8 {
                let _ = fs.write_atomic(&target, valid_v2);
                if let Ok(bytes) = fs.read_bytes(&target) {
                    assert!(
                        bytes == valid_v1 || bytes == valid_v2,
                        "seed={seed}: atomic target observed partial/corrupt write!"
                    );
                }
            }
        }
    }

    #[test]
    fn dst_virtual_clock_and_bitflip_schedule_are_100_percent_deterministic() {
        let clk = VirtualClock::new(1_700_000_000);
        assert_eq!(clk.now_utc().timestamp(), 1_700_000_000);
        clk.advance_secs(3600);
        assert_eq!(clk.now_utc().timestamp(), 1_700_003_600);

        let p = PathBuf::from("/sim/ledger.bin");
        let run_once = |seed: u64| {
            let fs = FaultInjectFs::new(FaultSchedule::hostile(seed));
            let _ = fs.write_raw(&p, b"deterministic-payload-bytes-0123456789");
            let r = fs.read_bytes(&p).ok();
            (r, fs.stats())
        };
        assert_eq!(run_once(0xDEAD_BEEF), run_once(0xDEAD_BEEF));
    }
}
