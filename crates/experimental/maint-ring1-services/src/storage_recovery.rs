//! Power-loss CoW commit-log replay and disk disconnect/reconnect delta-resync logic
//! for [`crate::storage_pool::NativeStoragePool`].

use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::native_bus::ObjectId;

use crate::storage_pool::NativeStoragePool;
use crate::storage_types::{CommitLogEntry, DeviceKind, ReconnectReport, StorageClass};

impl<const DEVS: usize, const OBJS: usize, const LOG: usize> NativeStoragePool<DEVS, OBJS, LOG> {
    /// Deterministic crash recovery: replays CRC32C-valid, pool-UUID-matched, slot-indexed,
    /// hash-chained committed CoW entries and truncates any torn/misdirected/swapped tail.
    pub fn recover_after_power_loss(&mut self) -> Result<usize, KernelErrorCode> {
        let mut replayed = 0usize;
        let mut valid_len = 0usize;
        let mut expected_prev_crc = 0u32;
        for i in 0..self.log_len {
            let entry = self.commit_log[i];
            if !entry.valid
                || !entry.committed
                || entry.pool_uuid != self.pool_uuid
                || entry.log_slot != i as u32
                || entry.prev_entry_crc32c != expected_prev_crc
                || entry.crc32c != entry.compute_crc()
            {
                break;
            }
            self.apply_log_entry(&entry)?;
            expected_prev_crc = entry.crc32c;
            replayed += 1;
            valid_len = i + 1;
        }
        for slot in &mut self.commit_log[valid_len..self.log_len] {
            *slot = CommitLogEntry::empty();
        }
        self.log_len = valid_len;
        self.last_log_crc32c = expected_prev_crc;
        Ok(replayed)
    }

    /// Take a physical device offline (simulating disk disconnect) and mark affected `R2Dual`
    /// extents in its dirty bitmap for delta resync upon reconnect.
    pub fn offline_device(&mut self, device_id: u16) -> Result<(), KernelErrorCode> {
        let Some(dev) = self.devices[..self.device_count]
            .iter_mut()
            .find(|d| d.device_id == device_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if !dev.online {
            return Ok(());
        }
        dev.online = false;
        let mut dirty = dev.dirty_bitmap;
        for obj in &self.objects {
            if obj.live
                && obj.storage_class == StorageClass::R2Dual
                && (obj.primary_device == device_id || obj.replica_device == device_id)
            {
                dirty |= 1u64 << (obj.extent_slot % 64);
            }
        }
        dev.dirty_bitmap = dirty;
        self.pool_epoch = self.pool_epoch.saturating_add(1);
        Ok(())
    }

    /// Record an additional degraded-mode extent modification while `device_id` is offline.
    pub fn mark_offline_dirty_extent(
        &mut self,
        device_id: u16,
        extent_slot: u8,
    ) -> Result<(), KernelErrorCode> {
        let Some(dev) = self.devices[..self.device_count]
            .iter_mut()
            .find(|d| d.device_id == device_id && !d.online)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        dev.dirty_bitmap |= 1u64 << (extent_slot % 64);
        Ok(())
    }

    /// Reconnect a previously offline device: detects stale `gen_epoch`, performs delta resync
    /// strictly over `dirty_bitmap`, bumps `gen_epoch`, and restores online status.
    pub fn reconnect_device(
        &mut self,
        device_id: u16,
        presented_gen_epoch: u64,
    ) -> Result<ReconnectReport, KernelErrorCode> {
        let Some(dev) = self.devices[..self.device_count]
            .iter_mut()
            .find(|d| d.device_id == device_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let previous = dev.gen_epoch;
        let stale_detected = presented_gen_epoch <= previous || dev.dirty_bitmap != 0;
        let resynced_extents = dev.dirty_bitmap.count_ones();
        dev.dirty_bitmap = 0;
        dev.online = true;
        dev.gen_epoch = previous
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        self.pool_epoch = self.pool_epoch.saturating_add(1);
        Ok(ReconnectReport {
            device_id,
            previous_gen_epoch: previous,
            new_gen_epoch: dev.gen_epoch,
            stale_detected,
            resynced_extents,
        })
    }

    /// Create a snapshot reference counter on a live logical object.
    pub fn snapshot_object(&mut self, object_id: ObjectId) -> Result<u16, KernelErrorCode> {
        let Some(obj) = self
            .objects
            .iter_mut()
            .find(|o| o.live && o.object_id == object_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        obj.snapshot_count = obj
            .snapshot_count
            .checked_add(1)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        Ok(obj.snapshot_count)
    }

    /// Delete a live logical object.
    pub fn delete_object(&mut self, object_id: ObjectId) -> Result<(), KernelErrorCode> {
        let Some(obj) = self
            .objects
            .iter_mut()
            .find(|o| o.live && o.object_id == object_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        obj.live = false;
        Ok(())
    }

    /// Reset a ZNS device's write pointer ONLY when no live object or snapshot still references
    /// extents on that device (fail-closed ZNS zone-reset safety invariant).
    pub fn reset_zns_zone(&mut self, device_id: u16) -> Result<(), KernelErrorCode> {
        let has_live_ref = self.objects.iter().any(|o| {
            (o.live || o.snapshot_count > 0)
                && (o.primary_device == device_id || o.replica_device == device_id)
        });
        if has_live_ref {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let Some(dev) = self.devices[..self.device_count]
            .iter_mut()
            .find(|d| d.device_id == device_id && d.online)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if !matches!(dev.kind, DeviceKind::ZnsZone) {
            return Err(KernelErrorCode::Unsupported);
        }
        dev.zns_write_pointer = 0;
        dev.used_blocks = 0;
        dev.zns_open_zones = 0;
        Ok(())
    }

    /// Reclaim expired rebuildable `R1Single` objects under a trusted monotonic clock.
    /// Fails closed (`Ok(0)`) when `trusted_now_tick` is `None`; NEVER reclaims `R2Dual`,
    /// non-reclaimable, zero-TTL, or snapshotted objects.
    pub fn reclaim_expired_r1(
        &mut self,
        trusted_now_tick: Option<u64>,
    ) -> Result<u64, KernelErrorCode> {
        let Some(now) = trusted_now_tick else {
            return Ok(0);
        };
        let mut reclaimed_blocks = 0u64;
        for obj in &mut self.objects {
            if !obj.live
                || obj.storage_class != StorageClass::R1Single
                || !obj.reclaimable
                || obj.snapshot_count != 0
                || obj.ttl_expires_tick == 0
                || obj.ttl_expires_tick > now
            {
                continue;
            }
            let size = obj.size_blocks;
            let primary = obj.primary_device;
            obj.live = false;
            reclaimed_blocks = reclaimed_blocks.saturating_add(size);
            for dev in &mut self.devices[..self.device_count] {
                if dev.device_id == primary {
                    dev.used_blocks = dev.used_blocks.saturating_sub(size);
                    break;
                }
            }
        }
        Ok(reclaimed_blocks)
    }
}
