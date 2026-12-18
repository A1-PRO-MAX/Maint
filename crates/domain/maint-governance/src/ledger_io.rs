//! Single unified `governance-decisions.jsonl` hash-chained ledger engine with:
//! - Cached tail-hash single-open / single-write batch appends (`ROLLING_ROW_COUNT_CACHE`),
//! - Tiered hybrid flush policy (`SyncStrict` on T2/denials/gov-ctl, bounded coalesced batch on T1),
//! - O(1)-memory (`2 KB` stack) single-pass streaming chain verification + RFC 6962 Merkle head.

use maint_core::OutPaths;
use maint_core::config::catalog::{
    FILE_GOVERNANCE_DECISIONS_JSONL as CATALOG_FILE_GOVERNANCE_DECISIONS_JSONL,
    GOVERNANCE_LEDGER_SLACK, MAX_GOVERNANCE_LEDGER_ROWS,
};
use maint_core::config::{GovernanceLedgerFlushMode, GovernanceRuntimeCfg};
use maint_core::error::{MaintError, Result};
use maint_core::pool::global_io_buffer_pool;
use maint_core::store::append_hash_chained_batch_inner;
use maint_core::{FastHashMap, now_iso_utc};
use maint_governance_core::GENESIS_HASH;
use maint_primitives::{format_hex_lower_32, strings};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

/// Canonical governance decision ledger file name under `<out_dir>/logs/`.
pub const FILE_GOVERNANCE_DECISIONS_JSONL: &str = CATALOG_FILE_GOVERNANCE_DECISIONS_JSONL;

/// Resolve `<out_dir>/logs/governance-decisions.jsonl`.
#[must_use]
pub fn governance_decisions_path(out_dir: &Path) -> PathBuf {
    OutPaths::new(out_dir).governance_decisions_jsonl()
}

/// Immutable SHA-256 hash-chained decision receipt persisted to `governance-decisions.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceDecisionReceipt {
    pub schema: u32,
    pub decision_id: String,
    pub ts_utc: String,
    pub op_id: String,
    pub trace_id: String,
    pub action: String,
    pub tier: String,
    pub outcome: String,
    pub reason: String,
    pub policy_sha256: String,
    pub target_count: usize,
    pub prev_hash: String,
    pub receipt_hash: String,
}

/// Cryptographic integrity audit result for `<out_dir>/logs/governance-decisions.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceChainAudit {
    pub ok: bool,
    pub total_records: usize,
    pub allow_count: usize,
    pub deny_count: usize,
    pub broken_links: usize,
    pub tampered_hashes: usize,
    pub head_hash: String,
}

/// Combined single-pass integrity audit and RFC 6962 Merkle head summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceLedgerSummary {
    pub chain: GovernanceChainAudit,
    pub merkle_head: crate::merkle::MerkleTreeHead,
}

#[must_use]
pub(crate) fn compute_receipt_hash(receipt: &GovernanceDecisionReceipt) -> String {
    let digest = compute_receipt_digest_raw(receipt);
    format_hex_lower_32(&digest)
}

fn compute_receipt_digest_raw(receipt: &GovernanceDecisionReceipt) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let update_field = |sha256: &mut Sha256, bytes: &[u8]| {
        let len_u32 = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        sha256.update(len_u32.to_le_bytes());
        sha256.update(bytes);
    };
    hasher.update(strings::DOM_TAG_GOV_RECEIPT_V4);
    hasher.update(receipt.schema.to_le_bytes());
    update_field(&mut hasher, receipt.decision_id.as_bytes());
    update_field(&mut hasher, receipt.ts_utc.as_bytes());
    update_field(&mut hasher, receipt.op_id.as_bytes());
    update_field(&mut hasher, receipt.trace_id.as_bytes());
    update_field(&mut hasher, receipt.action.as_bytes());
    update_field(&mut hasher, receipt.tier.as_bytes());
    update_field(&mut hasher, receipt.outcome.as_bytes());
    update_field(&mut hasher, receipt.reason.as_bytes());
    update_field(&mut hasher, receipt.policy_sha256.as_bytes());
    hasher.update((receipt.target_count as u64).to_le_bytes());
    update_field(&mut hasher, receipt.prev_hash.as_bytes());
    hasher.finalize().into()
}

fn hex_str_to_64_bytes(hex: &str) -> Option<[u8; 64]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(bytes);
    Some(arr)
}

const fn genesis_hash_64_bytes() -> [u8; 64] {
    [b'0'; 64]
}

fn parse_tail_hash_from_jsonl(line_bytes: &[u8]) -> Option<[u8; 64]> {
    let row = maint_core::from_json_bytes::<GovernanceDecisionReceipt>(line_bytes).ok()?;
    hex_str_to_64_bytes(&row.receipt_hash)
}

struct PendingBatch {
    max_rows: usize,
    lock_timeout_ms: u32,
    first_queued_at: Instant,
    rows: Vec<GovernanceDecisionReceipt>,
}

static PENDING_LEDGER_BATCHES: OnceLock<Mutex<FastHashMap<PathBuf, PendingBatch>>> =
    OnceLock::new();

fn pending_batches_lock() -> &'static Mutex<FastHashMap<PathBuf, PendingBatch>> {
    PENDING_LEDGER_BATCHES.get_or_init(|| Mutex::new(FastHashMap::default()))
}

fn flush_batch_unlocked(
    path: &Path,
    batch: PendingBatch,
) -> Result<Vec<GovernanceDecisionReceipt>> {
    if batch.rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut rows = batch.rows;
    let count = rows.len();
    let store_lock =
        maint_data::RollingStore::<GovernanceDecisionReceipt>::new(path, batch.max_rows.max(64))
            .lock_key();
    maint_core::platform_ports()
        .lock
        .with_lock(&store_lock, batch.lock_timeout_ms, &mut || {
            let _ = append_hash_chained_batch_inner(
                path,
                batch.max_rows.max(64),
                GOVERNANCE_LEDGER_SLACK,
                genesis_hash_64_bytes(),
                count,
                parse_tail_hash_from_jsonl,
                |idx, prev_hash, out_buf| {
                    let row = &mut rows[idx];
                    row.prev_hash.clear();
                    row.prev_hash.push_str(prev_hash);
                    row.receipt_hash = compute_receipt_hash(row);
                    maint_core::write_json_bytes(&mut *out_buf, row)?;
                    hex_str_to_64_bytes(&row.receipt_hash)
                        .ok_or_else(|| MaintError::InvalidConfig("invalid receipt hash".to_owned()))
                },
            )?;
            Ok(())
        })?;
    Ok(rows)
}

pub(crate) fn record_decision_receipt_with_policy(
    ledger_path: Option<&Path>,
    mut receipt: GovernanceDecisionReceipt,
    runtime_cfg: &GovernanceRuntimeCfg,
    force_sync: bool,
) -> Result<GovernanceDecisionReceipt> {
    let Some(path) = ledger_path else {
        receipt.prev_hash = GENESIS_HASH.to_owned();
        receipt.receipt_hash = compute_receipt_hash(&receipt);
        return Ok(receipt);
    };

    let max_rows = runtime_cfg.resolved_ledger_max_rows();
    let lock_timeout_ms = runtime_cfg.resolved_ledger_lock_timeout_ms();
    let max_buffered = runtime_cfg.resolved_ledger_max_buffered_receipts();
    let flush_interval_ms = runtime_cfg.resolved_ledger_flush_interval_ms();

    let must_sync = force_sync
        || runtime_cfg.resolved_ledger_flush_mode() == GovernanceLedgerFlushMode::SyncStrict
        || max_buffered <= 1
        || receipt.outcome != strings::OUTCOME_ALLOW
        || receipt.tier == strings::TIER_SHORT_T2;

    let batch_to_flush = {
        let mut map = pending_batches_lock().lock().map_err(|_| {
            MaintError::InvalidConfig("governance ledger mutex poisoned".to_owned())
        })?;
        let key = path.to_path_buf();
        if must_sync {
            let mut batch = map.remove(&key).unwrap_or_else(|| PendingBatch {
                max_rows,
                lock_timeout_ms,
                first_queued_at: Instant::now(),
                rows: Vec::with_capacity(1),
            });
            batch.max_rows = batch.max_rows.max(max_rows);
            batch.lock_timeout_ms = lock_timeout_ms;
            batch.rows.push(receipt);
            Some(batch)
        } else {
            let entry = map.entry(key).or_insert_with(|| PendingBatch {
                max_rows,
                lock_timeout_ms,
                first_queued_at: Instant::now(),
                rows: Vec::with_capacity(max_buffered),
            });
            entry.max_rows = entry.max_rows.max(max_rows);
            entry.lock_timeout_ms = lock_timeout_ms;
            entry.rows.push(receipt);
            let expired =
                entry.first_queued_at.elapsed().as_millis() >= u128::from(flush_interval_ms);
            if entry.rows.len() >= max_buffered || expired {
                map.remove(path)
            } else {
                // Return provisional receipt stamped with genesis link until group commit seals on disk.
                let placeholder = entry
                    .rows
                    .last_mut()
                    .ok_or_else(|| MaintError::InvalidConfig("empty pending batch".to_owned()))?;
                if placeholder.prev_hash.is_empty() {
                    placeholder.prev_hash = GENESIS_HASH.to_owned();
                }
                if placeholder.receipt_hash.is_empty() {
                    placeholder.receipt_hash = compute_receipt_hash(placeholder);
                }
                return Ok(placeholder.clone());
            }
        }
    };

    if let Some(batch) = batch_to_flush {
        let committed = flush_batch_unlocked(path, batch)?;
        if let Some(last) = committed.into_iter().last() {
            return Ok(last);
        }
    }
    Err(MaintError::InvalidConfig(
        "governance ledger flush produced empty receipt".to_owned(),
    ))
}

/// Flush any pending buffered T1 decision receipts for `<out_dir>/logs/governance-decisions.jsonl`.
pub fn flush_governance_ledger_for(out_dir: &Path) -> Result<usize> {
    let path = governance_decisions_path(out_dir);
    let batch = {
        let Ok(mut map) = pending_batches_lock().lock() else {
            return Ok(0);
        };
        map.remove(&path)
    };
    if let Some(receipt_batch) = batch {
        let buffered_count = receipt_batch.rows.len();
        let _ = flush_batch_unlocked(&path, receipt_batch)?;
        return Ok(buffered_count);
    }
    Ok(0)
}

/// Flush all buffered governance ledger batches and release idle memory caches (daemon idle trim hook).
pub fn shrink_governance_caches() -> usize {
    let drained: Vec<(PathBuf, PendingBatch)> = {
        let Ok(mut map) = pending_batches_lock().lock() else {
            return 0;
        };
        let items = map.drain().collect();
        map.shrink_to_fit();
        items
    };
    let mut flushed = 0usize;
    for (path, receipt_batch) in drained {
        let buffered_count = receipt_batch.rows.len();
        if flush_batch_unlocked(&path, receipt_batch).is_ok() {
            flushed = flushed.saturating_add(buffered_count);
        }
    }
    flushed
}

/// Single-pass `2 KB`-stack streaming integrity audit + RFC 6962 Merkle Tree Head calculation
/// over `<out_dir>/logs/governance-decisions.jsonl` (zero full-file Vec allocation).
#[must_use]
pub fn audit_governance_ledger_and_merkle(out_dir: &Path) -> GovernanceLedgerSummary {
    let _ = flush_governance_ledger_for(out_dir);
    let path = governance_decisions_path(out_dir);
    let ts_utc = now_iso_utc();
    if !path.is_file() {
        let root = crate::merkle::merkle_root_from_leaves(&[]);
        return GovernanceLedgerSummary {
            chain: GovernanceChainAudit {
                ok: true,
                total_records: 0,
                allow_count: 0,
                deny_count: 0,
                broken_links: 0,
                tampered_hashes: 0,
                head_hash: GENESIS_HASH.to_owned(),
            },
            merkle_head: crate::merkle::MerkleTreeHead {
                schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
                tree_size: 0,
                root_hex: crate::merkle::hash32_to_hex(&root),
                ts_utc,
            },
        };
    }

    let Ok(file) = File::open(&path) else {
        let root = crate::merkle::merkle_root_from_leaves(&[]);
        return GovernanceLedgerSummary {
            chain: GovernanceChainAudit {
                ok: false,
                total_records: 0,
                allow_count: 0,
                deny_count: 0,
                broken_links: 0,
                tampered_hashes: 1,
                head_hash: GENESIS_HASH.to_owned(),
            },
            merkle_head: crate::merkle::MerkleTreeHead {
                schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
                tree_size: 0,
                root_hex: crate::merkle::hash32_to_hex(&root),
                ts_utc,
            },
        };
    };

    let mut reader = BufReader::with_capacity(16 * 1024, file);
    let mut line_buf = global_io_buffer_pool().acquire();
    line_buf.clear();

    let mut total_records = 0usize;
    let mut allow_count = 0usize;
    let mut deny_count = 0usize;
    let mut broken_links = 0usize;
    let mut tampered_hashes = 0usize;
    let mut first_row_prev_hash: Option<String> = None;
    let mut expected_prev: Option<String> = None;
    let mut head_hash = GENESIS_HASH.to_owned();
    let mut merkle_acc = crate::merkle::IncrementalMerkleAcc::new();
    let mut is_first_line = true;

    loop {
        line_buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut line_buf) else {
            tampered_hashes += 1;
            break;
        };
        if n == 0 {
            break;
        }
        let mut slice = line_buf.as_slice();
        if is_first_line {
            is_first_line = false;
            slice = slice.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(slice);
        }
        slice = slice.strip_suffix(b"\n").unwrap_or(slice);
        slice = slice.strip_suffix(b"\r").unwrap_or(slice);
        if slice.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        match maint_core::from_json_bytes::<GovernanceDecisionReceipt>(slice) {
            Ok(row) => {
                if total_records == 0 {
                    first_row_prev_hash = Some(row.prev_hash.clone());
                }
                total_records += 1;
                if row.outcome == strings::OUTCOME_ALLOW {
                    allow_count += 1;
                } else {
                    deny_count += 1;
                }
                if let Some(ref prev) = expected_prev
                    && row.prev_hash != *prev
                {
                    broken_links += 1;
                }
                let recomputed = compute_receipt_hash(&row);
                if row.receipt_hash != recomputed {
                    tampered_hashes += 1;
                }
                merkle_acc.push_leaf_hash(crate::merkle::hash_leaf(row.receipt_hash.as_bytes()));
                expected_prev = Some(row.receipt_hash.clone());
                head_hash = row.receipt_hash;
            }
            Err(_) => {
                tampered_hashes += 1;
            }
        }
    }

    if let Some(first_prev) = first_row_prev_hash
        && total_records < MAX_GOVERNANCE_LEDGER_ROWS
        && first_prev != GENESIS_HASH
    {
        broken_links += 1;
    }

    let root = merkle_acc.root();
    GovernanceLedgerSummary {
        chain: GovernanceChainAudit {
            ok: broken_links == 0 && tampered_hashes == 0,
            total_records,
            allow_count,
            deny_count,
            broken_links,
            tampered_hashes,
            head_hash,
        },
        merkle_head: crate::merkle::MerkleTreeHead {
            schema: maint_primitives::limits::GOV_RECORD_SCHEMA_VERSION,
            tree_size: total_records,
            root_hex: crate::merkle::hash32_to_hex(&root),
            ts_utc,
        },
    }
}

/// Verify every `prevHash` link and SHA-256 `receiptHash` in `<out_dir>/logs/governance-decisions.jsonl`.
#[must_use]
pub fn verify_governance_ledger_chain(out_dir: &Path) -> GovernanceChainAudit {
    audit_governance_ledger_and_merkle(out_dir).chain
}

/// Compute an RFC 6962 [`crate::merkle::MerkleTreeHead`] checkpoint over all receipts in `governance-decisions.jsonl`.
#[must_use]
pub fn compute_governance_merkle_head(out_dir: &Path) -> crate::merkle::MerkleTreeHead {
    audit_governance_ledger_and_merkle(out_dir).merkle_head
}
