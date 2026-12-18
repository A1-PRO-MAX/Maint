//! Plan 9 Strongly-Typed Pipeline Engine (`Plan9TypedPipeline`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, Zero-PTY columnar DOD execution).
//!
//! Replaces UNIX byte-stream text piping (`cmd1 | cmd2`) with schema-checked, acyclic
//! `TypedOpGraph`-verified stages over `IdlResultTableV2`:
//! - `where <col> <op> <val>`: 64-bit row selection mask (zero row copies!)
//! - `sort <col> [asc|desc]`: in-place `[u8; 24]` index permutation (zero row moves!)
//! - `select <col1> ...`: zero-copy column projection mask
//! - `limit <N>`: bounded prefix truncation
//! - `count`: scalar row-count aggregation
//! - `plumb <rule_id>`: Plan 9 attribute-checked `PlumberRouter::dispatch_ref` tee

use os_abi::constants::{DOMAIN_PLUMBER, IDL_MAX_TABLE_COLS, IDL_MAX_TABLE_ROWS, PIPE_MAX_STAGES};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlOpContractV2, IdlResultTableV2};
use os_abi::operation_abi::DataFreshness;

use crate::graph::{TypedGraphEdge, TypedGraphNode, TypedOpGraph};
pub use crate::pipe_ops::{MAX_SELECT_COLS, PipeStageSpec};
use crate::pipe_ops::{ascii_slice, cell_matches, cmp_cells, find_col_ci};
use crate::plumber::{PlumberDispatch, PlumberRouter};

const PIPE_TABLE_SCHEMA_ID: u16 = 1;

/// Bounded zero-heap Plan 9 strongly-typed pipeline (`<= 8` stages).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan9TypedPipeline {
    stages: [PipeStageSpec; PIPE_MAX_STAGES],
    stage_count: u8,
    cancelled: bool,
    revoked: bool,
    cap_slot: u32,
    cap_generation: u32,
}

impl Default for Plan9TypedPipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl Plan9TypedPipeline {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stages: [PipeStageSpec::Empty; PIPE_MAX_STAGES],
            stage_count: 0,
            cancelled: false,
            revoked: false,
            cap_slot: 0,
            cap_generation: 0,
        }
    }

    #[must_use]
    pub const fn from_stage_list(list: &os_abi::pipe_stage_abi::PipeStageList) -> Self {
        Self {
            stages: list.stages,
            stage_count: list.stage_count,
            cancelled: false,
            revoked: false,
            cap_slot: 0,
            cap_generation: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn stage_count(&self) -> usize {
        self.stage_count as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.stage_count == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    pub const fn bind_capability(&mut self, cap_slot: u32, cap_generation: u32) {
        self.cap_slot = cap_slot;
        self.cap_generation = cap_generation;
    }

    pub const fn cancel(&mut self) {
        self.cancelled = true;
    }

    pub const fn on_cap_revoked(&mut self, cap_slot: u32, cap_generation: u32) -> bool {
        if self.cap_slot == cap_slot && self.cap_generation == cap_generation {
            self.cancelled = true;
            self.revoked = true;
            return true;
        }
        false
    }

    pub fn push_stage(&mut self, stage: PipeStageSpec) -> Result<(), KernelErrorCode> {
        if matches!(stage, PipeStageSpec::Empty) {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = usize::from(self.stage_count);
        if idx >= PIPE_MAX_STAGES {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.stages[idx] = stage;
        self.stage_count += 1;
        Ok(())
    }

    /// Guarded execution refusing non-computable (`Unavailable` / `Stale`) sources in math/filter stages.
    pub fn execute_table_with_freshness<const R: usize, const E: usize>(
        &self,
        source: &IdlResultTableV2,
        freshness: DataFreshness,
        plumber: Option<&mut PlumberRouter<R, E>>,
        caller_domain_id: u32,
        policy_epoch: u64,
    ) -> Result<IdlResultTableV2, KernelErrorCode> {
        if !freshness.is_computable() && self.stage_count > 0 {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        self.execute_table(source, plumber, caller_domain_id, policy_epoch)
    }

    /// Compile this pipeline into an acyclic schema-validated [`TypedOpGraph`] before execution.
    pub fn compile_into_graph(
        &self,
        source: &IdlOpContractV2,
        max_targets: u64,
        max_bytes: u64,
    ) -> Result<TypedOpGraph<9, 16>, KernelErrorCode> {
        if self.cancelled {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let mut graph: TypedOpGraph<9, 16> = TypedOpGraph::new();
        graph.add_node(TypedGraphNode {
            node_id: 1,
            domain_id: source.domain_id,
            operation_id: source.operation_id,
            input_schema_id: PIPE_TABLE_SCHEMA_ID,
            output_schema_id: source.return_schema_id.max(PIPE_TABLE_SCHEMA_ID),
            budget_targets: 1,
            budget_bytes: u64::from(source.max_reply_bytes),
            cap_slot: self.cap_slot,
            cap_generation: self.cap_generation,
            cancelled: false,
        })?;
        let mut prev_id = 1u16;
        let mut prev_schema = source.return_schema_id.max(PIPE_TABLE_SCHEMA_ID);
        for (i, st) in self.stages[..usize::from(self.stage_count)]
            .iter()
            .enumerate()
        {
            let Some(kind) = st.op_kind() else {
                return Err(KernelErrorCode::InvalidField);
            };
            let nid = (i + 2) as u16;
            graph.add_node(TypedGraphNode {
                node_id: nid,
                domain_id: DOMAIN_PLUMBER,
                operation_id: 0x0400 + u32::from(kind as u8),
                input_schema_id: prev_schema,
                output_schema_id: PIPE_TABLE_SCHEMA_ID,
                budget_targets: 1,
                budget_bytes: 512,
                cap_slot: self.cap_slot,
                cap_generation: self.cap_generation,
                cancelled: false,
            })?;
            graph.add_edge(TypedGraphEdge {
                from_node: prev_id,
                to_node: nid,
                channel_schema_id: prev_schema,
                max_queue_depth: 16,
            })?;
            prev_id = nid;
            prev_schema = PIPE_TABLE_SCHEMA_ID;
        }
        let mut order = [0u16; 9];
        let _ = graph.validate_and_order(max_targets, max_bytes, &mut order)?;
        Ok(graph)
    }

    /// Fail-closed preflight checking revocation/cancellation state before executing any stage.
    #[inline(always)]
    pub const fn ensure_runnable(&self) -> Result<(), KernelErrorCode> {
        if self.revoked {
            return Err(KernelErrorCode::CapRetired);
        }
        if self.cancelled {
            return Err(KernelErrorCode::InvalidRequest);
        }
        Ok(())
    }

    /// Execute all stages over `input` using DOD 64-bit row selection mask + index permutation.
    #[inline(never)]
    pub fn execute_table<const R: usize, const E: usize>(
        &self,
        input: &IdlResultTableV2,
        mut plumber: Option<&mut PlumberRouter<R, E>>,
        auth_domain: u32,
        sender_badge: u64,
    ) -> Result<IdlResultTableV2, KernelErrorCode> {
        self.ensure_runnable()?;
        let total_rows = usize::from(input.row_count).min(IDL_MAX_TABLE_ROWS);
        let total_cols = usize::from(input.col_count).min(IDL_MAX_TABLE_COLS);
        let mut order = [0u8; IDL_MAX_TABLE_ROWS];
        let mut active_len = total_rows;
        let mut r = 0usize;
        while r < total_rows {
            order[r] = r as u8;
            r += 1;
        }
        let mut col_map = [0u8; IDL_MAX_TABLE_COLS];
        let mut out_cols = total_cols;
        let mut c = 0usize;
        while c < total_cols {
            col_map[c] = c as u8;
            c += 1;
        }
        let mut is_count_agg = false;

        for st in &self.stages[..usize::from(self.stage_count)] {
            if self.cancelled {
                return Err(KernelErrorCode::InvalidRequest);
            }
            match *st {
                PipeStageSpec::Empty => return Err(KernelErrorCode::InvalidField),
                PipeStageSpec::FilterWhere {
                    col,
                    col_len,
                    cmp,
                    val_text,
                    val_len,
                    val_u64,
                } => {
                    let cname = ascii_slice(&col, col_len);
                    let cidx = find_col_ci(input, &col_map[..out_cols], cname)
                        .ok_or(KernelErrorCode::InvalidField)?;
                    let vstr = ascii_slice(&val_text, val_len);
                    let mut sel_mask = 0u64;
                    let mut k = 0usize;
                    while k < active_len {
                        let row_idx = usize::from(order[k]);
                        if cell_matches(&input.rows[row_idx][cidx], cmp, vstr, val_u64) {
                            sel_mask |= 1u64 << k;
                        }
                        k += 1;
                    }
                    let mut write = 0usize;
                    let mut scan = sel_mask;
                    while scan != 0 {
                        let bit_idx = scan.trailing_zeros() as usize;
                        scan &= scan - 1;
                        order[write] = order[bit_idx];
                        write += 1;
                    }
                    active_len = write;
                }
                PipeStageSpec::SortBy {
                    col,
                    col_len,
                    descending,
                } => {
                    let cname = ascii_slice(&col, col_len);
                    let cidx = find_col_ci(input, &col_map[..out_cols], cname)
                        .ok_or(KernelErrorCode::InvalidField)?;
                    // Insertion sort over <= 24 u8 indices (0 row copies, O(N^2) tiny N cache-hot).
                    let mut i = 1usize;
                    while i < active_len {
                        let key = order[i];
                        let mut j = i;
                        while j > 0 {
                            let ord = cmp_cells(
                                &input.rows[usize::from(order[j - 1])][cidx],
                                &input.rows[usize::from(key)][cidx],
                            );
                            let swap = if descending {
                                ord == core::cmp::Ordering::Less
                            } else {
                                ord == core::cmp::Ordering::Greater
                            };
                            if !swap {
                                break;
                            }
                            order[j] = order[j - 1];
                            j -= 1;
                        }
                        order[j] = key;
                        i += 1;
                    }
                }
                PipeStageSpec::ProjectSelect {
                    cols,
                    col_lens,
                    col_count,
                } => {
                    let n = usize::from(col_count).min(MAX_SELECT_COLS);
                    if n == 0 {
                        return Err(KernelErrorCode::InvalidField);
                    }
                    let mut next_map = [0u8; MAX_SELECT_COLS];
                    let mut i = 0usize;
                    while i < n {
                        let cname = ascii_slice(&cols[i], col_lens[i]);
                        let cidx = find_col_ci(input, &col_map[..out_cols], cname)
                            .ok_or(KernelErrorCode::InvalidField)?;
                        next_map[i] = cidx as u8;
                        i += 1;
                    }
                    col_map = next_map;
                    out_cols = n;
                }
                PipeStageSpec::LimitHead { max_rows } => {
                    active_len = active_len.min(usize::from(max_rows));
                }
                PipeStageSpec::CountAgg => {
                    is_count_agg = true;
                }
                PipeStageSpec::PlumbTee {
                    rule_id,
                    event_kind,
                } => {
                    if let Some(router) = plumber.as_deref_mut() {
                        let _ = router.dispatch_ref(
                            rule_id,
                            auth_domain,
                            sender_badge,
                            0,
                            0,
                            active_len as u32,
                            &PlumberDispatch {
                                event_kind,
                                requires_approval: false,
                                destructive: false,
                                hops_so_far: 0,
                            },
                        )?;
                    }
                }
            }
        }

        if is_count_agg {
            let mut out = IdlResultTableV2::new(input.title_str());
            let _ = out.add_column(IdlColumnDescV2::new("COUNT", 10));
            let _ = out.push_row(&[IdlCellV2::U64(active_len as u64)]);
            return Ok(out);
        }

        let mut out = IdlResultTableV2::new(input.title_str());
        for &src_c in &col_map[..out_cols] {
            let _ = out.add_column(input.columns[usize::from(src_c)]);
        }
        let mut row_buf = [IdlCellV2::Empty; IDL_MAX_TABLE_COLS];
        for &src_r in &order[..active_len] {
            for (dst_c, &src_c) in col_map[..out_cols].iter().enumerate() {
                row_buf[dst_c] = input.rows[usize::from(src_r)][usize::from(src_c)];
            }
            let _ = out.push_row(&row_buf[..out_cols]);
        }
        Ok(out)
    }
}
