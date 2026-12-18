//! Bounded Ring 1 strongly-typed dependency resolver (`DependencyGraph<32, 64>`, max depth 8).
//!
//! Independent of wire nesting depth (`IDL_MAX_DEPTH = 4`). Deduplicates nodes by
//! `(ResourceKind, resource_id, generation, requirement_tag)`, verifies acyclicity and depth
//! bounds via Kahn topological sort (never truncates on overflow), and emits visibility-scoped
//! blocking paths so both humans and agents receive identical structured diagnostics.

use os_abi::constants::{DEP_GRAPH_MAX_DEPTH, DEP_GRAPH_MAX_EDGES, DEP_GRAPH_MAX_NODES};
use os_abi::error::KernelErrorCode;
use os_abi::idl::copy_fixed_ascii;
use os_abi::operation_abi::{DependencyNodeState, ResourceKind};

/// One deduplicated dependency node in a bounded resolution graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepNode {
    pub kind: ResourceKind,
    pub resource_id: u64,
    pub generation: u32,
    pub requirement_tag: u16,
    pub min_provider_version: u16,
    pub state: DependencyNodeState,
    pub optional: bool,
    pub caller_visible: bool,
    pub label: [u8; 32],
    pub label_len: u8,
}

impl DepNode {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            kind: ResourceKind::Unknown,
            resource_id: 0,
            generation: 0,
            requirement_tag: 0,
            min_provider_version: 1,
            state: DependencyNodeState::Unknown,
            optional: false,
            caller_visible: true,
            label: [0; 32],
            label_len: 0,
        }
    }

    #[must_use]
    pub fn new(
        kind: ResourceKind,
        resource_id: u64,
        generation: u32,
        requirement_tag: u16,
        state: DependencyNodeState,
        optional: bool,
        label: &str,
    ) -> Self {
        let (label_buf, label_len) = copy_fixed_ascii::<32>(label);
        Self {
            kind,
            resource_id,
            generation,
            requirement_tag,
            min_provider_version: 1,
            state,
            optional,
            caller_visible: true,
            label: label_buf,
            label_len,
        }
    }

    #[must_use]
    pub fn label_str(&self) -> &str {
        let end = usize::from(self.label_len).min(self.label.len());
        core::str::from_utf8(&self.label[..end]).unwrap_or("")
    }
}

/// Directed dependency edge (`dependent_idx` requires `dependency_idx`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DepEdge {
    pub from_idx: u8,
    pub to_idx: u8,
    pub required_interface_ver: u16,
    pub mandatory: bool,
}

/// Structured blocker entry emitted during resolution (redacted if `!caller_visible`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepBlocker {
    pub node_idx: u8,
    pub kind: ResourceKind,
    pub state: DependencyNodeState,
    pub visible: bool,
    pub label: [u8; 32],
    pub label_len: u8,
}

impl DepBlocker {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            node_idx: 0,
            kind: ResourceKind::Unknown,
            state: DependencyNodeState::Unknown,
            visible: false,
            label: [0; 32],
            label_len: 0,
        }
    }

    #[must_use]
    pub fn label_str(&self) -> &str {
        let end = usize::from(self.label_len).min(self.label.len());
        core::str::from_utf8(&self.label[..end]).unwrap_or("")
    }
}

/// Outcome of validating & topologically resolving a [`DependencyGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DependencyResolutionReport<const NODES: usize = DEP_GRAPH_MAX_NODES> {
    pub runnable: bool,
    pub max_depth_observed: u8,
    pub topo_len: usize,
    pub topo_order: [u8; NODES],
    pub blocker_count: usize,
    pub blockers: [DepBlocker; NODES],
    pub optional_degraded_count: usize,
}

/// Zero-heap bounded dependency DAG (`32` nodes, `64` edges, depth `<= 8`).
#[derive(Debug, Clone)]
pub struct DependencyGraph<
    const NODES: usize = DEP_GRAPH_MAX_NODES,
    const EDGES: usize = DEP_GRAPH_MAX_EDGES,
> {
    nodes: [DepNode; NODES],
    node_count: usize,
    edges: [DepEdge; EDGES],
    edge_count: usize,
}

impl<const NODES: usize, const EDGES: usize> Default for DependencyGraph<NODES, EDGES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const NODES: usize, const EDGES: usize> DependencyGraph<NODES, EDGES> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(NODES > 0 && NODES <= 32);
        assert!(EDGES > 0 && EDGES <= 64);
        Self {
            nodes: [const { DepNode::empty() }; NODES],
            node_count: 0,
            edges: [const {
                DepEdge {
                    from_idx: 0,
                    to_idx: 0,
                    required_interface_ver: 0,
                    mandatory: false,
                }
            }; EDGES],
            edge_count: 0,
        }
    }

    #[must_use]
    pub const fn node_count(&self) -> usize {
        self.node_count
    }

    #[must_use]
    pub const fn edge_count(&self) -> usize {
        self.edge_count
    }

    /// Add or deduplicate a node by `(kind, resource_id, generation, requirement_tag)`.
    /// Rejects overflow without truncation.
    pub fn add_or_dedup_node(&mut self, node: DepNode) -> Result<u8, KernelErrorCode> {
        if node.kind == ResourceKind::Unknown || node.resource_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        for (i, ex) in self.nodes.iter().enumerate().take(self.node_count) {
            if ex.kind == node.kind
                && ex.resource_id == node.resource_id
                && ex.generation == node.generation
                && ex.requirement_tag == node.requirement_tag
            {
                return Ok(i as u8);
            }
        }
        if self.node_count >= NODES {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = self.node_count;
        self.nodes[idx] = node;
        self.node_count += 1;
        Ok(idx as u8)
    }

    /// Add a directed dependency edge `from_idx -> to_idx` (fails closed on overflow or self-loop).
    pub fn add_edge(
        &mut self,
        from_idx: u8,
        to_idx: u8,
        required_interface_ver: u16,
        mandatory: bool,
    ) -> Result<(), KernelErrorCode> {
        if usize::from(from_idx) >= self.node_count
            || usize::from(to_idx) >= self.node_count
            || from_idx == to_idx
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.edge_count >= EDGES {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.edges[self.edge_count] = DepEdge {
            from_idx,
            to_idx,
            required_interface_ver,
            mandatory,
        };
        self.edge_count += 1;
        Ok(())
    }

    /// Resolve acyclicity, enforce `DEP_GRAPH_MAX_DEPTH = 8`, compute deterministic topological order,
    /// and report all visible blocking dependencies (optional blocked nodes degrade explicitly).
    pub fn resolve(&self) -> Result<DependencyResolutionReport<NODES>, KernelErrorCode> {
        if self.node_count == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut indegree = [0u16; NODES];
        for e in &self.edges[..self.edge_count] {
            let to = usize::from(e.to_idx);
            indegree[to] = indegree[to]
                .checked_add(1)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
        }

        let mut queue = [0u8; NODES];
        let mut depth = [1u8; NODES];
        let mut q_head = 0usize;
        let mut q_tail = 0usize;
        for (i, &deg) in indegree.iter().enumerate().take(self.node_count) {
            if deg == 0 {
                queue[q_tail] = i as u8;
                q_tail += 1;
            }
        }

        let mut topo_order = [0u8; NODES];
        let mut emitted = 0usize;
        let mut max_depth = 1u8;
        while q_head < q_tail {
            let cur = queue[q_head];
            q_head += 1;
            topo_order[emitted] = cur;
            emitted += 1;
            let cur_d = depth[usize::from(cur)];
            if cur_d > max_depth {
                max_depth = cur_d;
            }
            if cur_d > DEP_GRAPH_MAX_DEPTH {
                return Err(KernelErrorCode::Overrun);
            }
            for e in &self.edges[..self.edge_count] {
                if e.from_idx == cur {
                    let to = usize::from(e.to_idx);
                    let cand_d = cur_d.saturating_add(1);
                    if cand_d > depth[to] {
                        depth[to] = cand_d;
                    }
                    if depth[to] > DEP_GRAPH_MAX_DEPTH {
                        return Err(KernelErrorCode::Overrun);
                    }
                    indegree[to] = indegree[to].saturating_sub(1);
                    if indegree[to] == 0 {
                        queue[q_tail] = e.to_idx;
                        q_tail += 1;
                    }
                }
            }
        }
        if emitted != self.node_count {
            return Err(KernelErrorCode::InvalidRequest);
        }

        let mut blockers = [const { DepBlocker::empty() }; NODES];
        let mut blocker_count = 0usize;
        let mut optional_degraded_count = 0usize;
        for &idx_u8 in topo_order.iter().take(emitted) {
            let n = &self.nodes[usize::from(idx_u8)];
            if n.state.is_blocking() {
                if n.optional {
                    optional_degraded_count += 1;
                } else {
                    let mut b = DepBlocker {
                        node_idx: idx_u8,
                        kind: if n.caller_visible {
                            n.kind
                        } else {
                            ResourceKind::Unknown
                        },
                        state: if n.caller_visible {
                            n.state
                        } else {
                            DependencyNodeState::Denied
                        },
                        visible: n.caller_visible,
                        label: [0; 32],
                        label_len: 0,
                    };
                    if n.caller_visible {
                        b.label = n.label;
                        b.label_len = n.label_len;
                    } else {
                        let (hbuf, hlen) = copy_fixed_ascii::<32>("<hidden-dependency>");
                        b.label = hbuf;
                        b.label_len = hlen;
                    }
                    blockers[blocker_count] = b;
                    blocker_count += 1;
                }
            }
        }

        Ok(DependencyResolutionReport {
            runnable: blocker_count == 0,
            max_depth_observed: max_depth,
            topo_len: emitted,
            topo_order,
            blocker_count,
            blockers,
            optional_degraded_count,
        })
    }
}

/// Build the canonical `workspace.activate` dependency graph (`build-only` vs `vm-debug`),
/// independently exposing `Missing(qemu)` and `ApprovalRequired(virt)` blocking nodes.
pub fn build_workspace_activate_graph(
    vm_debug_profile: bool,
    has_qemu: bool,
    has_virt_approval: bool,
) -> Result<DependencyGraph<16, 24>, KernelErrorCode> {
    let mut g: DependencyGraph<16, 24> = DependencyGraph::new();
    let root = g.add_or_dedup_node(DepNode::new(
        ResourceKind::Workspace,
        1,
        1,
        1,
        DependencyNodeState::Ready,
        false,
        "workspace:kernel-dev",
    ))?;
    let rust = g.add_or_dedup_node(DepNode::new(
        ResourceKind::Service,
        10,
        1,
        1,
        DependencyNodeState::Ready,
        false,
        "toolchain:rust-1.89",
    ))?;
    let target = g.add_or_dedup_node(DepNode::new(
        ResourceKind::Service,
        11,
        1,
        1,
        DependencyNodeState::Ready,
        false,
        "target:x86_64-unknown-none",
    ))?;
    let vol = g.add_or_dedup_node(DepNode::new(
        ResourceKind::Volume,
        20,
        1,
        1,
        DependencyNodeState::Ready,
        false,
        "volume:workspace-src",
    ))?;
    g.add_edge(root, rust, 1, true)?;
    g.add_edge(root, target, 1, true)?;
    g.add_edge(root, vol, 1, true)?;

    if vm_debug_profile {
        let qemu_state = if has_qemu {
            DependencyNodeState::Ready
        } else {
            DependencyNodeState::Missing
        };
        let virt_state = if has_virt_approval {
            DependencyNodeState::Ready
        } else {
            DependencyNodeState::ApprovalRequired
        };
        let qemu = g.add_or_dedup_node(DepNode::new(
            ResourceKind::Service,
            30,
            1,
            2,
            qemu_state,
            false,
            "tool:qemu-system-x86_64",
        ))?;
        let virt = g.add_or_dedup_node(DepNode::new(
            ResourceKind::Service,
            31,
            1,
            3,
            virt_state,
            false,
            "cap:hw-virtualization",
        ))?;
        g.add_edge(root, qemu, 1, true)?;
        g.add_edge(root, virt, 1, true)?;
    }
    Ok(g)
}
