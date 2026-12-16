//! Kernel state root: strict boot initialization, CSPRNG audit key, trusted endpoint
//! registry, isolated caller/approval event queues, receipt/reply tables, Ring0ClientPort.

use maint_ring0_abi::arch_port::ArchPort;
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::mcp_payload::ElicitationRespondPayloadV2;
use maint_ring0_abi::mcp_reply::CapTransferDescV2;
use maint_ring0_abi::port::Ring0ClientPort;

use crate::cspace::{CapEntry, CapSpace};
use crate::endpoint_ctx::{
    EndpointRegistry, IsolatedEventQueue, RegisteredEndpoint, TrustedEndpointHandle,
};
use crate::governance::approval::{ApprovalEndpointProof, ApprovalQueue, ApprovalRecord};
use crate::governance::gate::{GateRequest, KernelPermitV2};
use crate::governance::ledger::AuditRing;
use crate::governance::receipt::{ReceiptKey, ReceiptTable};
use crate::governance::static_policy::PolicyState;
use crate::ipc::ReplyTable;
use crate::mcp_bus::ManifestTable;
use crate::objects::budget::BudgetContext;
use crate::objects::tcb::TcbObject;

/// Fixed-capacity kernel event queue size for `poll_event` and `poll_approval_event`.
pub const KERNEL_EVENT_SLOTS: usize = 8;
/// Maximum encoded event frame bytes.
pub const KERNEL_EVENT_FRAME_BYTES: usize = crate::endpoint_ctx::KERNEL_EVENT_FRAME_BYTES;

/// Root kernel state holding all TCB tables (no heap allocation, no interior mutability).
#[derive(Debug)]
pub struct KernelState<
    P: ArchPort,
    const CAPS: usize = 64,
    const AUDIT: usize = 32,
    const APPROVALS: usize = 16,
> {
    pub(crate) arch: P,
    pub(crate) tick: u64,
    pub(crate) boot_generation: u64,
    pub(crate) policy: PolicyState,
    pub(crate) approvals: ApprovalQueue<APPROVALS>,
    pub(crate) audit: AuditRing<AUDIT>,
    pub(crate) budget: BudgetContext,
    pub(crate) cspace: CapSpace<CAPS, CAPS>,
    pub(crate) manifests: ManifestTable<'static>,
    pub(crate) next_permit_id: u64,
    pub(crate) approval_endpoint_badge_value: u64,
    pub(crate) approver_handle_value: Option<TrustedEndpointHandle>,
    pub(crate) endpoints: EndpointRegistry<16>,
    pub(crate) caller_events: IsolatedEventQueue<KERNEL_EVENT_SLOTS>,
    pub(crate) approval_events: IsolatedEventQueue<KERNEL_EVENT_SLOTS>,
    pub(crate) receipts: ReceiptTable<32>,
    pub(crate) replies: ReplyTable<16>,
    pub(crate) tcbs: [TcbObject; 8],
}

impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
    KernelState<P, CAPS, AUDIT, APPROVALS>
{
    #[must_use]
    pub const fn tick(&self) -> u64 {
        self.tick
    }

    #[must_use]
    pub const fn boot_generation(&self) -> u64 {
        self.boot_generation
    }

    pub fn advance_tick(&mut self, delta: u64) -> Result<u64, KernelErrorCode> {
        let next = self
            .tick
            .checked_add(delta)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        self.tick = next;
        Ok(next)
    }

    #[must_use]
    pub const fn approval_endpoint_badge(&self) -> u64 {
        self.approval_endpoint_badge_value
    }

    #[must_use]
    pub const fn approver_handle(&self) -> Option<TrustedEndpointHandle> {
        self.approver_handle_value
    }

    #[must_use]
    pub const fn policy(&self) -> &PolicyState {
        &self.policy
    }

    #[must_use]
    pub const fn audit(&self) -> &AuditRing<AUDIT> {
        &self.audit
    }

    #[must_use]
    pub const fn budget(&self) -> &BudgetContext {
        &self.budget
    }

    pub fn budget_mut(&mut self) -> &mut BudgetContext {
        &mut self.budget
    }

    #[must_use]
    pub const fn cspace(&self) -> &CapSpace<CAPS, CAPS> {
        &self.cspace
    }

    pub fn cspace_mut(&mut self) -> &mut CapSpace<CAPS, CAPS> {
        &mut self.cspace
    }

    #[must_use]
    pub const fn receipts(&self) -> &ReceiptTable<32> {
        &self.receipts
    }

    pub fn replies_mut(&mut self) -> &mut ReplyTable<16> {
        &mut self.replies
    }

    #[must_use]
    pub const fn approvals_len(&self) -> usize {
        APPROVALS
    }

    pub fn approval_record(
        &self,
        approver: TrustedEndpointHandle,
        approval_id: u64,
    ) -> Result<&ApprovalRecord, KernelErrorCode> {
        let ep = self.endpoints.authenticate(approver)?;
        if !ep.can_approve() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.approvals
            .find(approval_id)
            .ok_or(KernelErrorCode::ResourceNotFound)
    }

    /// Register a trusted kernel endpoint (Caller / Service / ControlPlane / Approver).
    pub fn register_endpoint(
        &mut self,
        endpoint: RegisteredEndpoint,
    ) -> Result<TrustedEndpointHandle, KernelErrorCode> {
        self.endpoints.register(endpoint)
    }

    /// Revoke an existing endpoint handle (bumps generation so stale handles fail closed).
    pub fn revoke_endpoint(
        &mut self,
        handle: TrustedEndpointHandle,
    ) -> Result<(), KernelErrorCode> {
        self.endpoints.revoke(handle)
    }

    /// Confirm reply delivery for an existing receipt belonging to `caller`.
    pub fn confirm_receipt_delivery(
        &mut self,
        caller: TrustedEndpointHandle,
        key: &ReceiptKey,
    ) -> Result<(), KernelErrorCode> {
        let ep = self.endpoints.authenticate(caller)?;
        if ep.session_badge != key.session_badge || key.boot_generation != self.boot_generation {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        self.receipts.confirm_delivery(key)
    }

    /// Read-only approval binding verification helper for contract tests.
    pub fn approvals_verify_for_test(
        &self,
        approval_id: u64,
        session_badge: u64,
        domain_id: u16,
        args_sha256: [u8; 32],
        uri_sha256: [u8; 32],
    ) -> Result<(), KernelErrorCode> {
        self.approvals.verify_binding(
            approval_id,
            session_badge,
            domain_id,
            u32::from(maint_ring0_abi::constants::RING0_MCP_OP_TOOLS_CALL),
            &args_sha256,
            &uri_sha256,
            self.policy.epoch(),
            self.budget.id,
            self.budget.generation,
            self.tick,
        )
    }

    /// Install a root capability (kernel retype / initial CSpace setup).
    pub fn install_root_cap(&mut self, entry: CapEntry) -> Result<CapEntry, KernelErrorCode> {
        self.cspace.install_root(entry)
    }

    /// Supervisor/ApprovalEndpoint decision entry (D7): requires the dedicated approval
    /// channel badge; proofs cannot be forged from ordinary caller endpoints.
    pub fn approval_respond_via_endpoint(
        &mut self,
        channel_badge: u64,
        is_approval_channel: bool,
        approval_id: u64,
        approve: bool,
    ) -> Result<(), KernelErrorCode> {
        if !is_approval_channel
            || self.approval_endpoint_badge_value == 0
            || channel_badge != self.approval_endpoint_badge_value
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let proof = ApprovalEndpointProof::issue(channel_badge);
        self.approvals
            .respond(&proof, approval_id, approve, self.tick)
    }

    /// Native full-binding approval response using the 184-byte `ElicitationRespondPayloadV2`
    /// authenticated strictly through a registered `Approver` endpoint handle.
    pub fn approval_respond_payload(
        &mut self,
        approver: TrustedEndpointHandle,
        payload: &ElicitationRespondPayloadV2,
    ) -> Result<(), KernelErrorCode> {
        let ep = *self.endpoints.authenticate(approver)?;
        if !ep.can_approve() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let proof = ApprovalEndpointProof::issue(ep.session_badge);
        let profile_sha = self.policy.sha256();
        self.approvals
            .respond_payload(&proof, payload, &profile_sha, self.tick)
    }

    /// Request an approval record (kernel CSPRNG nonce); queues event strictly into the
    /// isolated approval event queue (ordinary `poll_event` can never drain it).
    // ALLOW_REASON: explicit kernel binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn request_approval(
        &mut self,
        ttl_ticks: u64,
        session_badge: u64,
        domain_id: u16,
        manifest_id: u32,
        principal_id_hash: [u8; 32],
        args_sha256: [u8; 32],
        uri_sha256: [u8; 32],
        policy_epoch: u64,
    ) -> Result<u64, KernelErrorCode> {
        let record = self.approvals.request(
            &mut self.arch,
            self.tick,
            ttl_ticks,
            session_badge,
            domain_id,
            manifest_id,
            principal_id_hash,
            args_sha256,
            uri_sha256,
            policy_epoch,
            self.budget.id,
            self.budget.generation,
        )?;
        let mut frame = [0u8; 16];
        frame[0..2].copy_from_slice(&1u16.to_le_bytes());
        frame[2..4].copy_from_slice(&0u16.to_le_bytes());
        frame[4..8].copy_from_slice(&0u32.to_le_bytes());
        frame[8..16].copy_from_slice(&record.approval_id.to_le_bytes());
        self.approval_events.push_bytes(&frame)?;
        Ok(record.approval_id)
    }

    /// Poll the isolated approval event queue (strictly restricted to `Approver` endpoints).
    pub fn poll_approval_event(
        &mut self,
        approver: TrustedEndpointHandle,
        out_frame: &mut [u8],
    ) -> Result<Option<usize>, KernelErrorCode> {
        let ep = self.endpoints.authenticate(approver)?;
        if !ep.can_approve() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        self.approval_events.pop_into(out_frame)
    }

    /// Mint a linear permit via the governance gate (public helper for tests/kernel ops).
    pub fn evaluate_gate(
        &mut self,
        req: &GateRequest<'_>,
    ) -> Result<KernelPermitV2, KernelErrorCode> {
        let now = self.tick;
        crate::governance::gate::evaluate_and_mint(
            &self.policy,
            &mut self.approvals,
            &mut self.budget,
            now,
            &mut self.next_permit_id,
            req,
        )
    }

    /// Record an audit decision; fails closed on sequence or Merkle overflow.
    // ALLOW_REASON: explicit audit binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_audit(
        &mut self,
        domain_id: u16,
        manifest_id: u32,
        decision: u8,
        error_code: KernelErrorCode,
        policy_epoch: u64,
        args_prefix: [u8; 16],
        uri_prefix: [u8; 16],
    ) -> Result<(u64, [u8; 16]), KernelErrorCode> {
        self.audit.append(
            domain_id,
            manifest_id,
            decision,
            error_code as u16,
            policy_epoch,
            args_prefix,
            uri_prefix,
        )
    }

    /// Push a bounded ordinary caller event frame (never mixed with approval events).
    pub fn push_event(
        &mut self,
        kind: u16,
        subject_id: u64,
        detail: u32,
    ) -> Result<(), KernelErrorCode> {
        let mut frame = [0u8; 16];
        frame[0..2].copy_from_slice(&kind.to_le_bytes());
        frame[2..4].copy_from_slice(&0u16.to_le_bytes());
        frame[4..8].copy_from_slice(&detail.to_le_bytes());
        frame[8..16].copy_from_slice(&subject_id.to_le_bytes());
        self.caller_events.push_bytes(&frame)
    }

    /// Access a TCB slot for state-machine advancement (bounded, zero-alloc).
    pub fn tcb_mut(&mut self, id: u32) -> Option<&mut TcbObject> {
        self.tcbs.iter_mut().find(|t| t.id == id)
    }

    /// Install/register a TCB object into a free slot.
    pub fn register_tcb(&mut self, tcb: TcbObject) -> Result<(), KernelErrorCode> {
        tcb.validate()?;
        if self.tcbs.iter().any(|t| t.id == tcb.id) {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(slot) = self.tcbs.iter_mut().find(|t| t.id == 0) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        *slot = tcb;
        Ok(())
    }
}

impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize> Ring0ClientPort
    for KernelState<P, CAPS, AUDIT, APPROVALS>
{
    fn invoke(&mut self, request: &[u8], out_reply: &mut [u8]) -> Result<usize, KernelErrorCode> {
        self.dispatch_mcp(request, out_reply)
    }

    /// Polls ONLY the ordinary caller event queue; approval events are isolated and cannot be
    /// read or drained via `poll_event`.
    fn poll_event(&mut self, out_frame: &mut [u8]) -> Result<Option<usize>, KernelErrorCode> {
        self.caller_events.pop_into(out_frame)
    }
}

const _: () = {
    fn _assert_transfer_desc_size() {
        let _ = core::mem::size_of::<CapTransferDescV2>();
    }
};
