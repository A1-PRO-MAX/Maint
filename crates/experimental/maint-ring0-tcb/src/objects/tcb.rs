//! TCB object metadata and strict state machine (no panics, closed transitions).

use maint_ring0_abi::error::KernelErrorCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcbState {
    Inactive,
    Runnable,
    Blocked,
    Finalized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcbObject {
    pub id: u32,
    pub generation: u32,
    pub domain_id: u32,
    pub principal_kind: u8,
    pub priority: u8,
    pub entry_vaddr: u64,
    pub stack_top: u64,
    pub cspace_root_cap: u32,
    pub vspace_id: u32,
    pub budget_ctx_id: u32,
    pub ipc_buffer_cap: u32,
    pub state: TcbState,
}

impl TcbObject {
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.id == 0 || self.generation == 0 || self.domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.vspace_id == 0 || self.cspace_root_cap == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.priority == 0 || self.priority > 31 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }

    pub fn configure(
        &mut self,
        entry_vaddr: u64,
        stack_top: u64,
        cspace_root_cap: u32,
        vspace_id: u32,
        budget_ctx_id: u32,
    ) -> Result<(), KernelErrorCode> {
        if self.state != TcbState::Inactive {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if entry_vaddr == 0 || stack_top == 0 || cspace_root_cap == 0 || vspace_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.entry_vaddr = entry_vaddr;
        self.stack_top = stack_top;
        self.cspace_root_cap = cspace_root_cap;
        self.vspace_id = vspace_id;
        self.budget_ctx_id = budget_ctx_id;
        Ok(())
    }

    pub fn resume(&mut self) -> Result<(), KernelErrorCode> {
        match self.state {
            TcbState::Inactive | TcbState::Blocked => {
                if self.entry_vaddr == 0 {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                self.state = TcbState::Runnable;
                Ok(())
            }
            TcbState::Runnable => Err(KernelErrorCode::InvalidRequest),
            TcbState::Finalized => Err(KernelErrorCode::Suspended),
        }
    }

    pub fn suspend(&mut self) -> Result<(), KernelErrorCode> {
        match self.state {
            TcbState::Runnable | TcbState::Blocked => {
                self.state = TcbState::Blocked;
                Ok(())
            }
            TcbState::Inactive => Err(KernelErrorCode::InvalidRequest),
            TcbState::Finalized => Err(KernelErrorCode::Suspended),
        }
    }

    pub fn finalize(&mut self) {
        self.state = TcbState::Finalized;
        self.entry_vaddr = 0;
        self.stack_top = 0;
    }
}
