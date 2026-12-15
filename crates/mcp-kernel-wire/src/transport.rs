//! Full-duplex `#![no_std]` + `alloc` kernel MCP transport abstraction & pure-memory
//! bounded ring-buffer IPC implementation with deterministic backpressure.

use alloc::collections::VecDeque;

use crate::frame::{KernelWireError, KernelWireFrame};

/// Full-duplex transport port carrying [`KernelWireFrame`] across shared memory, pipes, or stdio.
pub trait KernelMcpTransport {
    fn send_frame(&mut self, frame: KernelWireFrame) -> Result<(), KernelWireError>;
    fn try_recv_frame(&mut self) -> Option<KernelWireFrame>;
    fn inflight_len(&self) -> usize;
    fn capacity(&self) -> usize;
}

/// Pure-memory bidirectional ring buffer simulating a bare-metal OS kernel IPC channel
/// (Client -> Kernel `inbound` queue and Kernel -> Client `outbound` queue) with strict backpressure.
#[derive(Debug, Clone)]
pub struct RingBufferKernelTransport {
    max_depth: usize,
    client_to_kernel: VecDeque<KernelWireFrame>,
    kernel_to_client: VecDeque<KernelWireFrame>,
}

impl RingBufferKernelTransport {
    #[must_use]
    pub fn new(max_depth: usize) -> Self {
        let cap = max_depth.clamp(1, 65_536);
        Self {
            max_depth: cap,
            client_to_kernel: VecDeque::with_capacity(cap.min(64)),
            kernel_to_client: VecDeque::with_capacity(cap.min(64)),
        }
    }

    /// Enqueue a frame from the AI Agent client toward the OS kernel (subject to strict backpressure).
    pub fn client_send(&mut self, frame: KernelWireFrame) -> Result<(), KernelWireError> {
        if self.client_to_kernel.len() >= self.max_depth {
            return Err(KernelWireError::BackpressureFull {
                capacity: self.max_depth,
            });
        }
        self.client_to_kernel.push_back(frame);
        Ok(())
    }

    /// Receive the next frame emitted by the OS kernel to the AI Agent client.
    pub fn client_recv(&mut self) -> Option<KernelWireFrame> {
        self.kernel_to_client.pop_front()
    }

    #[must_use]
    pub fn pending_to_client(&self) -> usize {
        self.kernel_to_client.len()
    }
}

impl KernelMcpTransport for RingBufferKernelTransport {
    fn send_frame(&mut self, frame: KernelWireFrame) -> Result<(), KernelWireError> {
        if self.kernel_to_client.len() >= self.max_depth {
            return Err(KernelWireError::BackpressureFull {
                capacity: self.max_depth,
            });
        }
        self.kernel_to_client.push_back(frame);
        Ok(())
    }

    fn try_recv_frame(&mut self) -> Option<KernelWireFrame> {
        self.client_to_kernel.pop_front()
    }

    fn inflight_len(&self) -> usize {
        self.client_to_kernel.len() + self.kernel_to_client.len()
    }

    fn capacity(&self) -> usize {
        self.max_depth
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_ring_transport_backpressure_never_exceeds_capacity() {
        let cap: usize = kani::any();
        kani::assume((1..=4).contains(&cap));
        let mut ring = RingBufferKernelTransport::new(cap);
        for _ in 0..cap {
            let ok = ring.client_send(KernelWireFrame::Notification {
                method: alloc::string::String::new(),
                params: serde_json::Value::Null,
            });
            assert!(ok.is_ok());
        }
        let overflow = ring.client_send(KernelWireFrame::Notification {
            method: alloc::string::String::new(),
            params: serde_json::Value::Null,
        });
        assert!(matches!(
            overflow,
            Err(KernelWireError::BackpressureFull { .. })
        ));
    }
}
