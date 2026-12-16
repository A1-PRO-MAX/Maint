//! IPC endpoints, notifications, one-shot replies, IPC buffers, and fault endpoints.

pub const RING0_IPC_MAX_WORDS: usize = 64;
pub const RING0_IPC_MAX_CAPS: usize = 4;
pub mod buffer;
pub mod endpoint;
pub mod fault;
pub mod notification;
pub mod reply;

pub use buffer::{IpcBuffer, IpcMessageV2};
pub use endpoint::{Endpoint, EndpointQueue};
pub use fault::FaultEndpoint;
pub use notification::Notification;
pub use reply::{ReplyHandle, ReplyObject, ReplyTable};
