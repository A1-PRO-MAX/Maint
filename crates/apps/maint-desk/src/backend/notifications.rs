//! Routing-free parsing for MCP server-to-client notifications.

use serde_json::Value;

/// Notifications Maint Desk knows how to route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineNotification {
    ToolsListChanged,
    Other(String),
}

impl EngineNotification {
    /// Parse a JSON-RPC message as a notification (a message with `method` and no `id`).
    #[must_use]
    pub fn from_value(value: &Value) -> Option<Self> {
        if value.get("id").is_some() {
            return None;
        }
        let method = value.get("method")?.as_str()?;
        Some(match method {
            "notifications/tools/list_changed" => Self::ToolsListChanged,
            other => Self::Other(other.to_owned()),
        })
    }
}
