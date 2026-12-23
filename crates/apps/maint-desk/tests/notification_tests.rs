//! Notification parsing tests for the MCP server-to-client message channel.

use maint_desk::backend::EngineNotification;
use serde_json::json;

#[test]
fn parses_tools_list_changed_notification_without_params() {
    let message = json!({
        "jsonrpc": "2.0",
        "method": "notifications/tools/list_changed"
    });
    assert_eq!(
        EngineNotification::from_value(&message),
        Some(EngineNotification::ToolsListChanged)
    );
}

#[test]
fn responses_and_non_notifications_are_not_treated_as_notifications() {
    let response = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "notifications/tools/list_changed"
    });
    assert_eq!(EngineNotification::from_value(&response), None);
    assert_eq!(
        EngineNotification::from_value(&json!({ "jsonrpc": "2.0" })),
        None
    );
    assert_eq!(
        EngineNotification::from_value(&json!({ "jsonrpc": "2.0", "method": 7 })),
        None
    );
}

#[test]
fn other_notification_methods_are_preserved_for_logging() {
    let message = json!({
        "jsonrpc": "2.0",
        "method": "notifications/message",
        "params": { "level": "info", "data": "hello" }
    });
    assert_eq!(
        EngineNotification::from_value(&message),
        Some(EngineNotification::Other(
            "notifications/message".to_owned()
        ))
    );
}
