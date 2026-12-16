//! Strict MCP session state machine and capability negotiation (no unsupported capability lies).

use maint_ring0_wire_proto::{
    ClientCapabilities, InitializeParams, JsonValue, MCP_SERVER_NAME, ProtoError,
    negotiate_protocol_version, parse_initialize_params,
};

pub const BRIDGE_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Uninitialized,
    Initializing,
    Ready,
    ShuttingDown,
}

/// MCP session lifecycle and negotiated capabilities.
#[derive(Debug, Clone)]
pub struct McpSession {
    state: SessionState,
    protocol_version: Option<String>,
    client_capabilities: Option<ClientCapabilities>,
    client_info: Option<(String, String)>,
    approval_channel_connected: bool,
    elicitation_advertised: bool,
    log_level: &'static str,
}

impl Default for McpSession {
    fn default() -> Self {
        Self::new()
    }
}

impl McpSession {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: SessionState::Uninitialized,
            protocol_version: None,
            client_capabilities: None,
            client_info: None,
            approval_channel_connected: false,
            elicitation_advertised: false,
            log_level: "info",
        }
    }

    #[must_use]
    pub const fn state(&self) -> SessionState {
        self.state
    }

    #[must_use]
    pub fn protocol_version(&self) -> Option<&str> {
        self.protocol_version.as_deref()
    }

    #[must_use]
    pub fn client_capabilities(&self) -> Option<&ClientCapabilities> {
        self.client_capabilities.as_ref()
    }

    #[must_use]
    pub const fn elicitation_advertised(&self) -> bool {
        self.elicitation_advertised
    }

    #[must_use]
    pub const fn log_level(&self) -> &'static str {
        self.log_level
    }

    pub fn set_log_level(&mut self, level: &'static str) {
        self.log_level = level;
    }

    #[must_use]
    pub const fn approval_channel_connected(&self) -> bool {
        self.approval_channel_connected
    }

    /// Handle `initialize`: only valid once from `Uninitialized`; negotiates protocol and
    /// advertises `elicitation` ONLY when a real approval channel is connected AND the
    /// client declared elicitation support.
    pub fn handle_initialize(
        &mut self,
        params: Option<&JsonValue>,
        approval_channel_connected: bool,
    ) -> Result<JsonValue, ProtoError> {
        if self.state != SessionState::Uninitialized {
            return Err(ProtoError::InvalidJsonRpc(
                "already initialized or shutting down",
            ));
        }
        let parsed: InitializeParams = parse_initialize_params(params)?;
        let negotiated = negotiate_protocol_version(&parsed.protocol_version)?;
        let advertise_elicitation = approval_channel_connected && parsed.capabilities.elicitation;
        self.state = SessionState::Initializing;
        self.protocol_version = Some(negotiated.to_owned());
        self.approval_channel_connected = approval_channel_connected;
        self.elicitation_advertised = advertise_elicitation;
        self.client_info = Some((parsed.client_name, parsed.client_version));
        self.client_capabilities = Some(parsed.capabilities);

        let mut caps_entries: Vec<(&str, JsonValue)> = vec![
            ("tools", JsonValue::object(Vec::new())),
            ("resources", JsonValue::object(Vec::new())),
            ("logging", JsonValue::object(Vec::new())),
        ];
        if advertise_elicitation {
            caps_entries.push(("elicitation", JsonValue::object(Vec::new())));
        }
        Ok(JsonValue::object(vec![
            ("protocolVersion", JsonValue::string(negotiated)),
            (
                "capabilities",
                JsonValue::Object(
                    caps_entries
                        .into_iter()
                        .map(|(k, v)| (k.to_owned(), v))
                        .collect(),
                ),
            ),
            (
                "serverInfo",
                JsonValue::object(vec![
                    ("name", JsonValue::string(MCP_SERVER_NAME)),
                    ("version", JsonValue::string(BRIDGE_VERSION)),
                ]),
            ),
        ]))
    }

    /// Handle `notifications/initialized`: completes handshake.
    pub fn handle_initialized(&mut self) -> Result<(), ProtoError> {
        if self.state == SessionState::Initializing {
            self.state = SessionState::Ready;
            Ok(())
        } else if self.state == SessionState::Ready {
            Ok(())
        } else {
            Err(ProtoError::NotInitialized)
        }
    }

    pub fn require_ready(&self) -> Result<(), ProtoError> {
        if self.state == SessionState::Ready {
            Ok(())
        } else {
            Err(ProtoError::NotInitialized)
        }
    }

    pub fn require_pingable(&self) -> Result<(), ProtoError> {
        if self.state == SessionState::Uninitialized || self.state == SessionState::ShuttingDown {
            Err(ProtoError::NotInitialized)
        } else {
            Ok(())
        }
    }

    pub fn shutdown(&mut self) {
        self.state = SessionState::ShuttingDown;
    }

    /// Refresh whether the approval channel is actually connected before advertising elicitation.
    pub fn sync_approval_connection(&mut self, connected: bool) {
        self.approval_channel_connected = connected;
        let client_supports = self
            .client_capabilities
            .as_ref()
            .map(|c| c.elicitation)
            .unwrap_or(false);
        self.elicitation_advertised = connected && client_supports;
    }
}
