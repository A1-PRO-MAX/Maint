//! Protocol-facing data types and stateless request framing for Maint Desk.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Highest MCP protocol version supported by the compiled `maint-protocol` dependency.
pub const MCP_PROTOCOL_VERSION: &str = maint_protocol::SUPPORTED_MCP_VERSIONS[0];
/// Client name advertised in every `params._meta.clientInfo`.
pub const MCP_CLIENT_NAME: &str = "maint-desk";
/// Per-request log level advertised in `params._meta.logLevel`.
pub const MCP_LOG_LEVEL: &str = "info";
/// Maint major version required by this desktop shell until the baseline is explicitly updated.
pub const REQUIRED_MAINT_MAJOR: &str = "5";

/// Server identity returned by `server/discover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerInfo {
    pub name: String,
    pub version: String,
}

/// Optional runtime metadata found under `serverInfo._meta` in Maint v5 discoveries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ServerRuntimeMeta {
    #[serde(default)]
    pub binary_stale: Option<bool>,
    #[serde(default)]
    pub running_version: Option<String>,
}

/// Cache hints declared by the discovery result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryCacheHints {
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub ttl_ms: Option<u64>,
    /// True when the legacy top-level `cache` object was present (the v4 discovery shape).
    #[serde(default)]
    pub legacy_location: bool,
}

/// Parsed `server/discover` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Discovery {
    pub server: ServerInfo,
    pub default_protocol_version: String,
    pub protocol_versions: Vec<String>,
    pub stateless: bool,
    pub capabilities: Value,
    pub extensions: Vec<String>,
    #[serde(default)]
    pub server_meta: ServerRuntimeMeta,
    #[serde(default)]
    pub cache_hints: DiscoveryCacheHints,
}

/// Display-friendly summary of one `tools/list` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolSummary {
    pub name: String,
    pub description: String,
}

/// Complete `tools/list` entry retained for contract fingerprinting and change detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolContract {
    pub name: String,
    pub description: String,
    /// Raw tool definition: title, description, input/output schema, annotations, `_meta`, execution.
    pub definition: Value,
}

impl ToolContract {
    /// Parse one `tools/list` entry while retaining its complete contract definition.
    ///
    /// # Errors
    ///
    /// Returns a user-readable message when the entry is not an object with a non-empty name.
    pub fn from_definition(definition: &Value) -> Result<Self, String> {
        let name = definition
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|candidate| !candidate.is_empty())
            .ok_or_else(|| "tools/list entry is missing a non-empty `name`".to_owned())?;
        let description = definition
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default();
        Ok(Self {
            name: name.to_owned(),
            description: description.to_owned(),
            definition: definition.clone(),
        })
    }

    #[must_use]
    pub fn summary(&self) -> ToolSummary {
        ToolSummary {
            name: self.name.clone(),
            description: self.description.clone(),
        }
    }
}

/// Self-describing `params._meta` attached to every request for the given protocol version.
///
/// The protocol is stateless: nothing is negotiated once or cached in a session, so each
/// request declares its protocol version, client identity, capabilities, extensions and log level.
#[must_use]
pub fn request_meta_with_version(protocol_version: &str) -> Map<String, Value> {
    let mut meta = Map::new();
    meta.insert(
        "protocolVersion".to_owned(),
        Value::String(protocol_version.to_owned()),
    );
    meta.insert(
        "clientInfo".to_owned(),
        json!({
            "name": MCP_CLIENT_NAME,
            "version": env!("CARGO_PKG_VERSION"),
        }),
    );
    meta.insert("capabilities".to_owned(), json!({}));
    meta.insert("extensions".to_owned(), json!([]));
    meta.insert(
        "logLevel".to_owned(),
        Value::String(MCP_LOG_LEVEL.to_owned()),
    );
    meta
}

/// Self-describing `params._meta` for the default (highest) client-supported protocol version.
#[must_use]
pub fn request_meta() -> Map<String, Value> {
    request_meta_with_version(MCP_PROTOCOL_VERSION)
}

/// Build one JSON-RPC 2.0 request frame with stateless `params._meta` for a chosen protocol version.
#[must_use]
pub fn request_frame_with_version(
    id: u64,
    method: &str,
    mut params: Map<String, Value>,
    protocol_version: &str,
) -> Value {
    params.insert(
        "_meta".to_owned(),
        Value::Object(request_meta_with_version(protocol_version)),
    );
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": Value::Object(params),
    })
}

/// Build one JSON-RPC 2.0 request frame with stateless `params._meta`.
#[must_use]
pub fn request_frame(id: u64, method: &str, params: Map<String, Value>) -> Value {
    request_frame_with_version(id, method, params, MCP_PROTOCOL_VERSION)
}

impl Discovery {
    /// Parse and strictly validate the `server/discover` result against the v5.x baseline.
    ///
    /// # Errors
    ///
    /// Returns a user-readable message when the result is malformed, does not declare the
    /// strict stateless `2026-07-28` protocol, or reports a Maint version outside v5.x.
    pub fn parse(result: &Value) -> Result<Self, String> {
        let discovery = Self::from_result(result)?;
        discovery.validate_compatible()?;
        Ok(discovery)
    }

    /// Parse the structural fields of a `server/discover` result without compatibility gating.
    ///
    /// This keeps detected protocol and Maint versions available to the compatibility report even
    /// when the engine is newer than this build.
    ///
    /// # Errors
    ///
    /// Returns a user-readable message when required discovery fields are missing or malformed.
    pub fn from_result(result: &Value) -> Result<Self, String> {
        let server = result
            .get("serverInfo")
            .and_then(Value::as_object)
            .ok_or_else(|| "server/discover result is missing `serverInfo`".to_owned())?;
        let name = required_string(server.get("name"), "serverInfo.name")?;
        let version = required_string(server.get("version"), "serverInfo.version")?;
        let default_protocol_version = required_string(
            result.get("defaultProtocolVersion"),
            "defaultProtocolVersion",
        )?;

        let raw_versions = result
            .get("protocolVersions")
            .and_then(Value::as_array)
            .ok_or_else(|| "server/discover result is missing `protocolVersions`".to_owned())?;
        let mut protocol_versions = Vec::with_capacity(raw_versions.len());
        for value in raw_versions {
            let parsed = value
                .as_str()
                .map(str::trim)
                .filter(|candidate| !candidate.is_empty())
                .ok_or_else(|| {
                    "server/discover `protocolVersions` must contain non-empty strings".to_owned()
                })?;
            protocol_versions.push(parsed.to_owned());
        }

        let stateless = result
            .get("stateless")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let capabilities = result
            .get("capabilities")
            .filter(|value| value.is_object())
            .cloned()
            .ok_or_else(|| "server/discover result is missing `capabilities`".to_owned())?;
        let extensions = match result.get("extensions") {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect(),
            Some(Value::Null) | None => Vec::new(),
            Some(_) => {
                return Err("server/discover `extensions` must be an array".to_owned());
            }
        };

        let server_meta = ServerRuntimeMeta {
            binary_stale: server
                .get("_meta")
                .and_then(Value::as_object)
                .and_then(|meta| meta.get("binaryStale"))
                .and_then(Value::as_bool),
            running_version: server
                .get("_meta")
                .and_then(Value::as_object)
                .and_then(|meta| meta.get("runningVersion"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        };

        let mut cache_hints = DiscoveryCacheHints::default();
        if let Some(meta) = result.get("_meta").and_then(Value::as_object) {
            cache_hints.scope = meta
                .get("cacheScope")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            cache_hints.ttl_ms = meta.get("ttlMs").and_then(Value::as_u64);
        }
        if let Some(legacy) = result.get("cache").and_then(Value::as_object) {
            cache_hints.legacy_location = true;
            if cache_hints.scope.is_none() {
                cache_hints.scope = legacy
                    .get("cacheScope")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
            }
            if cache_hints.ttl_ms.is_none() {
                cache_hints.ttl_ms = legacy.get("ttlMs").and_then(Value::as_u64);
            }
        }

        Ok(Self {
            server: ServerInfo { name, version },
            default_protocol_version,
            protocol_versions,
            stateless,
            capabilities,
            extensions,
            server_meta,
            cache_hints,
        })
    }

    /// Re-check a discovery snapshot against the supported v5.x compatibility baseline.
    ///
    /// # Errors
    ///
    /// Returns a user-readable message when the snapshot is not a compatible stateless
    /// `2026-07-28` Maint v5.x discovery result.
    pub fn validate_compatible(&self) -> Result<(), String> {
        maint_protocol::validate_mcp_protocol_version(&self.default_protocol_version)
            .map_err(|(code, message)| format!("{message} (JSON-RPC error {code})"))?;
        if !self
            .protocol_versions
            .contains(&self.default_protocol_version)
        {
            return Err(format!(
                "defaultProtocolVersion `{}` is not listed in protocolVersions",
                self.default_protocol_version
            ));
        }
        if !self.stateless {
            return Err(
                "Maint engine did not declare the stateless MCP contract (`stateless: true`)"
                    .to_owned(),
            );
        }
        if self.server.name.trim().is_empty() {
            return Err("server/discover result is missing `serverInfo.name`".to_owned());
        }
        if !is_maint_v5(&self.server.version) {
            return Err(format!(
                "unsupported Maint version `{}`: Maint Desk requires Maint v5.x",
                self.server.version
            ));
        }
        Ok(())
    }
}

/// Parse one `tools/list` page into complete tool contracts plus an optional next cursor.
///
/// # Errors
///
/// Returns a user-readable message when the page shape does not match the MCP contract.
pub fn parse_tool_contract_page(
    result: &Value,
) -> Result<(Vec<ToolContract>, Option<String>), String> {
    let items = result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| "tools/list result is missing the `tools` array".to_owned())?;

    let mut tools = Vec::with_capacity(items.len());
    for item in items {
        tools.push(ToolContract::from_definition(item)?);
    }

    let next_cursor = match result.get("nextCursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(cursor)) if !cursor.is_empty() => Some(cursor.clone()),
        Some(_) => return Err("tools/list `nextCursor` must be a non-empty string".to_owned()),
    };

    Ok((tools, next_cursor))
}

/// Parse one `tools/list` page into display summaries plus an optional next cursor.
///
/// # Errors
///
/// Returns a user-readable message when the page shape does not match the MCP contract.
pub fn parse_tool_list_page(result: &Value) -> Result<(Vec<ToolSummary>, Option<String>), String> {
    let (contracts, next_cursor) = parse_tool_contract_page(result)?;
    let tools = contracts.iter().map(ToolContract::summary).collect();
    Ok((tools, next_cursor))
}

fn required_string(value: Option<&Value>, field: &str) -> Result<String, String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|candidate| !candidate.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| format!("server/discover result is missing `{field}`"))
}

pub(crate) fn is_maint_v5(version: &str) -> bool {
    let trimmed = version.trim();
    let Some((major, minor_and_patch)) = trimmed.split_once('.') else {
        return false;
    };
    major == REQUIRED_MAINT_MAJOR
        && minor_and_patch
            .chars()
            .next()
            .is_some_and(|candidate| candidate.is_ascii_digit())
}
