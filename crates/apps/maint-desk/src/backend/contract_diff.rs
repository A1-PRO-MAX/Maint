//! Full tool-contract fingerprinting and change classification against the previous snapshot.

use super::types::{Discovery, ToolContract};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Description and/or schema/annotation changes for an existing tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolChange {
    pub name: String,
    pub description_changed: bool,
    pub schema_changed: bool,
}

/// Tool-catalog changes between the previous successful snapshot and the current one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<ToolChange>,
}

impl CatalogDiff {
    /// Compare two full tool lists by name and complete contract definition.
    #[must_use]
    pub fn between(previous: &[ToolContract], current: &[ToolContract]) -> Self {
        let previous_by_name: BTreeMap<&str, &ToolContract> = previous
            .iter()
            .map(|tool| (tool.name.as_str(), tool))
            .collect();
        let current_by_name: BTreeMap<&str, &ToolContract> = current
            .iter()
            .map(|tool| (tool.name.as_str(), tool))
            .collect();

        let mut added = Vec::new();
        let mut changed = Vec::new();
        for (name, current_tool) in &current_by_name {
            match previous_by_name.get(name) {
                None => added.push((*name).to_owned()),
                Some(previous_tool) => {
                    let description_changed = previous_tool.description != current_tool.description;
                    let schema_changed = schema_view(&previous_tool.definition)
                        != schema_view(&current_tool.definition);
                    if description_changed || schema_changed {
                        changed.push(ToolChange {
                            name: (*name).to_owned(),
                            description_changed,
                            schema_changed,
                        });
                    }
                }
            }
        }
        let removed = previous_by_name
            .keys()
            .filter(|name| !current_by_name.contains_key(*name))
            .map(|name| (*name).to_owned())
            .collect();

        Self {
            added,
            removed,
            changed,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// One changed string field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionChange {
    pub from: String,
    pub to: String,
}

/// Discovery-level changes between the previous successful snapshot and the current one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryDiff {
    pub server_name_changed: bool,
    pub server_version_changed: Option<VersionChange>,
    pub protocol_versions_changed: bool,
    pub default_protocol_changed: Option<VersionChange>,
    pub capabilities_changed: bool,
    pub extensions_added: Vec<String>,
    pub extensions_removed: Vec<String>,
}

impl DiscoveryDiff {
    #[must_use]
    pub fn between(previous: &Discovery, current: &Discovery) -> Self {
        let previous_extensions: BTreeSet<&str> =
            previous.extensions.iter().map(String::as_str).collect();
        let current_extensions: BTreeSet<&str> =
            current.extensions.iter().map(String::as_str).collect();

        Self {
            server_name_changed: previous.server.name != current.server.name,
            server_version_changed: changed_string(
                &previous.server.version,
                &current.server.version,
            ),
            protocol_versions_changed: previous.protocol_versions != current.protocol_versions,
            default_protocol_changed: changed_string(
                &previous.default_protocol_version,
                &current.default_protocol_version,
            ),
            capabilities_changed: previous.capabilities != current.capabilities,
            extensions_added: current_extensions
                .difference(&previous_extensions)
                .map(|value| (*value).to_owned())
                .collect(),
            extensions_removed: previous_extensions
                .difference(&current_extensions)
                .map(|value| (*value).to_owned())
                .collect(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.server_name_changed
            && self.server_version_changed.is_none()
            && !self.protocol_versions_changed
            && self.default_protocol_changed.is_none()
            && !self.capabilities_changed
            && self.extensions_added.is_empty()
            && self.extensions_removed.is_empty()
    }
}

/// Compact SHA-256 fingerprint of the v5 protocol contract surface: protocol declarations,
/// capabilities, extensions, discovery cache scope, and complete tool definitions.
///
/// Volatile runtime fields (`serverInfo._meta.binaryStale`, running version, server version,
/// cache TTL) are intentionally excluded so a binary update alone does not look like a schema
/// change.
#[must_use]
pub fn contract_fingerprint(discovery: &Discovery, tools: &[ToolContract]) -> String {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct FingerprintView<'a> {
        protocol_versions: &'a [String],
        default_protocol_version: &'a str,
        stateless: bool,
        capabilities: &'a Value,
        extensions: &'a [String],
        cache_scope: Option<&'a str>,
        tools: &'a [ToolContract],
    }

    let view = FingerprintView {
        protocol_versions: &discovery.protocol_versions,
        default_protocol_version: &discovery.default_protocol_version,
        stateless: discovery.stateless,
        capabilities: &discovery.capabilities,
        extensions: &discovery.extensions,
        cache_scope: discovery.cache_hints.scope.as_deref(),
        tools,
    };
    let Ok(serialized) = serde_json::to_string(&view) else {
        return String::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&serialized) else {
        return String::new();
    };
    let canonical = canonical_json(&value);
    let digest = Sha256::digest(canonical.as_bytes());
    hex_encode(&digest)
}

fn schema_view(definition: &Value) -> Value {
    let mut object = definition.as_object().cloned().unwrap_or_default();
    object.remove("name");
    object.remove("description");
    Value::Object(object)
}

fn changed_string(previous: &str, current: &str) -> Option<VersionChange> {
    (previous != current).then(|| VersionChange {
        from: previous.to_owned(),
        to: current.to_owned(),
    })
}

fn canonical_json(value: &Value) -> String {
    let mut output = String::new();
    write_canonical(value, &mut output);
    output
}

fn write_canonical(value: &Value, output: &mut String) {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(inner) => output.push_str(if *inner { "true" } else { "false" }),
        Value::Number(number) => output.push_str(&number.to_string()),
        Value::String(text) => {
            if let Ok(encoded) = serde_json::to_string(text) {
                output.push_str(&encoded);
            }
        }
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical(item, output);
            }
            output.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            output.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                if let Ok(encoded) = serde_json::to_string(key) {
                    output.push_str(&encoded);
                }
                output.push(':');
                if let Some(item) = map.get(*key) {
                    write_canonical(item, output);
                }
            }
            output.push('}');
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX_DIGITS[usize::from(byte >> 4)] as char);
        output.push(HEX_DIGITS[usize::from(byte & 0x0f)] as char);
    }
    output
}
