//! Protocol-version intersection, Maint major-version checks, and discovery-contract drift checks.

use super::types::{Discovery, REQUIRED_MAINT_MAJOR, is_maint_v5};
use serde_json::Value;
use std::fmt;

/// One reason the discovered engine cannot be trusted as the compiled v5.x contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompatibilityIssue {
    ProtocolUnsupported {
        client_versions: Vec<String>,
        server_versions: Vec<String>,
        attempted_version: Option<String>,
        detail: Option<String>,
    },
    DiscoveryUnavailable {
        code: i64,
        detail: String,
    },
    ProtocolRejected {
        code: i64,
        error_code: Option<String>,
        detail: String,
    },
    MajorVersionChange {
        supported_major: String,
        detected_version: String,
    },
    ContractDrift {
        details: Vec<String>,
    },
}

impl fmt::Display for CompatibilityIssue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProtocolUnsupported {
                client_versions,
                server_versions,
                attempted_version,
                detail,
            } => {
                write!(
                    formatter,
                    "MCP protocol upgrade or unsupported protocol: client supports [{}], server offers [{}]",
                    client_versions.join(", "),
                    server_versions.join(", ")
                )?;
                if let Some(attempted) = attempted_version {
                    write!(formatter, "; attempted {attempted}")?;
                }
                if let Some(detail) = detail {
                    write!(formatter, "; {detail}")?;
                }
                Ok(())
            }
            Self::DiscoveryUnavailable { code, detail } => write!(
                formatter,
                "Maint engine does not support server/discover (JSON-RPC {code}): {detail}"
            ),
            Self::ProtocolRejected {
                code,
                error_code,
                detail,
            } => {
                write!(formatter, "MCP discovery rejected (JSON-RPC {code}")?;
                if let Some(error_code) = error_code {
                    write!(formatter, ", {error_code}")?;
                }
                write!(formatter, "): {detail}")
            }
            Self::MajorVersionChange {
                supported_major,
                detected_version,
            } => write!(
                formatter,
                "Maint major version changed: client supports v{supported_major}.x, server reports {detected_version}"
            ),
            Self::ContractDrift { details } => {
                write!(
                    formatter,
                    "Discovery contract drift: {}",
                    details.join("; ")
                )
            }
        }
    }
}

/// Result of comparing one `server/discover` result with the compiled v5.x baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatibilityReport {
    /// Highest client-supported protocol version that the server also lists.
    pub selected_protocol_version: Option<String>,
    pub issues: Vec<CompatibilityIssue>,
}

impl CompatibilityReport {
    /// Classify one discovery result using protocol intersection, Maint major version, and
    /// v5 discovery-shape checks.
    #[must_use]
    pub fn assess(discovery: &Discovery) -> Self {
        Self::assess_with_versions(discovery, &client_protocol_versions())
    }

    /// Classify discovery using an explicit client-supported protocol list.
    ///
    /// This is the injectable variant used by compatibility tests and future protocol
    /// allowlist configuration; [`Self::assess`] uses the compiled default.
    #[must_use]
    pub fn assess_with_versions(discovery: &Discovery, client_versions: &[String]) -> Self {
        let selected_protocol_version =
            select_protocol_version_from(client_versions, &discovery.protocol_versions);
        let mut issues = Vec::new();

        if selected_protocol_version.is_none() {
            issues.push(CompatibilityIssue::ProtocolUnsupported {
                client_versions: client_versions.to_vec(),
                server_versions: discovery.protocol_versions.clone(),
                attempted_version: None,
                detail: None,
            });
        }

        if !is_maint_v5(&discovery.server.version) {
            issues.push(CompatibilityIssue::MajorVersionChange {
                supported_major: REQUIRED_MAINT_MAJOR.to_owned(),
                detected_version: discovery.server.version.clone(),
            });
        }

        let mut drift = Vec::new();
        if !discovery.stateless {
            drift.push("server did not declare `stateless: true`".to_owned());
        }
        if !discovery
            .protocol_versions
            .iter()
            .any(|version| version == &discovery.default_protocol_version)
        {
            drift.push(format!(
                "defaultProtocolVersion `{}` is not listed in protocolVersions",
                discovery.default_protocol_version
            ));
        }
        match discovery.cache_hints.scope.as_deref() {
            Some("public" | "private") => {}
            Some(scope) => drift.push(format!(
                "discovery cacheScope `{scope}` is outside the v5 `public`/`private` contract"
            )),
            None => drift.push("discovery result is missing `_meta.cacheScope`".to_owned()),
        }
        if discovery.cache_hints.legacy_location {
            drift.push(
                "legacy top-level `cache` object present (v4-style discovery shape)".to_owned(),
            );
        }
        if !matches!(discovery.capabilities.get("tools"), Some(Value::Object(_))) {
            drift.push("discovery capabilities are missing the `tools` object".to_owned());
        }
        if !drift.is_empty() {
            issues.push(CompatibilityIssue::ContractDrift { details: drift });
        }

        Self {
            selected_protocol_version,
            issues,
        }
    }

    #[must_use]
    pub fn is_compatible(&self) -> bool {
        self.issues.is_empty()
    }

    /// Construct a report for a malformed discovery result encountered after a successful RPC.
    #[must_use]
    pub fn contract_drift(details: Vec<String>) -> Self {
        Self {
            selected_protocol_version: None,
            issues: vec![CompatibilityIssue::ContractDrift { details }],
        }
    }
}

/// Convert a JSON-RPC error returned by `server/discover` into a structured compatibility report.
///
/// This is the single error-code classification entry used before any UI state is chosen.
#[must_use]
pub fn report_for_discovery_rpc_error(
    attempted_version: &str,
    code: i64,
    error_code: Option<&str>,
    message: &str,
    supported_versions: &[String],
) -> CompatibilityReport {
    report_for_discovery_rpc_error_with_versions(
        attempted_version,
        code,
        error_code,
        message,
        supported_versions,
        &client_protocol_versions(),
    )
}

/// Injectable-version variant of [`report_for_discovery_rpc_error`].
#[must_use]
pub fn report_for_discovery_rpc_error_with_versions(
    attempted_version: &str,
    code: i64,
    error_code: Option<&str>,
    message: &str,
    supported_versions: &[String],
    client_versions: &[String],
) -> CompatibilityReport {
    if code == -32022 {
        return CompatibilityReport {
            selected_protocol_version: select_protocol_version_from(
                client_versions,
                supported_versions,
            ),
            issues: vec![CompatibilityIssue::ProtocolUnsupported {
                client_versions: client_versions.to_vec(),
                server_versions: supported_versions.to_vec(),
                attempted_version: Some(attempted_version.to_owned()),
                detail: Some(message.to_owned()),
            }],
        };
    }
    if code == -32601 {
        return CompatibilityReport {
            selected_protocol_version: None,
            issues: vec![CompatibilityIssue::DiscoveryUnavailable {
                code,
                detail: message.to_owned(),
            }],
        };
    }
    CompatibilityReport {
        selected_protocol_version: None,
        issues: vec![CompatibilityIssue::ProtocolRejected {
            code,
            error_code: error_code.map(ToOwned::to_owned),
            detail: message.to_owned(),
        }],
    }
}

impl fmt::Display for CompatibilityReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.issues.is_empty() {
            return write!(
                formatter,
                "compatible (MCP {}, Maint v{}.x)",
                self.selected_protocol_version
                    .as_deref()
                    .unwrap_or("unknown"),
                REQUIRED_MAINT_MAJOR
            );
        }
        for (index, issue) in self.issues.iter().enumerate() {
            if index > 0 {
                formatter.write_str("; ")?;
            }
            issue.fmt(formatter)?;
        }
        Ok(())
    }
}

/// Pick the highest compiled client-supported protocol version that the server also offers.
#[must_use]
pub fn select_protocol_version(server_versions: &[String]) -> Option<String> {
    select_protocol_version_from(&client_protocol_versions(), server_versions)
}

/// Pick the first client-supported protocol version present on the server.
#[must_use]
pub fn select_protocol_version_from(
    client_versions: &[String],
    server_versions: &[String],
) -> Option<String> {
    client_versions
        .iter()
        .find(|candidate| server_versions.iter().any(|server| server == *candidate))
        .cloned()
}

/// Protocol versions compiled into this client through the `maint-protocol` dependency.
#[must_use]
pub fn client_protocol_versions() -> Vec<String> {
    maint_protocol::SUPPORTED_MCP_VERSIONS
        .iter()
        .map(|version| (*version).to_owned())
        .collect()
}
