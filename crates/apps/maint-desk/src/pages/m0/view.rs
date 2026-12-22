//! Pure view functions for the M0 Maint Desk page.

use crate::app::{EngineState, MaintDesk, Message};
use crate::backend::{CompatibilityReport, Discovery, ToolContract};
use crate::pages::m0::state::{ContractChanges, M0PageState};
use iced::widget::{button, column, container, row, scrollable, text};
use iced::{Element, Fill};

/// Render the M0 page for the current engine state.
pub(crate) fn view(state: &MaintDesk) -> Element<'_, Message> {
    let body: Element<'_, Message> = match &state.engine {
        EngineState::Connecting => {
            let mut content = column![
                text("Maint Desk").size(14),
                text("Starting the Maint engine worker...").size(20),
            ]
            .spacing(8);
            if let Some(last) = last_known_view(state) {
                content = content
                    .push(text("Showing the last cached discovery while refreshing").size(14));
                content = content.push(last);
            }
            content.into()
        }
        EngineState::Failed(error) => {
            let mut content = column![
                text("Maint Desk").size(14),
                text("Maint engine unavailable").size(22),
                text(error.clone()).size(15),
                text(
                    "Install or build Maint v5, place maint.exe next to Maint Desk, \
                     or point MAINT_EXE at it."
                )
                .size(14),
            ]
            .spacing(10);
            if let Some(last) = last_known_view(state) {
                content = content.push(last);
            }
            content.into()
        }
        EngineState::Incompatible { discovery, report } => {
            let heading = match discovery {
                Some(discovery) => format!(
                    "Incompatible Maint engine: {} {}",
                    discovery.server.name, discovery.server.version
                ),
                None => "Incompatible Maint engine".to_owned(),
            };
            let mut content =
                column![text("Maint Desk").size(14), text(heading).size(22),].spacing(8);
            content = content.push(compatibility_block(report.as_ref()));
            if let Some(last) = last_known_view(state) {
                content = content.push(last);
            }
            content.into()
        }
        EngineState::Ready => {
            let mut content = column![text("Maint Desk").size(14)].spacing(8);
            if state.reloading {
                content = content.push(
                    text("Reloading the Maint engine worker to load the updated binary...")
                        .size(18),
                );
            }
            if let Some(snapshot) = &state.snapshot {
                content = content.push(compatibility_block(&snapshot.compatibility));
                if !state.reloading && snapshot.discovery.server_meta.binary_stale == Some(true) {
                    content = content.push(
                        text(
                            "A newer Maint binary is on disk; the worker will reload automatically.",
                        )
                        .size(15),
                    );
                }
                if let Some(changes) = &state.changes
                    && let Some(block) = changes_block(changes)
                {
                    content = content.push(block);
                }
                content = content.push(snapshot_view(
                    &snapshot.discovery,
                    &snapshot.contracts,
                    &state.page,
                ));
            } else if let Some(last) = last_known_view(state) {
                content = content.push(last);
            }
            content.into()
        }
    };

    container(scrollable(body))
        .padding(28)
        .width(Fill)
        .height(Fill)
        .into()
}

fn last_known_view(state: &MaintDesk) -> Option<Element<'_, Message>> {
    if let Some(snapshot) = &state.snapshot {
        let mut content = column![text("Last successful discovery (not live)").size(18)].spacing(6);
        content = content.push(snapshot_view(
            &snapshot.discovery,
            &snapshot.contracts,
            &state.page,
        ));
        Some(content.into())
    } else if let Some(cached) = &state.cached {
        let mut content = column![text("Last cached discovery (not live)").size(18)].spacing(6);
        content = content.push(snapshot_view(&cached.discovery, &cached.tools, &state.page));
        Some(content.into())
    } else {
        None
    }
}

fn compatibility_block(report: &CompatibilityReport) -> Element<'_, Message> {
    let summary = if report.is_compatible() {
        format!(
            "Contract status: Compatible · selected MCP {}",
            report
                .selected_protocol_version
                .as_deref()
                .unwrap_or("unknown")
        )
    } else {
        "Contract status: needs review or upgrade".to_owned()
    };
    let mut content = column![
        text("Compatibility & contract changes").size(20),
        text(summary).size(15),
    ]
    .spacing(4);
    for issue in &report.issues {
        content = content.push(text(issue.to_string()).size(14));
    }
    content.into()
}

fn changes_block(changes: &ContractChanges) -> Option<Element<'_, Message>> {
    let mut lines = Vec::new();
    let discovery = &changes.discovery;
    if let Some(change) = &discovery.server_version_changed {
        lines.push(format!("Maint version: {} -> {}", change.from, change.to));
    }
    if discovery.server_name_changed {
        lines.push("Server name changed".to_owned());
    }
    if discovery.protocol_versions_changed {
        lines.push("Protocol version list changed".to_owned());
    }
    if let Some(change) = &discovery.default_protocol_changed {
        lines.push(format!(
            "Default protocol: {} -> {}",
            change.from, change.to
        ));
    }
    if discovery.capabilities_changed {
        lines.push("Discovery capabilities changed".to_owned());
    }
    if !discovery.extensions_added.is_empty() {
        lines.push(format!(
            "Extensions added: {}",
            discovery.extensions_added.join(", ")
        ));
    }
    if !discovery.extensions_removed.is_empty() {
        lines.push(format!(
            "Extensions removed: {}",
            discovery.extensions_removed.join(", ")
        ));
    }

    let tools = &changes.tools;
    if !tools.added.is_empty() {
        lines.push(format!(
            "Tools added ({}): {}",
            tools.added.len(),
            tools.added.join(", ")
        ));
    }
    if !tools.removed.is_empty() {
        lines.push(format!(
            "Tools removed ({}): {}",
            tools.removed.len(),
            tools.removed.join(", ")
        ));
    }
    for change in &tools.changed {
        let mut kinds = Vec::new();
        if change.description_changed {
            kinds.push("description");
        }
        if change.schema_changed {
            kinds.push("schema/contract");
        }
        lines.push(format!(
            "Tool changed: {} ({})",
            change.name,
            kinds.join(", ")
        ));
    }
    if lines.is_empty() {
        return None;
    }

    let mut content = column![text("Changes since last successful discovery").size(18)].spacing(4);
    for line in lines {
        content = content.push(text(line).size(14));
    }
    Some(content.into())
}

fn snapshot_view<'a>(
    discovery: &'a Discovery,
    tools: &'a [ToolContract],
    page: &M0PageState,
) -> Element<'a, Message> {
    let total = tools.len();
    let window = page.tool_window(total);
    let page_number = page.tool_page(total);
    let page_count = page.tool_page_count(total);
    let mut content = column![
        text(format!(
            "{} {}",
            discovery.server.name, discovery.server.version
        ))
        .size(36),
        text(format!(
            "MCP {} | stateless stdio worker",
            discovery.default_protocol_version
        ))
        .size(15),
        text(format!("Tools ({total})")).size(22),
    ]
    .spacing(8);
    if page_count > 1 {
        content = content.push(page_controls(page_number, page_count));
    }
    for tool in &tools[window] {
        content = content.push(tool_card(tool));
    }
    content.into()
}

fn page_controls<'a>(page: usize, page_count: usize) -> Element<'a, Message> {
    let previous = if page > 0 {
        button("Previous").on_press(Message::ToolPagePrevious)
    } else {
        button("Previous")
    };
    let next = if page + 1 < page_count {
        button("Next").on_press(Message::ToolPageNext)
    } else {
        button("Next")
    };
    row![
        previous,
        text(format!("Page {} / {}", page + 1, page_count)).size(14),
        next
    ]
    .spacing(8)
    .into()
}

fn tool_card(tool: &ToolContract) -> Element<'_, Message> {
    container(
        column![
            text(tool.name.as_str()).size(18),
            text(tool.description.as_str()).size(14),
        ]
        .spacing(4),
    )
    .padding(12)
    .width(Fill)
    .into()
}
