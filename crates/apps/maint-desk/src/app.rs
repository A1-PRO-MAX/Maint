//! Iced shell that presents the Maint engine version, compatibility status, and tool contracts.

use crate::backend::{
    CatalogDiff, CompatibilityReport, DeskLogger, Discovery, DiscoveryDiff, EngineEvent,
    EngineHandle, EngineSnapshot, LastOperationCache, SingleInstanceError, SingleInstanceGuard,
    ToolContract, check_interval_from_env, default_last_operation_path, default_settings_path,
    ensure_default_settings_file, load_last_operation,
};
use iced::futures::channel::mpsc::{UnboundedReceiver, unbounded};
use iced::widget::{column, container, scrollable, text};
use iced::{Element, Fill, Task};

/// Start the Maint Desk window.
pub fn run() -> iced::Result {
    let logger = DeskLogger::default_logger();
    if let Err(error) = ensure_default_settings_file(&default_settings_path()) {
        logger.warn(
            "settings",
            &format!("failed to create default settings: {error}"),
        );
    }
    let _guard = match SingleInstanceGuard::acquire_default() {
        Ok(guard) => {
            logger.info("app", "started");
            Some(guard)
        }
        Err(SingleInstanceError::AlreadyRunning) => {
            logger.info(
                "app",
                "another instance is already running; second instance skipped",
            );
            return Ok(());
        }
        Err(error) => {
            logger.warn(
                "single-instance",
                &format!("lock unavailable, continuing without guard: {error}"),
            );
            None
        }
    };
    let result = iced::application(boot, update, view)
        .title("Maint Desk")
        .window_size([980.0, 720.0])
        .centered()
        .run();
    if result.is_ok() {
        logger.info("app", "exited");
    } else {
        logger.error("app", "exited with an Iced error");
    }
    result
}

struct MaintDesk {
    engine: EngineState,
    snapshot: Option<Box<EngineSnapshot>>,
    cached: Option<LastOperationCache>,
    changes: Option<ContractChanges>,
    reloading: bool,
    _handle: Option<EngineHandle>,
}

enum EngineState {
    Connecting,
    Ready,
    Incompatible {
        discovery: Option<Box<Discovery>>,
        report: Box<CompatibilityReport>,
    },
    Failed(String),
}

#[derive(Clone, Default)]
struct ContractChanges {
    tools: CatalogDiff,
    discovery: DiscoveryDiff,
}

impl ContractChanges {
    fn between_snapshots(previous: &EngineSnapshot, current: &EngineSnapshot) -> Self {
        Self {
            tools: CatalogDiff::between(&previous.contracts, &current.contracts),
            discovery: DiscoveryDiff::between(&previous.discovery, &current.discovery),
        }
    }

    fn between_cache(cached: &LastOperationCache, current: &EngineSnapshot) -> Self {
        Self {
            tools: CatalogDiff::between(&cached.tools, &current.contracts),
            discovery: DiscoveryDiff::between(&cached.discovery, &current.discovery),
        }
    }
}

type EngineEvents = UnboundedReceiver<EngineEvent>;

enum Message {
    EngineEvent(Option<EngineEvent>, EngineEvents),
}

fn boot() -> (MaintDesk, Task<Message>) {
    let cached = load_last_operation(&default_last_operation_path());
    let (event_sender, event_receiver) = unbounded();
    match EngineHandle::spawn_default(event_sender, check_interval_from_env()) {
        Ok(handle) => (
            MaintDesk {
                engine: EngineState::Connecting,
                snapshot: None,
                cached,
                changes: None,
                reloading: false,
                _handle: Some(handle),
            },
            listen(event_receiver),
        ),
        Err(error) => (
            MaintDesk {
                engine: EngineState::Failed(error),
                snapshot: None,
                cached,
                changes: None,
                reloading: false,
                _handle: None,
            },
            Task::none(),
        ),
    }
}

fn listen(mut receiver: EngineEvents) -> Task<Message> {
    Task::perform(
        async move {
            let event = receiver.recv().await.ok();
            (event, receiver)
        },
        |(event, receiver)| Message::EngineEvent(event, receiver),
    )
}

fn update(state: &mut MaintDesk, message: Message) -> Task<Message> {
    match message {
        Message::EngineEvent(Some(event), receiver) => {
            apply_engine_event(state, event);
            listen(receiver)
        }
        Message::EngineEvent(None, _receiver) => Task::none(),
    }
}

fn apply_engine_event(state: &mut MaintDesk, event: EngineEvent) {
    match event {
        EngineEvent::Reloading => state.reloading = true,
        EngineEvent::Snapshot(snapshot) => commit_snapshot(state, *snapshot),
        EngineEvent::Incompatible { discovery, report } => {
            state.reloading = false;
            state.engine = EngineState::Incompatible { discovery, report };
        }
        EngineEvent::Failed(error) => {
            state.reloading = false;
            state.engine = EngineState::Failed(error);
        }
    }
}

fn commit_snapshot(state: &mut MaintDesk, snapshot: EngineSnapshot) {
    state.changes = if let Some(previous) = state.snapshot.as_deref() {
        Some(ContractChanges::between_snapshots(previous, &snapshot))
    } else {
        state
            .cached
            .as_ref()
            .map(|cached| ContractChanges::between_cache(cached, &snapshot))
    };
    state.snapshot = Some(Box::new(snapshot));
    state.cached = None;
    state.reloading = false;
    state.engine = EngineState::Ready;
}

fn view(state: &MaintDesk) -> Element<'_, Message> {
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
            content = content.push(compatibility_block(report));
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
                content = content.push(snapshot_view(&snapshot.discovery, &snapshot.contracts));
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
        content = content.push(snapshot_view(&snapshot.discovery, &snapshot.contracts));
        Some(content.into())
    } else if let Some(cached) = &state.cached {
        let mut content = column![text("Last cached discovery (not live)").size(18)].spacing(6);
        content = content.push(snapshot_view(&cached.discovery, &cached.tools));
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

fn snapshot_view<'a>(discovery: &'a Discovery, tools: &'a [ToolContract]) -> Element<'a, Message> {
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
        text(format!("Tools ({})", tools.len())).size(22),
    ]
    .spacing(8);

    for tool in tools {
        content = content.push(tool_card(tool));
    }

    content.into()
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
