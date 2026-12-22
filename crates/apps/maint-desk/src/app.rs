//! Iced shell that presents the Maint engine version, compatibility status, and tool contracts.

use crate::backend::{
    CompatibilityReport, DeskLogger, DeskSettings, Discovery, EngineEvent, EngineHandle,
    EngineSnapshot, LastOperationCache, SingleInstanceError, SingleInstanceGuard,
    check_interval_from_env, default_last_operation_path, default_settings_path,
    ensure_default_settings_file, load_last_operation,
};
use crate::pages::m0::state::{ContractChanges, M0PageState, UiPreferences};
use crate::pages::m0::view;
use iced::Task;
use iced::futures::channel::mpsc::{UnboundedReceiver, unbounded};
use std::sync::{Arc, Mutex};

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
    let result = iced::application(boot, update, view::view)
        .title("Maint Desk")
        .window_size([980.0, 720.0])
        .theme(|state: &MaintDesk| state.preferences.theme.iced())
        .centered()
        .run();
    if result.is_ok() {
        logger.info("app", "exited");
    } else {
        logger.error("app", "exited with an Iced error");
    }
    result
}

pub(crate) struct MaintDesk {
    pub(crate) engine: EngineState,
    pub(crate) snapshot: Option<Box<EngineSnapshot>>,
    pub(crate) cached: Option<LastOperationCache>,
    pub(crate) changes: Option<ContractChanges>,
    pub(crate) reloading: bool,
    pub(crate) page: M0PageState,
    pub(crate) preferences: UiPreferences,
    _handle: Option<EngineHandle>,
}

pub(crate) enum EngineState {
    Connecting,
    Ready,
    Incompatible {
        discovery: Option<Box<Discovery>>,
        report: Box<CompatibilityReport>,
    },
    Failed(String),
}

type EngineEvents = Arc<Mutex<Option<UnboundedReceiver<EngineEvent>>>>;

#[derive(Clone)]
pub(crate) enum Message {
    EngineEvent(Option<EngineEvent>, EngineEvents),
    ToolPagePrevious,
    ToolPageNext,
}

fn boot() -> (MaintDesk, Task<Message>) {
    let cached = load_last_operation(&default_last_operation_path());
    let preferences = UiPreferences::from_settings(&DeskSettings::load_default());
    let (event_sender, event_receiver) = unbounded();
    let event_receiver = Arc::new(Mutex::new(Some(event_receiver)));
    match EngineHandle::spawn_default(event_sender, check_interval_from_env()) {
        Ok(handle) => (
            MaintDesk {
                engine: EngineState::Connecting,
                snapshot: None,
                cached,
                changes: None,
                reloading: false,
                page: M0PageState::default(),
                preferences,
                _handle: Some(handle),
            },
            listen(Arc::clone(&event_receiver)),
        ),
        Err(error) => (
            MaintDesk {
                engine: EngineState::Failed(error),
                snapshot: None,
                cached,
                changes: None,
                reloading: false,
                page: M0PageState::default(),
                preferences,
                _handle: None,
            },
            Task::none(),
        ),
    }
}

fn listen(handle: EngineEvents) -> Task<Message> {
    Task::perform(
        async move {
            let mut receiver = match handle.lock() {
                Ok(mut guard) => guard.take(),
                Err(_) => None,
            };
            let event = match receiver.as_mut() {
                Some(receiver) => receiver.recv().await.ok(),
                None => None,
            };
            if let Ok(mut guard) = handle.lock() {
                *guard = receiver;
            }
            (event, Arc::clone(&handle))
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
        Message::ToolPagePrevious => {
            let total = state.visible_tool_count();
            let _ = state.page.previous_tools(total);
            Task::none()
        }
        Message::ToolPageNext => {
            let total = state.visible_tool_count();
            let _ = state.page.next_tools(total);
            Task::none()
        }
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
    let tool_count = snapshot.contracts.len();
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
    state.page.clamp_tools(tool_count);
}

impl MaintDesk {
    fn visible_tool_count(&self) -> usize {
        if let Some(snapshot) = &self.snapshot {
            snapshot.contracts.len()
        } else if let Some(cached) = &self.cached {
            cached.tools.len()
        } else {
            0
        }
    }
}
