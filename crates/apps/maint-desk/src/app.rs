//! Iced shell that presents Maint setup, read-only dashboard/reports, and tool contracts.

use crate::backend::{
    AuditSummary, CliContext, CliOutput, CompatibilityReport, DebugCommand, DeskLogger,
    DeskSettings, Discovery, EngineEvent, EngineHandle, EngineSnapshot, HardwareMetric,
    LastOperationCache, OnboardingProbe, ReadCompletion, ReadOperation, SingleInstanceError,
    SingleInstanceGuard, TelemetryKind, WorkerConfig, check_interval_from_env,
    default_last_operation_path, default_settings_path, ensure_default_settings_file,
    load_last_operation,
};
use crate::pages::dashboard::monitor::{HardwareMonitorState, SAMPLE_INTERVAL};
use crate::pages::dashboard::state::DashboardState;
use crate::pages::debug::state::DebugState;
use crate::pages::m0::state::{
    ContractChanges, M0PageState, PageId, UiLanguage, UiPreferences, UiTheme,
};
use crate::pages::onboarding::state::{OnboardingState, OnboardingStatus};
use crate::pages::refresh::auto_refresh_due;
use crate::pages::reports::state::ReportsState;
use crate::pages::settings::state::SettingsState;
use crate::pages::shell;
use iced::futures::channel::mpsc::{UnboundedReceiver, unbounded};
use iced::{Subscription, Task};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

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
    let result = iced::application(boot, update, shell::view)
        .title("Maint Desk")
        .window(iced::window::Settings {
            size: iced::Size::new(1180.0, 760.0),
            decorations: false,
            ..iced::window::Settings::default()
        })
        .font(include_bytes!("../assets/fonts/NotoSansSC-UI-Subset.ttf").as_slice())
        .default_font(iced::Font::with_name("Noto Sans SC"))
        .theme(|state: &MaintDesk| state.preferences.theme.iced())
        .subscription(MaintDesk::subscription)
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
    pub(crate) onboarding: OnboardingState,
    pub(crate) dashboard: DashboardState,
    pub(crate) reports: ReportsState,
    pub(crate) settings: SettingsState,
    pub(crate) debug: DebugState,
    pub(crate) hardware: HardwareMonitorState,
    window_minimized: bool,
    pub(crate) window_maximized: bool,
    window_id: Option<iced::window::Id>,
    raw_window_id: Option<u64>,
    handle: Option<EngineHandle>,
    next_read_request_id: u64,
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
    Navigate(PageId),
    RefreshDashboard,
    RefreshReport,
    SelectReport(TelemetryKind),
    SelectTheme(UiTheme),
    SelectLanguage(UiLanguage),
    SettingsEnginePathChanged(String),
    SettingsHomeChanged(String),
    SettingsOutDirChanged(String),
    SaveSettingsPaths,
    ReloadWorker,
    WindowStateCheck(iced::window::Id),
    WindowMinimized(Option<bool>),
    WindowMaximized(bool),
    WindowId(Option<iced::window::Id>),
    RawWindowId(u64),
    DragWindow,
    MinimizeWindow,
    ToggleMaximizeWindow,
    CloseWindow,
    HardwareTick(u64),
    SelectHardware(HardwareMetric),
    RunDebugCommand(DebugCommand),
    DebugCommandFinished(DebugCommand, Result<CliOutput, String>),
    OnboardingProbe,
    OnboardingInitialize,
    OnboardingHomeChanged(String),
    OnboardingOutChanged(String),
    OnboardingProbeFinished(Result<Box<OnboardingProbe>, String>),
    OnboardingInitFinished(Result<CliOutput, String>),
}

fn boot() -> (MaintDesk, Task<Message>) {
    let cached = load_last_operation(&default_last_operation_path());
    let settings = DeskSettings::load_default();
    let preferences = UiPreferences::from_settings(&settings);
    let onboarding = OnboardingState::from_settings(&settings);
    let settings_page = SettingsState::from_settings(&settings);
    let (event_sender, event_receiver) = unbounded();
    let event_receiver = Arc::new(Mutex::new(Some(event_receiver)));
    let mut state = MaintDesk {
        engine: EngineState::Connecting,
        snapshot: None,
        cached,
        changes: None,
        reloading: false,
        page: M0PageState::default(),
        preferences,
        onboarding,
        dashboard: DashboardState::default(),
        reports: ReportsState::default(),
        settings: settings_page,
        debug: DebugState::default(),
        hardware: HardwareMonitorState::default(),
        window_minimized: false,
        window_maximized: false,
        window_id: None,
        raw_window_id: None,
        handle: None,
        next_read_request_id: 0,
    };
    let engine_task = match EngineHandle::spawn_default(event_sender, check_interval_from_env()) {
        Ok(handle) => {
            state.handle = Some(handle);
            listen(Arc::clone(&event_receiver))
        }
        Err(error) => {
            state.engine = EngineState::Failed(error);
            Task::none()
        }
    };
    let hardware_task = state.sync_hardware_monitoring();
    (
        state,
        Task::batch([
            engine_task,
            probe_onboarding(),
            hardware_task,
            iced::window::latest().map(Message::WindowId),
        ]),
    )
}

fn listener(handle: EngineEvents) -> Task<Message> {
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

fn listen(handle: EngineEvents) -> Task<Message> {
    listener(handle)
}

fn probe_onboarding() -> Task<Message> {
    Task::perform(
        async {
            WorkerConfig::discover()
                .map_err(|error| error.to_string())
                .and_then(|config| {
                    CliContext::from_worker_config(&config)
                        .probe()
                        .map(Box::new)
                })
        },
        Message::OnboardingProbeFinished,
    )
}

fn initialize_maint() -> Task<Message> {
    Task::perform(
        async {
            WorkerConfig::discover()
                .map_err(|error| error.to_string())
                .and_then(|config| CliContext::from_worker_config(&config).initialize())
        },
        Message::OnboardingInitFinished,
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
        Message::Navigate(page) => {
            state.navigate(page);
            state.sync_hardware_monitoring()
        }
        Message::RefreshDashboard => {
            state.start_dashboard_refresh(true);
            Task::none()
        }
        Message::RefreshReport => {
            let kind = state.reports.selected;
            state.start_report_refresh(kind, true);
            Task::none()
        }
        Message::SelectReport(kind) => {
            state.reports.selected = kind;
            state.maybe_auto_refresh_visible();
            Task::none()
        }
        Message::SelectHardware(metric) => {
            state.hardware.selected = metric;
            Task::none()
        }
        Message::RunDebugCommand(command) => state.run_debug_command(command),
        Message::DebugCommandFinished(command, result) => {
            state.debug.finish(command, result);
            Task::none()
        }
        Message::WindowStateCheck(window_id) => {
            state.apply_window_corners();
            Task::batch([
                iced::window::is_minimized(window_id).map(Message::WindowMinimized),
                iced::window::is_maximized(window_id).map(Message::WindowMaximized),
            ])
        }
        Message::WindowMinimized(minimized) => {
            if let Some(minimized) = minimized {
                state.window_minimized = minimized;
            }
            state.sync_hardware_monitoring()
        }
        Message::WindowMaximized(maximized) => {
            state.window_maximized = maximized;
            state.apply_window_corners();
            Task::none()
        }
        Message::WindowId(Some(window_id)) => {
            state.window_id = Some(window_id);
            iced::window::raw_id::<Message>(window_id).map(Message::RawWindowId)
        }
        Message::WindowId(None) => Task::none(),
        Message::RawWindowId(raw_window_id) => {
            state.raw_window_id = Some(raw_window_id);
            state.apply_window_corners();
            Task::none()
        }
        Message::DragWindow => state.window_id.map_or_else(Task::none, iced::window::drag),
        Message::MinimizeWindow => {
            let Some(window_id) = state.window_id else {
                return Task::none();
            };
            state.window_minimized = true;
            let _ = state.sync_hardware_monitoring();
            iced::window::minimize(window_id, true)
        }
        Message::ToggleMaximizeWindow => state.window_id.map_or_else(Task::none, |window_id| {
            iced::window::toggle_maximize(window_id)
        }),
        Message::CloseWindow => state.window_id.map_or_else(Task::none, iced::window::close),
        Message::HardwareTick(generation) => state.handle_hardware_tick(generation),
        Message::SelectTheme(theme) => {
            state.select_theme(theme);
            Task::none()
        }
        Message::SelectLanguage(language) => {
            state.select_language(language);
            Task::none()
        }
        Message::SettingsEnginePathChanged(value) => {
            state.settings.engine_path_input = value;
            Task::none()
        }
        Message::SettingsHomeChanged(value) => {
            state.settings.home_input = value;
            Task::none()
        }
        Message::SettingsOutDirChanged(value) => {
            state.settings.out_dir_input = value;
            Task::none()
        }
        Message::SaveSettingsPaths => {
            state.save_settings_paths();
            Task::none()
        }
        Message::ReloadWorker => {
            state.reload_worker();
            Task::none()
        }
        Message::OnboardingProbe => {
            if state.onboarding.busy {
                return Task::none();
            }
            state.onboarding.init_message = None;
            state.onboarding.mark_checking();
            if let Err(error) = save_onboarding_paths(state) {
                state.onboarding.busy = false;
                state.onboarding.status = OnboardingStatus::Error(error);
                return Task::none();
            }
            probe_onboarding()
        }
        Message::OnboardingInitialize => {
            if state.onboarding.busy {
                return Task::none();
            }
            state.onboarding.busy = true;
            state.onboarding.init_message = None;
            if let Err(error) = save_onboarding_paths(state) {
                state.onboarding.busy = false;
                state.onboarding.status = OnboardingStatus::Error(error);
                return Task::none();
            }
            initialize_maint()
        }
        Message::OnboardingHomeChanged(value) => {
            state.onboarding.home_input = value;
            Task::none()
        }
        Message::OnboardingOutChanged(value) => {
            state.onboarding.out_dir_input = value;
            Task::none()
        }
        Message::OnboardingProbeFinished(result) => {
            handle_onboarding_probe_finished(state, result);
            state.sync_hardware_monitoring()
        }
        Message::OnboardingInitFinished(result) => handle_onboarding_init_finished(state, result),
    }
}

fn apply_engine_event(state: &mut MaintDesk, event: EngineEvent) {
    match event {
        EngineEvent::Reloading => state.reloading = true,
        EngineEvent::Snapshot(snapshot) => {
            commit_snapshot(state, *snapshot);
            state.maybe_auto_refresh_visible();
        }
        EngineEvent::Incompatible { discovery, report } => {
            state.reloading = false;
            state.engine = EngineState::Incompatible { discovery, report };
        }
        EngineEvent::ReadCompleted(completion) => {
            state.handle_read_completion(completion);
        }
        EngineEvent::Failed(error) => {
            state.reloading = false;
            state.engine = EngineState::Failed(error);
        }
    }
}

fn handle_onboarding_probe_finished(
    state: &mut MaintDesk,
    result: Result<Box<OnboardingProbe>, String>,
) {
    state.onboarding.busy = false;
    match result {
        Ok(probe) => {
            let initialized = probe.initialized;
            state.onboarding.status = OnboardingStatus::Ready(probe);
            if initialized {
                state.maybe_auto_refresh_visible();
            } else {
                state.preferences.last_page = PageId::Onboarding;
            }
        }
        Err(error) => {
            state.onboarding.status = OnboardingStatus::Error(error);
            state.preferences.last_page = PageId::Onboarding;
        }
    }
}

fn handle_onboarding_init_finished(
    state: &mut MaintDesk,
    result: Result<CliOutput, String>,
) -> Task<Message> {
    state.onboarding.busy = false;
    match result {
        Ok(output) if output.ok => {
            state.onboarding.init_message =
                Some("Maint initialized; re-probing capabilities and config...".to_owned());
            if let Some(handle) = &state.handle {
                let _ = handle.reload();
            }
            state.onboarding.mark_checking();
            probe_onboarding()
        }
        Ok(output) => {
            let message = output
                .json
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("initialization failed");
            state.onboarding.init_message = Some(format!(
                "init failed (exit {}): {message}",
                output.exit_code
            ));
            Task::none()
        }
        Err(error) => {
            state.onboarding.status = OnboardingStatus::Error(error);
            Task::none()
        }
    }
}

fn save_onboarding_paths(state: &MaintDesk) -> Result<(), String> {
    let home = state.onboarding.home_input.trim();
    let out_dir = state.onboarding.out_dir_input.trim();
    let mut settings = DeskSettings::load_default();
    settings.home = if home.is_empty() {
        None
    } else {
        Some(PathBuf::from(home))
    };
    settings.out_dir = if out_dir.is_empty() {
        None
    } else {
        Some(PathBuf::from(out_dir))
    };
    settings
        .save(&default_settings_path())
        .map_err(|error| format!("failed to save onboarding paths: {error}"))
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
    fn subscription(_state: &Self) -> Subscription<Message> {
        iced::event::listen_with(|event, _status, window| match event {
            iced::Event::Window(
                iced::window::Event::Focused
                | iced::window::Event::Unfocused
                | iced::window::Event::Resized(_)
                | iced::window::Event::Rescaled(_)
                | iced::window::Event::Opened { .. },
            ) => Some(Message::WindowStateCheck(window)),
            _ => None,
        })
    }

    fn visible_tool_count(&self) -> usize {
        if let Some(snapshot) = &self.snapshot {
            snapshot.contracts.len()
        } else if let Some(cached) = &self.cached {
            cached.tools.len()
        } else {
            0
        }
    }

    fn engine_ready(&self) -> bool {
        matches!(self.engine, EngineState::Ready) && self.handle.is_some()
    }

    fn allocate_request_id(&mut self) -> u64 {
        self.next_read_request_id = self.next_read_request_id.wrapping_add(1);
        if self.next_read_request_id == 0 {
            self.next_read_request_id = 1;
        }
        self.next_read_request_id
    }

    fn navigate(&mut self, page: PageId) {
        if self.preferences.last_page == page {
            self.maybe_auto_refresh_visible();
            return;
        }
        self.preferences.last_page = page;
        let mut settings = DeskSettings::load_default();
        settings.last_page = Some(page.as_str().to_owned());
        if let Err(error) = settings.save(&default_settings_path()) {
            DeskLogger::default_logger()
                .warn("settings", &format!("failed to persist lastPage: {error}"));
        }
        if page == PageId::Settings {
            self.settings = SettingsState::from_settings(&DeskSettings::load_default());
        }
        self.maybe_auto_refresh_visible();
    }

    fn select_theme(&mut self, theme: UiTheme) {
        let mut settings = DeskSettings::load_default();
        settings.theme = Some(theme.as_str().to_owned());
        match settings.save(&default_settings_path()) {
            Ok(()) => {
                self.preferences.theme = theme;
                self.settings.error = None;
                self.settings.message = Some("Theme saved".to_owned());
            }
            Err(error) => {
                self.settings.error = Some(format!("failed to save theme: {error}"));
            }
        }
    }

    fn select_language(&mut self, language: UiLanguage) {
        let mut settings = DeskSettings::load_default();
        settings.language = Some(language.as_str().to_owned());
        match settings.save(&default_settings_path()) {
            Ok(()) => {
                self.preferences.language = language;
                self.settings.error = None;
                self.settings.message = Some(
                    if language.is_chinese() {
                        "语言已保存"
                    } else {
                        "Language saved"
                    }
                    .to_owned(),
                );
            }
            Err(error) => {
                self.settings.error = Some(format!("failed to save language: {error}"));
            }
        }
    }

    fn save_settings_paths(&mut self) {
        let engine_path = self.settings.engine_path_input.trim();
        let home = self.settings.home_input.trim();
        let out_dir = self.settings.out_dir_input.trim();
        let mut settings = DeskSettings::load_default();
        settings.engine_path = (!engine_path.is_empty()).then(|| PathBuf::from(engine_path));
        settings.home = (!home.is_empty()).then(|| PathBuf::from(home));
        settings.out_dir = (!out_dir.is_empty()).then(|| PathBuf::from(out_dir));
        match settings.save(&default_settings_path()) {
            Ok(()) => {
                self.onboarding.home_input = home.to_owned();
                self.onboarding.out_dir_input = out_dir.to_owned();
                self.settings.error = None;
                self.settings.message = Some("Paths saved; worker reload requested.".to_owned());
                if let Some(handle) = &self.handle {
                    let _ = handle.reload();
                }
            }
            Err(error) => {
                self.settings.error = Some(format!("failed to save paths: {error}"));
            }
        }
    }

    fn reload_worker(&mut self) {
        let reloaded = self.handle.as_ref().is_some_and(|handle| handle.reload());
        if reloaded {
            self.settings.error = None;
            self.settings.message = Some("Worker reload requested.".to_owned());
        } else {
            self.settings.error = Some("engine actor is unavailable".to_owned());
        }
    }

    fn run_debug_command(&mut self, command: DebugCommand) -> Task<Message> {
        self.debug.begin(command);
        Task::perform(
            async move {
                let result = WorkerConfig::discover()
                    .map_err(|error| error.to_string())
                    .and_then(|config| {
                        CliContext::from_worker_config(&config).debug_command(command)
                    });
                (command, result)
            },
            |(command, result)| Message::DebugCommandFinished(command, result),
        )
    }

    fn hardware_active(&self) -> bool {
        !self.window_minimized
    }

    fn apply_window_corners(&self) {
        #[cfg(windows)]
        if let Some(raw_window_id) = self.raw_window_id {
            let _ = maint_win32::window_chrome::set_window_rounded_corners(
                raw_window_id as isize,
                !self.window_maximized,
            );
        }
    }

    /// Start or stop the visible-only sampler when page/focus changes.
    fn sync_hardware_monitoring(&mut self) -> Task<Message> {
        if self.hardware_active() {
            if !self.hardware.running {
                self.hardware.start();
                self.hardware.sample_and_push(Instant::now());
                if self.engine_ready() {
                    let _ = self.start_dashboard_refresh(false);
                }
                return self.schedule_hardware_tick();
            }
        } else if self.hardware.running {
            self.hardware.stop();
        }
        Task::none()
    }

    fn schedule_hardware_tick(&self) -> Task<Message> {
        let generation = self.hardware.generation;
        Task::perform(
            async move {
                let (sender, receiver) = iced::futures::channel::oneshot::channel();
                std::thread::spawn(move || {
                    std::thread::sleep(SAMPLE_INTERVAL);
                    let _ = sender.send(());
                });
                let _ = receiver.await;
                generation
            },
            Message::HardwareTick,
        )
    }

    fn handle_hardware_tick(&mut self, generation: u64) -> Task<Message> {
        if !self.hardware.running
            || generation != self.hardware.generation
            || !self.hardware_active()
        {
            return Task::none();
        }
        self.hardware.sample_and_push(Instant::now());
        if self.engine_ready() {
            // The existing 5s refresh gate doubles as the GPU/audit sample cadence.
            let _ = self.start_dashboard_refresh(false);
        }
        self.schedule_hardware_tick()
    }

    fn maybe_auto_refresh_visible(&mut self) {
        let now = Instant::now();
        match self.preferences.last_page {
            PageId::Dashboard => {
                if !self.window_minimized && auto_refresh_due(self.dashboard.last_success, now) {
                    let _ = self.start_dashboard_refresh(false);
                }
            }
            PageId::Reports => {
                let kind = self.reports.selected;
                if auto_refresh_due(self.reports.entry(kind).last_success, now) {
                    let _ = self.start_report_refresh(kind, false);
                }
            }
            PageId::Onboarding | PageId::Settings | PageId::Debug | PageId::M0 => {}
        }
    }

    fn start_dashboard_refresh(&mut self, manual: bool) -> bool {
        let now = Instant::now();
        if !self.engine_ready() {
            if manual {
                self.dashboard.error =
                    Some("Maint engine is not ready yet; try again after it connects".to_owned());
            }
            return false;
        }
        if !self.dashboard.gate.can_begin(now) {
            return false;
        }
        let request_id = self.allocate_request_id();
        if !self.dashboard.begin_request(now, request_id) {
            return false;
        }
        let sent = self
            .handle
            .as_ref()
            .is_some_and(|handle| handle.request_read(request_id, ReadOperation::QuickAudit));
        if !sent {
            self.dashboard
                .finish_error("engine actor is unavailable".to_owned());
            return false;
        }
        true
    }

    fn start_report_refresh(&mut self, kind: TelemetryKind, manual: bool) -> bool {
        let now = Instant::now();
        if !self.engine_ready() {
            if manual {
                self.reports.selected_entry_mut().error =
                    Some("Maint engine is not ready yet; try again after it connects".to_owned());
            }
            return false;
        }
        if !self.reports.entry(kind).gate.can_begin(now) {
            return false;
        }
        let request_id = self.allocate_request_id();
        if !self.reports.begin_request(kind, now, request_id) {
            return false;
        }
        let sent = self
            .handle
            .as_ref()
            .is_some_and(|handle| handle.request_read(request_id, ReadOperation::Telemetry(kind)));
        if !sent {
            self.reports
                .finish_error(kind, "engine actor is unavailable".to_owned());
            return false;
        }
        true
    }

    fn handle_read_completion(&mut self, completion: ReadCompletion) {
        let now = Instant::now();
        if self.dashboard.pending_request == Some(completion.request_id) {
            match completion.result {
                Ok(payload) => match AuditSummary::from_payload(&payload) {
                    Ok(audit) => {
                        let gpu_temp = audit.gpu_temp_celsius.map(|value| value as f32);
                        self.dashboard.finish_success(audit, now);
                        self.hardware.record_audit_gpu_temperature(gpu_temp);
                    }
                    Err(error) => self.dashboard.finish_error(error),
                },
                Err(error) => self.dashboard.finish_error(error),
            }
            return;
        }
        if let Some(kind) = self.reports.kind_for_request(completion.request_id) {
            match completion.result {
                Ok(payload) => self.reports.finish_success(kind, payload, now),
                Err(error) => self.reports.finish_error(kind, error),
            }
        }
    }
}
