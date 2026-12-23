//! M0 page state, pagination logic, and snapshot change summaries.

use crate::backend::{
    CatalogDiff, DeskSettings, DiscoveryDiff, EngineSnapshot, LastOperationCache,
};
use iced::Theme;
use std::ops::Range;

/// Default number of tool cards shown on one M0 page.
pub const DEFAULT_TOOL_PAGE_SIZE: usize = 4;

/// Supported desktop themes; unknown settings fall back to `Light`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UiTheme {
    #[default]
    Light,
    Dark,
}

impl UiTheme {
    #[must_use]
    pub fn from_setting(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some(value) if value.eq_ignore_ascii_case("dark") => Self::Dark,
            _ => Self::Light,
        }
    }

    #[must_use]
    pub fn iced(self) -> Theme {
        match self {
            Self::Light => Theme::Light,
            Self::Dark => Theme::Dark,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

/// Supported UI languages; unknown values fall back to English.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UiLanguage {
    #[default]
    English,
    Chinese,
}

impl UiLanguage {
    #[must_use]
    pub fn from_setting(value: Option<&str>) -> Self {
        let value = value.map(str::trim).unwrap_or_default();
        if value.eq_ignore_ascii_case("zh-CN")
            || value.eq_ignore_ascii_case("zh")
            || value.eq_ignore_ascii_case("chinese")
        {
            Self::Chinese
        } else {
            Self::English
        }
    }

    #[must_use]
    pub fn is_chinese(self) -> bool {
        matches!(self, Self::Chinese)
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::Chinese => "zh-CN",
        }
    }
}

/// M1 pages; persisted `lastPage` is validated before use and unknown values land on the dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PageId {
    Onboarding,
    #[default]
    Dashboard,
    Reports,
    Settings,
    Debug,
    M0,
}

impl PageId {
    #[must_use]
    pub fn from_setting(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some(value) if value.eq_ignore_ascii_case("onboarding") => Self::Onboarding,
            Some(value) if value.eq_ignore_ascii_case("reports") => Self::Reports,
            Some(value) if value.eq_ignore_ascii_case("settings") => Self::Settings,
            Some(value)
                if value.eq_ignore_ascii_case("debug")
                    || value.eq_ignore_ascii_case("diagnostics") =>
            {
                Self::Debug
            }
            Some(value)
                if value.eq_ignore_ascii_case("m0") || value.eq_ignore_ascii_case("engine") =>
            {
                Self::M0
            }
            _ => Self::Dashboard,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Onboarding => "onboarding",
            Self::Dashboard => "dashboard",
            Self::Reports => "reports",
            Self::Settings => "settings",
            Self::Debug => "debug",
            Self::M0 => "m0",
        }
    }
}

/// Resolved UI preferences loaded from `settings.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UiPreferences {
    pub theme: UiTheme,
    pub language: UiLanguage,
    pub last_page: PageId,
}

impl UiPreferences {
    #[must_use]
    pub fn from_settings(settings: &DeskSettings) -> Self {
        Self {
            theme: UiTheme::from_setting(settings.theme.as_deref()),
            language: UiLanguage::from_setting(settings.language.as_deref()),
            last_page: PageId::from_setting(settings.last_page.as_deref()),
        }
    }
}

/// Reusable page cursor for bounded lists such as tools and future reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageCursor {
    page: usize,
    page_size: usize,
}

impl Default for PageCursor {
    fn default() -> Self {
        Self::new(DEFAULT_TOOL_PAGE_SIZE)
    }
}

impl PageCursor {
    #[must_use]
    pub fn new(page_size: usize) -> Self {
        Self {
            page: 0,
            page_size: page_size.max(1),
        }
    }

    #[must_use]
    pub fn page_size(&self) -> usize {
        self.page_size
    }

    #[must_use]
    pub fn page_count(&self, total: usize) -> usize {
        total.div_ceil(self.page_size).max(1)
    }

    #[must_use]
    pub fn page(&self, total: usize) -> usize {
        self.page.min(self.page_count(total).saturating_sub(1))
    }

    #[must_use]
    pub fn bounds(&self, total: usize) -> Range<usize> {
        let page = self.page(total);
        let start = page.saturating_mul(self.page_size);
        let end = start.saturating_add(self.page_size).min(total);
        start..end
    }

    /// Move one page forward; returns whether the visible page changed.
    pub fn next(&mut self, total: usize) -> bool {
        let last = self.page_count(total).saturating_sub(1);
        let current = self.page(total);
        if current < last {
            self.page = current + 1;
            true
        } else {
            self.page = current;
            false
        }
    }

    /// Move one page backward; returns whether the visible page changed.
    pub fn previous(&mut self, total: usize) -> bool {
        let current = self.page(total);
        if current > 0 {
            self.page = current - 1;
            true
        } else {
            self.page = current;
            false
        }
    }

    /// Clamp the stored page after the list length changes.
    pub fn clamp(&mut self, total: usize) {
        self.page = self.page(total);
    }
}

/// M0 page-specific state; the global engine event state remains in `app.rs`.
#[derive(Debug, Clone, Default)]
pub struct M0PageState {
    tools: PageCursor,
}

impl M0PageState {
    #[must_use]
    pub fn tool_window(&self, total: usize) -> Range<usize> {
        self.tools.bounds(total)
    }

    pub fn next_tools(&mut self, total: usize) -> bool {
        self.tools.next(total)
    }

    pub fn previous_tools(&mut self, total: usize) -> bool {
        self.tools.previous(total)
    }

    pub fn clamp_tools(&mut self, total: usize) {
        self.tools.clamp(total);
    }

    #[must_use]
    pub fn tool_page(&self, total: usize) -> usize {
        self.tools.page(total)
    }

    #[must_use]
    pub fn tool_page_count(&self, total: usize) -> usize {
        self.tools.page_count(total)
    }
}

/// Tool/discovery changes between the previous snapshot or cached discovery and the current one.
#[derive(Clone, Default)]
pub struct ContractChanges {
    pub tools: CatalogDiff,
    pub discovery: DiscoveryDiff,
}

impl ContractChanges {
    #[must_use]
    pub fn between_snapshots(previous: &EngineSnapshot, current: &EngineSnapshot) -> Self {
        Self {
            tools: CatalogDiff::between(&previous.contracts, &current.contracts),
            discovery: DiscoveryDiff::between(&previous.discovery, &current.discovery),
        }
    }

    #[must_use]
    pub fn between_cache(cached: &LastOperationCache, current: &EngineSnapshot) -> Self {
        Self {
            tools: CatalogDiff::between(&cached.tools, &current.contracts),
            discovery: DiscoveryDiff::between(&cached.discovery, &current.discovery),
        }
    }
}
