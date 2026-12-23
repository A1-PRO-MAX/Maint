//! Page-state tests for bounded tool/report list pagination.

use maint_desk::backend::DeskSettings;
use maint_desk::pages::m0::state::{
    DEFAULT_TOOL_PAGE_SIZE, M0PageState, PageCursor, PageId, UiLanguage, UiPreferences, UiTheme,
};
use maint_desk::pages::settings::state::SettingsState;

#[test]
fn default_tool_window_is_bounded_and_navigates_pages() {
    let mut state = M0PageState::default();
    assert_eq!(state.tool_page_count(10), 3);
    assert_eq!(state.tool_window(10), 0..DEFAULT_TOOL_PAGE_SIZE);
    assert!(state.next_tools(10));
    assert_eq!(state.tool_window(10), 4..8);
    assert!(state.next_tools(10));
    assert_eq!(state.tool_window(10), 8..10);
    assert!(!state.next_tools(10));
    assert_eq!(state.tool_page(10), 2);
    assert!(state.previous_tools(10));
    assert_eq!(state.tool_page(10), 1);
}

#[test]
fn empty_and_shrunk_lists_are_clamped() {
    let mut state = M0PageState::default();
    assert_eq!(state.tool_page_count(0), 1);
    assert_eq!(state.tool_window(0), 0..0);
    assert!(!state.next_tools(0));
    assert!(!state.previous_tools(0));

    let mut cursor = PageCursor::new(4);
    assert!(cursor.next(10));
    assert!(cursor.next(10));
    assert_eq!(cursor.page(10), 2);
    cursor.clamp(3);
    assert_eq!(cursor.page(3), 0);
    assert_eq!(cursor.bounds(3), 0..3);
}

#[test]
fn page_size_is_at_least_one_and_custom_size_works() {
    let cursor = PageCursor::new(0);
    assert_eq!(cursor.page_size(), 1);
    assert_eq!(cursor.page_count(2), 2);
    let custom = PageCursor::new(2);
    assert_eq!(custom.bounds(5), 0..2);
    assert_eq!(custom.page_count(5), 3);
}

#[test]
fn theme_language_and_last_page_are_read_from_settings_with_fallbacks() {
    let defaults = UiPreferences::from_settings(&DeskSettings::default());
    assert_eq!(defaults.theme, UiTheme::Light);
    assert_eq!(defaults.language, UiLanguage::English);
    assert_eq!(defaults.last_page, PageId::Dashboard);

    let settings = DeskSettings {
        theme: Some("dark".to_owned()),
        language: Some("zh-CN".to_owned()),
        last_page: Some("m0".to_owned()),
        ..DeskSettings::default()
    };
    let configured = UiPreferences::from_settings(&settings);
    assert_eq!(configured.theme, UiTheme::Dark);
    assert_eq!(configured.theme.iced(), iced::Theme::Dark);
    assert_eq!(configured.language, UiLanguage::Chinese);
    assert_eq!(configured.last_page, PageId::M0);

    let fallback_settings = DeskSettings {
        theme: Some("unknown-theme".to_owned()),
        language: Some("xx".to_owned()),
        last_page: Some("missing-page".to_owned()),
        ..DeskSettings::default()
    };
    let fallback = UiPreferences::from_settings(&fallback_settings);
    assert_eq!(fallback.theme, UiTheme::Light);
    assert_eq!(fallback.language, UiLanguage::English);
    assert_eq!(fallback.last_page, PageId::Dashboard);
    assert_eq!(fallback.last_page.as_str(), "dashboard");
}

#[test]
fn m1_page_ids_parse_and_fall_back_to_dashboard() {
    assert_eq!(PageId::from_setting(Some("onboarding")), PageId::Onboarding);
    assert_eq!(PageId::from_setting(Some("reports")), PageId::Reports);
    assert_eq!(PageId::from_setting(Some("settings")), PageId::Settings);
    assert_eq!(PageId::from_setting(Some("debug")), PageId::Debug);
    assert_eq!(PageId::from_setting(Some("m0")), PageId::M0);
    assert_eq!(PageId::from_setting(Some("engine")), PageId::M0);
    assert_eq!(PageId::from_setting(Some("unknown")), PageId::Dashboard);
    assert_eq!(PageId::from_setting(None), PageId::Dashboard);
    assert_eq!(PageId::Reports.as_str(), "reports");
    assert_eq!(PageId::Settings.as_str(), "settings");
    assert_eq!(PageId::Debug.as_str(), "debug");
}

#[test]
fn settings_page_reads_editable_engine_paths_and_theme_values() {
    let settings = DeskSettings {
        engine_path: Some("C:/Maint/maint.exe".into()),
        home: Some("C:/Maint/home".into()),
        out_dir: Some("C:/Maint/out".into()),
        theme: Some("dark".into()),
        language: Some("zh-CN".into()),
        last_page: Some("settings".into()),
        ..DeskSettings::default()
    };
    let form = SettingsState::from_settings(&settings);
    assert_eq!(form.engine_path_input, "C:/Maint/maint.exe");
    assert_eq!(form.home_input, "C:/Maint/home");
    assert_eq!(form.out_dir_input, "C:/Maint/out");
    let preferences = UiPreferences::from_settings(&settings);
    assert_eq!(preferences.theme.as_str(), "dark");
    assert_eq!(preferences.language.as_str(), "zh-CN");
    assert_eq!(preferences.last_page, PageId::Settings);
}

#[test]
fn persisted_ui_preferences_round_trip_through_settings_file() {
    let dir = tempfile::tempdir();
    assert!(dir.is_ok(), "tempdir failed: {dir:?}");
    let Ok(dir) = dir else {
        return;
    };
    let path = dir.path().join("settings.json");
    let settings = DeskSettings {
        theme: Some("dark".to_owned()),
        language: Some("zh-CN".to_owned()),
        last_page: Some("m0".to_owned()),
        ..DeskSettings::default()
    };
    let saved = settings.save(&path);
    assert!(saved.is_ok(), "settings save failed: {saved:?}");
    let loaded = DeskSettings::load(&path);
    assert!(loaded.is_some(), "settings did not reload");
    let Some(loaded) = loaded else {
        return;
    };
    let preferences = UiPreferences::from_settings(&loaded);
    assert_eq!(preferences.theme, UiTheme::Dark);
    assert_eq!(preferences.language, UiLanguage::Chinese);
    assert_eq!(preferences.last_page, PageId::M0);
}
