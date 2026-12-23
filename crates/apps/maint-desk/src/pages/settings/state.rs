//! Editable desktop settings form state.

use crate::backend::DeskSettings;

#[derive(Debug, Clone, Default)]
pub struct SettingsState {
    pub engine_path_input: String,
    pub home_input: String,
    pub out_dir_input: String,
    pub message: Option<String>,
    pub error: Option<String>,
}

impl SettingsState {
    #[must_use]
    pub fn from_settings(settings: &DeskSettings) -> Self {
        Self {
            engine_path_input: path_text(settings.engine_path.as_ref()),
            home_input: path_text(settings.home.as_ref()),
            out_dir_input: path_text(settings.out_dir.as_ref()),
            message: None,
            error: None,
        }
    }
}

fn path_text(path: Option<&std::path::PathBuf>) -> String {
    path.map(|value| value.display().to_string())
        .unwrap_or_default()
}
