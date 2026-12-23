//! Onboarding probe status and editable home/out-dir inputs.

use crate::backend::{DeskSettings, OnboardingProbe};

#[derive(Debug, Clone)]
pub enum OnboardingStatus {
    Checking,
    Ready(Box<OnboardingProbe>),
    Error(String),
}

#[derive(Debug, Clone)]
pub struct OnboardingState {
    pub status: OnboardingStatus,
    pub home_input: String,
    pub out_dir_input: String,
    pub busy: bool,
    pub init_message: Option<String>,
}

impl Default for OnboardingState {
    fn default() -> Self {
        Self {
            status: OnboardingStatus::Checking,
            home_input: String::new(),
            out_dir_input: String::new(),
            busy: false,
            init_message: None,
        }
    }
}

impl OnboardingState {
    pub fn from_settings(settings: &DeskSettings) -> Self {
        Self {
            home_input: settings
                .home
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
            out_dir_input: settings
                .out_dir
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn initialized(&self) -> Option<bool> {
        match &self.status {
            OnboardingStatus::Ready(probe) => Some(probe.initialized),
            OnboardingStatus::Checking | OnboardingStatus::Error(_) => None,
        }
    }

    /// When initialized is unknown or false, the wizard should remain the landing page.
    #[must_use]
    pub fn should_show_first_run(&self) -> bool {
        self.initialized() != Some(true)
    }

    pub fn mark_checking(&mut self) {
        self.status = OnboardingStatus::Checking;
        self.busy = true;
    }
}
