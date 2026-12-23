//! State for the fixed-subcommand debug page.

use crate::backend::{CliOutput, DebugCommand};

#[derive(Debug, Default)]
pub struct DebugState {
    pub selected: Option<DebugCommand>,
    pub loading: bool,
    pub output: Option<CliOutput>,
    pub error: Option<String>,
}

impl DebugState {
    pub fn begin(&mut self, command: DebugCommand) {
        self.selected = Some(command);
        self.loading = true;
        self.output = None;
        self.error = None;
    }

    pub fn finish(&mut self, command: DebugCommand, result: Result<CliOutput, String>) {
        if self.selected != Some(command) {
            return;
        }
        self.loading = false;
        match result {
            Ok(output) => {
                self.output = Some(output);
                self.error = None;
            }
            Err(error) => {
                self.output = None;
                self.error = Some(error);
            }
        }
    }
}
