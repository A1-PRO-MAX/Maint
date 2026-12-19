use serde_json::{Value, json};
use std::fmt;

/// Error or display exit signal produced by zero-dep table-driven CLI parsing.
#[derive(Debug, Clone)]
pub struct CliParseError {
    message: String,
    exit_zero: bool,
}

impl CliParseError {
    pub(crate) fn display_exit_zero(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            exit_zero: true,
        }
    }

    pub(crate) fn error(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            exit_zero: false,
        }
    }

    #[must_use]
    pub(crate) fn use_stderr(&self) -> bool {
        !self.exit_zero
    }

    pub(crate) fn print(&self) {
        if self.exit_zero {
            println!("{}", self.message);
        } else {
            eprintln!("error: {}", self.message);
        }
    }
}

impl fmt::Display for CliParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgKind {
    Flag,
    Val,
    Csv,
    MultiVal,
    Pos { required: bool },
}

#[derive(Debug, Clone, Copy)]
pub struct ArgSpec {
    pub name: &'static str,
    pub kind: ArgKind,
    pub value_hint: &'static str,
    pub value_enum: &'static [&'static str],
    pub help: &'static str,
}

impl ArgSpec {
    pub(crate) const fn flag(name: &'static str, help: &'static str) -> Self {
        Self {
            name,
            kind: ArgKind::Flag,
            value_hint: "",
            value_enum: &[],
            help,
        }
    }

    pub(crate) const fn val(
        name: &'static str,
        value_hint: &'static str,
        help: &'static str,
    ) -> Self {
        Self {
            name,
            kind: ArgKind::Val,
            value_hint,
            value_enum: &[],
            help,
        }
    }

    pub(crate) const fn enum_val(
        name: &'static str,
        value_enum: &'static [&'static str],
        help: &'static str,
    ) -> Self {
        Self {
            name,
            kind: ArgKind::Val,
            value_hint: "",
            value_enum,
            help,
        }
    }

    pub(crate) const fn csv(
        name: &'static str,
        value_hint: &'static str,
        help: &'static str,
    ) -> Self {
        Self {
            name,
            kind: ArgKind::Csv,
            value_hint,
            value_enum: &[],
            help,
        }
    }

    pub(crate) const fn multi(
        name: &'static str,
        value_hint: &'static str,
        help: &'static str,
    ) -> Self {
        Self {
            name,
            kind: ArgKind::MultiVal,
            value_hint,
            value_enum: &[],
            help,
        }
    }

    pub(crate) const fn pos(name: &'static str, required: bool, help: &'static str) -> Self {
        Self {
            name,
            kind: ArgKind::Pos { required },
            value_hint: "",
            value_enum: &[],
            help,
        }
    }

    #[must_use]
    pub(crate) fn schema_spec(&self) -> String {
        match self.kind {
            ArgKind::Flag => format!("--{}", self.name),
            ArgKind::Val | ArgKind::Csv | ArgKind::MultiVal => {
                if !self.value_enum.is_empty() {
                    format!("--{} <{}>", self.name, self.value_enum.join("|"))
                } else {
                    let hint = if self.value_hint.is_empty() {
                        "VAL"
                    } else {
                        self.value_hint
                    };
                    format!("--{} <{hint}>", self.name)
                }
            }
            ArgKind::Pos { required } => {
                if required {
                    format!("<{}>", self.name)
                } else {
                    format!("[{}]", self.name)
                }
            }
        }
    }

    #[must_use]
    pub(crate) fn schema_json(&self) -> Value {
        json!({
            "name": self.name,
            "spec": self.schema_spec(),
            "help": self.help,
            "valueEnum": self.value_enum,
        })
    }
}
