use super::spec::{ArgSpec, CliParseError};
use crate::protocol::CliOutputFormat;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Debug, Clone, Copy)]
pub struct CmdSpec {
    pub name: &'static str,
    pub about: &'static str,
    pub args: &'static [ArgSpec],
    pub subcommands: &'static [CmdSpec],
}

#[derive(Debug, Default)]
pub(crate) struct CliGlobals {
    pub(crate) main_dir: Option<PathBuf>,
    pub(crate) out_dir: Option<PathBuf>,
    pub(crate) format: Option<CliOutputFormat>,
    pub(crate) agent_summary: bool,
    pub(crate) stream: bool,
    pub(crate) dry_run: bool,
    pub(crate) approve: bool,
    pub(crate) quiet: bool,
}

#[derive(Debug, Default)]
pub(crate) struct ParsedArgs {
    pub(super) flags: Vec<&'static str>,
    pub(super) values: Vec<(&'static str, String)>,
    pub(super) positionals: Vec<String>,
}

impl ParsedArgs {
    #[must_use]
    pub(crate) fn flag(&self, name: &str) -> bool {
        self.flags.contains(&name)
    }

    #[must_use]
    pub(crate) fn opt_str_ref(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }

    #[must_use]
    pub(crate) fn opt_str(&self, name: &str) -> Option<String> {
        self.opt_str_ref(name).map(ToOwned::to_owned)
    }

    pub(crate) fn req_str(&self, name: &str) -> Result<String, CliParseError> {
        self.opt_str_ref(name)
            .map(ToOwned::to_owned)
            .ok_or_else(|| CliParseError::error(format!("missing required argument '--{name}'")))
    }

    #[must_use]
    pub(crate) fn str_or(&self, name: &str, default: &str) -> String {
        self.opt_str_ref(name).unwrap_or(default).to_owned()
    }

    #[must_use]
    pub(crate) fn opt_path(&self, name: &str) -> Option<PathBuf> {
        self.opt_str_ref(name).map(PathBuf::from)
    }

    pub(crate) fn req_path(&self, name: &str) -> Result<PathBuf, CliParseError> {
        self.opt_path(name)
            .ok_or_else(|| CliParseError::error(format!("missing required argument '--{name}'")))
    }

    #[must_use]
    pub(crate) fn vec(&self, name: &str) -> Vec<String> {
        self.values
            .iter()
            .filter(|(k, _)| *k == name)
            .map(|(_, v)| v.clone())
            .collect()
    }

    #[must_use]
    pub(crate) fn vec_paths(&self, name: &str) -> Vec<PathBuf> {
        self.values
            .iter()
            .filter(|(k, _)| *k == name)
            .map(|(_, v)| PathBuf::from(v))
            .collect()
    }

    pub(crate) fn opt_parse<T: FromStr>(&self, name: &str) -> Result<Option<T>, CliParseError>
    where
        T::Err: fmt::Display,
    {
        match self.opt_str_ref(name) {
            Some(raw) => raw.parse::<T>().map(Some).map_err(|e| {
                CliParseError::error(format!("invalid value '{raw}' for '--{name}': {e}"))
            }),
            None => Ok(None),
        }
    }

    pub(crate) fn parse_or<T: FromStr>(&self, name: &str, default: T) -> Result<T, CliParseError>
    where
        T::Err: fmt::Display,
    {
        Ok(self.opt_parse::<T>(name)?.unwrap_or(default))
    }

    pub(crate) fn opt_enum<T: Copy>(
        &self,
        name: &str,
        parse_fn: fn(&str) -> Option<T>,
    ) -> Result<Option<T>, CliParseError> {
        match self.opt_str_ref(name) {
            Some(raw) => parse_fn(raw).map(Some).ok_or_else(|| {
                CliParseError::error(format!("invalid value '{raw}' for '--{name}'"))
            }),
            None => Ok(None),
        }
    }

    pub(crate) fn enum_or<T: Copy>(
        &self,
        name: &str,
        default: T,
        parse_fn: fn(&str) -> Option<T>,
    ) -> Result<T, CliParseError> {
        Ok(self.opt_enum(name, parse_fn)?.unwrap_or(default))
    }

    #[must_use]
    pub(crate) fn opt_pos(&self, idx: usize) -> Option<String> {
        self.positionals.get(idx).cloned()
    }

    pub(crate) fn req_pos(&self, idx: usize, label: &str) -> Result<String, CliParseError> {
        self.positionals
            .get(idx)
            .cloned()
            .ok_or_else(|| CliParseError::error(format!("missing required positional <{label}>")))
    }
}
