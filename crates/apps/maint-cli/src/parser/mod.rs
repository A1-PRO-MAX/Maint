mod help;
mod spec;
mod types;

pub use spec::{ArgKind, ArgSpec, CliParseError};
pub(crate) use types::CliGlobals;
pub use types::CmdSpec;
pub(crate) use types::ParsedArgs;

use crate::protocol::CliOutputFormat;
use help::{format_cmd_help, format_root_help};
use std::path::PathBuf;

fn find_cmd<'a>(cmds: &'a [CmdSpec], name: &str) -> Option<&'a CmdSpec> {
    cmds.iter().find(|c| c.name == name)
}

fn split_long_opt(tok: &str) -> (&str, Option<&str>) {
    match tok.strip_prefix("--") {
        Some(rest) => match rest.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (rest, None),
        },
        None => ("", None),
    }
}

fn consume_global_flag(
    key: &str,
    inline: Option<&str>,
    tokens: &[String],
    idx: &mut usize,
    globals: &mut CliGlobals,
) -> Result<bool, CliParseError> {
    let take_val = |inline: Option<&str>, idx: &mut usize| -> Result<String, CliParseError> {
        if let Some(v) = inline {
            return Ok(v.to_owned());
        }
        let next_idx = *idx + 1;
        let Some(next) = tokens.get(next_idx) else {
            return Err(CliParseError::error(format!(
                "argument '--{key}' requires a value"
            )));
        };
        *idx = next_idx;
        Ok(next.clone())
    };

    match key {
        "home" => {
            globals.main_dir = Some(PathBuf::from(take_val(inline, idx)?));
            Ok(true)
        }
        "out-dir" => {
            globals.out_dir = Some(PathBuf::from(take_val(inline, idx)?));
            Ok(true)
        }
        "format" => {
            let raw = take_val(inline, idx)?;
            let fmt = CliOutputFormat::parse_cli_str(&raw).ok_or_else(|| {
                CliParseError::error(format!(
                    "invalid value '{raw}' for '--format' (expected json, jsonl, md, human)"
                ))
            })?;
            globals.format = Some(fmt);
            Ok(true)
        }
        "agent-summary" => {
            if inline.is_some() {
                return Err(CliParseError::error(
                    "flag '--agent-summary' takes no value",
                ));
            }
            globals.agent_summary = true;
            Ok(true)
        }
        "stream" => {
            if inline.is_some() {
                return Err(CliParseError::error("flag '--stream' takes no value"));
            }
            globals.stream = true;
            Ok(true)
        }
        "dry-run" => {
            if inline.is_some() {
                return Err(CliParseError::error("flag '--dry-run' takes no value"));
            }
            globals.dry_run = true;
            Ok(true)
        }
        "approve" => {
            if inline.is_some() {
                return Err(CliParseError::error("flag '--approve' takes no value"));
            }
            globals.approve = true;
            Ok(true)
        }
        "quiet" => {
            if inline.is_some() {
                return Err(CliParseError::error("flag '--quiet' takes no value"));
            }
            globals.quiet = true;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn extract_globals(
    raw_args: &[String],
    globals: &mut CliGlobals,
) -> Result<Vec<String>, CliParseError> {
    let mut rest = Vec::with_capacity(raw_args.len());
    let mut i = 1usize;
    let mut after_dashdash = false;
    while i < raw_args.len() {
        let tok = &raw_args[i];
        if after_dashdash {
            rest.push(tok.clone());
            i += 1;
            continue;
        }
        if tok == "--" {
            after_dashdash = true;
            rest.push(tok.clone());
            i += 1;
            continue;
        }
        if tok.starts_with("--") {
            let (key, inline) = split_long_opt(tok);
            if consume_global_flag(key, inline, raw_args, &mut i, globals)? {
                i += 1;
                continue;
            }
        }
        rest.push(tok.clone());
        i += 1;
    }
    Ok(rest)
}

fn parse_leaf_args(tail: &[String], specs: &[ArgSpec]) -> Result<ParsedArgs, CliParseError> {
    let mut out = ParsedArgs::default();
    let max_pos = specs
        .iter()
        .filter(|s| matches!(s.kind, ArgKind::Pos { .. }))
        .count();
    let mut i = 0usize;
    let mut after_dashdash = false;
    while i < tail.len() {
        let tok = &tail[i];
        if after_dashdash || !tok.starts_with('-') || tok == "-" {
            if out.positionals.len() >= max_pos {
                return Err(CliParseError::error(format!(
                    "unexpected positional argument '{tok}'"
                )));
            }
            out.positionals.push(tok.clone());
            i += 1;
            continue;
        }
        if tok == "--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        if !tok.starts_with("--") {
            return Err(CliParseError::error(format!("unexpected argument '{tok}'")));
        }
        let (key, inline) = split_long_opt(tok);
        let Some(spec) = specs
            .iter()
            .find(|s| s.name == key && !matches!(s.kind, ArgKind::Pos { .. }))
        else {
            return Err(CliParseError::error(format!(
                "unexpected argument '--{key}'"
            )));
        };
        match spec.kind {
            ArgKind::Flag => {
                if inline.is_some() {
                    return Err(CliParseError::error(format!(
                        "flag '--{key}' takes no value"
                    )));
                }
                out.flags.push(spec.name);
            }
            ArgKind::Val | ArgKind::Csv | ArgKind::MultiVal => {
                let raw = if let Some(v) = inline {
                    v.to_owned()
                } else {
                    i += 1;
                    let Some(next) = tail.get(i) else {
                        return Err(CliParseError::error(format!(
                            "argument '--{key}' requires a value"
                        )));
                    };
                    next.clone()
                };
                if !spec.value_enum.is_empty()
                    && !spec
                        .value_enum
                        .iter()
                        .any(|pv| pv.eq_ignore_ascii_case(&raw))
                {
                    return Err(CliParseError::error(format!(
                        "invalid value '{raw}' for '--{key}' (expected {})",
                        spec.value_enum.join(", ")
                    )));
                }
                if spec.kind == ArgKind::Csv {
                    for part in raw.split(',') {
                        out.values.push((spec.name, part.to_owned()));
                    }
                } else {
                    out.values.push((spec.name, raw));
                }
            }
            ArgKind::Pos { .. } => {}
        }
        i += 1;
    }
    Ok(out)
}

pub(crate) fn parse_cli_tokens(
    raw_args: &[String],
    global_specs: &[ArgSpec],
    root_cmds: &[CmdSpec],
) -> Result<(CliGlobals, &'static str, Option<&'static str>, ParsedArgs), CliParseError> {
    let mut globals = CliGlobals::default();
    let rest = extract_globals(raw_args, &mut globals)?;
    let Some(first) = rest.first() else {
        return Err(CliParseError::error(format_root_help(
            global_specs,
            root_cmds,
        )));
    };
    if first == "-V" || first == "--version" {
        return Err(CliParseError::display_exit_zero(format!(
            "maint {}",
            env!("CARGO_PKG_VERSION")
        )));
    }
    if first == "-h" || first == "--help" {
        return Err(CliParseError::display_exit_zero(format_root_help(
            global_specs,
            root_cmds,
        )));
    }
    if first == "help" {
        if let Some(sub) = rest.get(1) {
            let Some(cmd_spec) = find_cmd(root_cmds, sub) else {
                return Err(CliParseError::error(format!(
                    "unrecognized subcommand '{sub}'"
                )));
            };
            return Err(CliParseError::display_exit_zero(format_cmd_help(
                &[cmd_spec.name],
                cmd_spec,
                global_specs,
            )));
        }
        return Err(CliParseError::display_exit_zero(format_root_help(
            global_specs,
            root_cmds,
        )));
    }

    let Some(cmd_spec) = find_cmd(root_cmds, first) else {
        return Err(CliParseError::error(format!(
            "unrecognized subcommand '{first}'"
        )));
    };

    if !cmd_spec.subcommands.is_empty() {
        let maybe_sub = rest.get(1);
        let dispatch_sub = if cmd_spec.args.is_empty() {
            true
        } else {
            maybe_sub.is_some_and(|s| {
                s == "-h"
                    || s == "--help"
                    || s == "help"
                    || find_cmd(cmd_spec.subcommands, s).is_some()
            })
        };
        if dispatch_sub {
            let Some(second) = maybe_sub else {
                return Err(CliParseError::error(format_cmd_help(
                    &[cmd_spec.name],
                    cmd_spec,
                    global_specs,
                )));
            };
            if second == "-h" || second == "--help" || second == "help" {
                return Err(CliParseError::display_exit_zero(format_cmd_help(
                    &[cmd_spec.name],
                    cmd_spec,
                    global_specs,
                )));
            }
            let Some(sub_spec) = find_cmd(cmd_spec.subcommands, second) else {
                return Err(CliParseError::error(format!(
                    "unrecognized subcommand '{} {second}'",
                    cmd_spec.name
                )));
            };
            let tail = &rest[2..];
            if tail.iter().any(|t| t == "-h" || t == "--help") {
                return Err(CliParseError::display_exit_zero(format_cmd_help(
                    &[cmd_spec.name, sub_spec.name],
                    sub_spec,
                    global_specs,
                )));
            }
            let parsed = parse_leaf_args(tail, sub_spec.args)?;
            return Ok((globals, cmd_spec.name, Some(sub_spec.name), parsed));
        }
    }

    let tail = &rest[1..];
    if tail.iter().any(|t| t == "-h" || t == "--help") {
        return Err(CliParseError::display_exit_zero(format_cmd_help(
            &[cmd_spec.name],
            cmd_spec,
            global_specs,
        )));
    }
    let parsed = parse_leaf_args(tail, cmd_spec.args)?;
    Ok((globals, cmd_spec.name, None, parsed))
}
