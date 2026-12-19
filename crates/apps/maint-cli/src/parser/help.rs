use super::spec::ArgSpec;
use super::types::CmdSpec;
use std::fmt::Write;

fn append_arg_help(out: &mut String, spec: &ArgSpec) {
    let usage = spec.schema_spec();
    if spec.help.is_empty() {
        let _ = writeln!(out, "  {usage}");
    } else {
        let _ = writeln!(out, "  {usage:<34} {}", spec.help);
    }
}

pub(super) fn format_root_help(global_specs: &[ArgSpec], root_cmds: &[CmdSpec]) -> String {
    let mut out = String::from(
        "Unified Rust Host Maintenance & Governance CLI\n\nUsage: maint [OPTIONS] <COMMAND>\n\nCommands:\n",
    );
    for c in root_cmds {
        let _ = writeln!(out, "  {:<20} {}", c.name, c.about);
    }
    out.push_str("\nOptions:\n");
    for a in global_specs {
        append_arg_help(&mut out, a);
    }
    out.push_str("  -h, --help                         Print help\n");
    out.push_str("  -V, --version                      Print version");
    out
}

pub(super) fn format_cmd_help(path: &[&str], spec: &CmdSpec, global_specs: &[ArgSpec]) -> String {
    let mut out = String::new();
    if !spec.about.is_empty() {
        out.push_str(spec.about);
        out.push_str("\n\n");
    }
    let _ = write!(out, "Usage: maint {}", path.join(" "));
    if !spec.subcommands.is_empty() {
        out.push_str(" <COMMAND>");
    }
    if !spec.args.is_empty() {
        out.push_str(" [ARGS]");
    }
    out.push('\n');
    if !spec.subcommands.is_empty() {
        out.push_str("\nCommands:\n");
        for sub in spec.subcommands {
            let _ = writeln!(out, "  {:<20} {}", sub.name, sub.about);
        }
    }
    if !spec.args.is_empty() {
        out.push_str("\nArguments:\n");
        for a in spec.args {
            append_arg_help(&mut out, a);
        }
    }
    out.push_str("\nGlobal Options:\n");
    for a in global_specs {
        append_arg_help(&mut out, a);
    }
    out.push_str("  -h, --help                         Print help");
    out
}
