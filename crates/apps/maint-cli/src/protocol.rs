use maint_core::StreamSink;
use maint_core::error::MaintError;
use serde::Serialize;
use serde_json::{Value, json};

/// Unified machine/human output selector accepted globally via `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliOutputFormat {
    Json,
    Jsonl,
    Md,
    Human,
}

impl CliOutputFormat {
    #[must_use]
    pub(crate) fn parse_cli_str(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "jsonl" => Some(Self::Jsonl),
            "md" => Some(Self::Md),
            "human" => Some(Self::Human),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CliGlobalCtx {
    pub format: Option<CliOutputFormat>,
    pub agent_summary: bool,
    pub quiet: bool,
}

pub(crate) fn effective_output_format(
    format: Option<CliOutputFormat>,
    agent_summary: bool,
) -> Option<CliOutputFormat> {
    format.or_else(|| agent_summary.then_some(CliOutputFormat::Jsonl))
}

pub fn render_value<T: Serialize + ?Sized>(
    val: &T,
    format: Option<CliOutputFormat>,
) -> anyhow::Result<String> {
    match format {
        Some(CliOutputFormat::Jsonl) => Ok(serde_json::to_string(val)?),
        Some(CliOutputFormat::Json) | None => Ok(maint_core::to_pretty_json(val)?),
        Some(CliOutputFormat::Md | CliOutputFormat::Human) => Err(MaintError::InvalidConfig(
            "markdown/human output is not supported for this command; use --format json or --format jsonl"
                .to_owned(),
        )
        .into()),
    }
}

pub(crate) fn print_value<T: Serialize + ?Sized>(
    val: &T,
    format: Option<CliOutputFormat>,
) -> anyhow::Result<()> {
    println!("{}", render_value(val, format)?);
    Ok(())
}

/// Stream a slice of items as canonical `maint.stream.v1` NDJSON frames over locked `stdout`.
pub(crate) fn stream_ndjson_batch<T: Serialize>(
    op_prefix: &str,
    meta: &Value,
    items: &[T],
    summary: &Value,
) -> anyhow::Result<()> {
    let stdout = std::io::stdout();
    let mut sink =
        maint_core::NdjsonWriterSink::new(stdout.lock(), maint_core::new_op_id(op_prefix));
    sink.emit_frame_value(maint_core::StreamFrameKind::Meta, meta)?;
    for item in items {
        maint_core::emit_typed_frame(&mut sink, maint_core::StreamFrameKind::Item, item)?;
    }
    sink.emit_frame_value(maint_core::StreamFrameKind::Summary, summary)?;
    sink.flush()?;
    Ok(())
}

#[must_use]
pub(crate) fn args_want_stream(args: &[String]) -> bool {
    args.iter().any(|a| a == "--stream")
}

/// Detect before full CLI parsing whether caller requested machine JSON output.
#[must_use]
pub fn args_want_json(args: &[String]) -> bool {
    let mut it = args.iter().peekable();
    while let Some(arg) = it.next() {
        if arg == "--agent-summary" || arg == "--stream" {
            return true;
        }
        if arg == "--format" {
            if let Some(next) = it.peek()
                && (next.eq_ignore_ascii_case("json") || next.eq_ignore_ascii_case("jsonl"))
            {
                return true;
            }
        } else if let Some(val) = arg.strip_prefix("--format=")
            && (val.eq_ignore_ascii_case("json") || val.eq_ignore_ascii_case("jsonl"))
        {
            return true;
        }
    }
    false
}

/// Emit a typed redacted error (`maint.stream.v1` error frame when `--stream` is active, JSON envelope when machine mode requested, plain text otherwise).
#[must_use]
pub(crate) fn emit_cli_error_with_stream(
    err: &anyhow::Error,
    wants_json: bool,
    wants_stream: bool,
) -> i32 {
    if wants_stream {
        let me_owned;
        let me_ref = if let Some(me) = err.downcast_ref::<MaintError>() {
            me
        } else {
            me_owned = MaintError::InvalidConfig(err.to_string());
            &me_owned
        };
        let stdout = std::io::stdout();
        let mut sink = maint_core::NdjsonWriterSink::new(
            stdout.lock(),
            maint_core::new_op_id(maint_core::strings::OP_PREFIX_ERR),
        );
        if maint_core::emit_stream_error(&mut sink, me_ref).is_ok() && sink.flush().is_ok() {
            return me_ref.exit_code();
        }
    }
    emit_cli_error(err, wants_json)
}

/// Emit a typed redacted error (JSON envelope when machine mode requested, plain text otherwise) and return semantic exit code.
#[must_use]
pub(crate) fn emit_cli_error(err: &anyhow::Error, wants_json: bool) -> i32 {
    let env = maint_protocol::build_redacted_error_envelope(
        err.downcast_ref::<MaintError>(),
        || err.to_string(),
        maint_core::config::catalog::HINT_INSPECT_RUNTIME_LOGS,
    );
    if wants_json {
        if let Ok(js) = serde_json::to_string(&env) {
            println!("{js}");
        } else {
            maint_core::redaction::write_sanitized_stderr_line("maint error: ", &env.message);
        }
    } else {
        let prefix = format!("maint error [{}]: ", env.error_code);
        maint_core::redaction::write_sanitized_stderr_line(&prefix, &env.message);
    }
    env.exit_code
}

/// Emit `MaintErrorEnvelope` for argument/parse errors with exit code `30`.
#[must_use]
pub(crate) fn emit_parse_error(msg: &str, wants_json: bool) -> i32 {
    let env = maint_protocol::build_parse_error_envelope(msg);
    if wants_json {
        if let Ok(js) = serde_json::to_string(&env) {
            println!("{js}");
        }
    } else {
        maint_core::redaction::write_sanitized_stderr_line("", &env.message);
    }
    maint_core::config::catalog::EXIT_CODE_INVALID_ARGS
}

fn command_tier(name: &str) -> &'static str {
    maint_protocol::lookup_cli_operation(name, None).map_or(
        maint_core::config::catalog::ACCESS_TIER_ELEVATED_SYSTEM,
        |op| op.cli_tier_label,
    )
}

pub fn subcommand_tier(parent: &str, sub: &str) -> &'static str {
    if let Some(op) = maint_protocol::lookup_cli_operation(parent, Some(sub))
        && op.cli_subcommand.is_some()
    {
        return op.cli_tier_label;
    }
    command_tier(parent)
}

/// Return machine-readable schema metadata derived directly from static `CmdSpec` tables (zero drift).
#[must_use]
pub fn build_cli_schema(cmd_filter: Option<&str>) -> Value {
    let exit_codes = maint_protocol::canonical_exit_codes_json();
    let global_flags: Vec<String> = crate::args::GLOBAL_ARGS
        .iter()
        .map(crate::parser::ArgSpec::schema_spec)
        .collect();
    let global_flag_details: Vec<Value> = crate::args::GLOBAL_ARGS
        .iter()
        .map(crate::parser::ArgSpec::schema_json)
        .collect();
    let all_commands: Vec<Value> = crate::args::ROOT_SUBCOMMANDS
        .iter()
        .map(|sc| {
            let mut args = Vec::new();
            let sub_details: Vec<Value> = sc
                .subcommands
                .iter()
                .map(|sub| {
                    let sub_args: Vec<String> = sub
                        .args
                        .iter()
                        .map(crate::parser::ArgSpec::schema_spec)
                        .collect();
                    let sub_arg_details: Vec<Value> = sub
                        .args
                        .iter()
                        .map(crate::parser::ArgSpec::schema_json)
                        .collect();
                    json!({
                        "name": sub.name,
                        "tier": subcommand_tier(sc.name, sub.name),
                        "args": sub_args,
                        "argDetails": sub_arg_details,
                        "summary": sub.about,
                    })
                })
                .collect();
            let sub_names: Vec<&str> = sub_details
                .iter()
                .filter_map(|v| v.get("name").and_then(Value::as_str))
                .collect();
            if !sub_names.is_empty() {
                args.push(format!("<{}>", sub_names.join("|")));
            }
            for a in sc.args {
                args.push(a.schema_spec());
            }
            let arg_details: Vec<Value> = sc
                .args
                .iter()
                .map(crate::parser::ArgSpec::schema_json)
                .collect();
            let mut obj = json!({
                "name": sc.name,
                "tier": command_tier(sc.name),
                "args": args,
                "argDetails": arg_details,
                "summary": sc.about,
            });
            if !sub_details.is_empty()
                && let Some(m) = obj.as_object_mut()
            {
                m.insert("subcommands".to_owned(), Value::Array(sub_details));
            }
            obj
        })
        .collect();

    let error_envelope_schema = maint_protocol::canonical_error_envelope_schema_json();

    let open_bus_routes: Vec<&'static str> = maint_protocol::OPEN_BUS_ROUTES
        .iter()
        .map(|r| r.path)
        .collect();
    let open_bus = json!({
        "schema": "maint.telemetry.open_bus.v1",
        "httpRoutes": open_bus_routes,
        "namedPipe": maint_core::config::catalog::default_digest_ipc_endpoint(),
        "cloudEventTypes": maint_protocol::OPEN_BUS_CLOUD_EVENT_TYPES,
    });
    if let Some(needle) = cmd_filter.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = needle.to_ascii_lowercase();
        let matched: Vec<Value> = all_commands
            .into_iter()
            .filter(|c| {
                c.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| n.eq_ignore_ascii_case(&lower) || n.contains(&lower))
            })
            .collect();
        return json!({
            "schemaVersion": 1,
            "filter": needle,
            "exitCodes": exit_codes,
            "globalFlags": global_flags,
            "globalFlagDetails": global_flag_details,
            "errorEnvelopeSchema": error_envelope_schema,
            "openBus": open_bus,
            "commands": matched,
        });
    }

    json!({
        "schemaVersion": 1,
        "exitCodes": exit_codes,
        "globalFlags": global_flags,
        "globalFlagDetails": global_flag_details,
        "errorEnvelopeSchema": error_envelope_schema,
        "openBus": open_bus,
        "commands": all_commands,
    })
}
