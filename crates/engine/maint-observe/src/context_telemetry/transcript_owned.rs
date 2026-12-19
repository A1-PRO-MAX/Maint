use super::transcript_types::{
    ArgumentsHint, OptToolArgs, SeqCount, ToolArgsRef, ToolCallRef, ToolCallsField,
};
use serde::de::{self, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::borrow::Cow;
use std::fmt;

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct ToolCallRefOwned {
    name: Option<String>,
    args: OptToolArgsOwned,
}

#[derive(Default)]
struct OptToolArgsOwned(Option<ToolArgsOwned>);

impl<'de> Deserialize<'de> for OptToolArgsOwned {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OptToolArgsOwned;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("object or ignored")
            }
            fn visit_map<M: de::MapAccess<'de>>(
                self,
                map: M,
            ) -> Result<OptToolArgsOwned, M::Error> {
                Ok(OptToolArgsOwned(Some(ToolArgsOwned::deserialize(
                    de::value::MapAccessDeserializer::new(map),
                )?)))
            }
            fn visit_none<E: de::Error>(self) -> Result<OptToolArgsOwned, E> {
                Ok(OptToolArgsOwned(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<OptToolArgsOwned, E> {
                Ok(OptToolArgsOwned(None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<OptToolArgsOwned, E> {
                Ok(OptToolArgsOwned(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<OptToolArgsOwned, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(OptToolArgsOwned(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ToolArgsOwned {
    #[serde(rename = "Path")]
    path: Option<String>,
    #[serde(rename = "AbsolutePath")]
    abs_path: Option<String>,
    #[serde(rename = "TypeName")]
    type_name: Option<String>,
    #[serde(rename = "ServerName")]
    server_name: Option<String>,
    #[serde(rename = "ToolName")]
    tool_name: Option<String>,
    #[serde(rename = "Arguments")]
    arguments: Option<ArgumentsHint>,
    #[serde(rename = "CommandLine")]
    command_line: Option<String>,
    queries: Option<SeqCount>,
    edits: Option<SeqCount>,
    commands: Option<SeqCount>,
    paths: Option<SeqCount>,
    outlines: Option<SeqCount>,
    slices: Option<SeqCount>,
    #[serde(rename = "lineRanges")]
    line_ranges: Option<SeqCount>,
}

impl<'a> From<ToolCallRefOwned> for ToolCallRef<'a> {
    fn from(o: ToolCallRefOwned) -> Self {
        Self {
            name: o.name.map(Cow::Owned),
            args: OptToolArgs(o.args.0.map(|a| ToolArgsRef {
                path: a.path.map(Cow::Owned),
                abs_path: a.abs_path.map(Cow::Owned),
                type_name: a.type_name.map(Cow::Owned),
                server_name: a.server_name.map(Cow::Owned),
                tool_name: a.tool_name.map(Cow::Owned),
                arguments: a.arguments,
                command_line: a.command_line.map(Cow::Owned),
                queries: a.queries,
                edits: a.edits,
                commands: a.commands,
                paths: a.paths,
                outlines: a.outlines,
                slices: a.slices,
                line_ranges: a.line_ranges,
            })),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct PlannerLine<'a> {
    pub(super) input_tokens: i64,
    pub(super) cache_read_tokens: i64,
    #[serde(borrow)]
    pub(super) tool_calls: ToolCallsField<'a>,
}

#[doc(hidden)]
pub fn count_batch_tool_logical_ops(tool_name: &str, args: &Value) -> usize {
    let parsed: ArgumentsHint = maint_core::config::parse_json_value(args).unwrap_or_default();
    parsed.0.count_ops(tool_name)
}
