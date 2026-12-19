use crate::line_reader::ExtractedText;
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct CopilotReqMsg<'a> {
    #[serde(borrow)]
    pub text: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct CopilotRespPart<'a> {
    #[serde(borrow)]
    pub value: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct CopilotReq<'a> {
    #[serde(borrow)]
    pub message: Option<CopilotReqMsg<'a>>,
    #[serde(borrow)]
    pub response: Option<Vec<CopilotRespPart<'a>>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct GeminiMsg<'a> {
    #[serde(borrow, rename = "type")]
    pub mtype: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub role: Option<Cow<'a, str>>,
    pub content: Option<ExtractedText>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct DesktopWholeDoc<'a> {
    #[serde(borrow)]
    pub custom_title: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub title: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub requests: Option<Vec<CopilotReq<'a>>>,
    #[serde(borrow)]
    pub messages: Option<Vec<GeminiMsg<'a>>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct DesktopMsgData<'a> {
    #[serde(borrow)]
    pub title: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub name: Option<Cow<'a, str>>,
    pub arguments: Option<Value>,
    pub content: Option<Value>,
    pub text: Option<ExtractedText>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct DesktopLine<'a> {
    #[serde(borrow)]
    pub cwd: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "parentUuid")]
    pub parent_uuid: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "parentSession")]
    pub parent_session: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "type")]
    pub rtype: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "aiTitle")]
    pub ai_title: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub role: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub name: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub arguments: Option<Cow<'a, str>>,
    pub content: Option<Value>,
    pub text: Option<ExtractedText>,
    #[serde(borrow)]
    pub message: Option<DesktopMsgData<'a>>,
    #[serde(borrow)]
    pub data: Option<DesktopMsgData<'a>>,
}
