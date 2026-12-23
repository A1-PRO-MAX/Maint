//! Debug page for running a fixed whitelist of read-only `maint.exe` subcommands.

use crate::app::{MaintDesk, Message};
use crate::backend::DebugCommand;
use crate::pages::m0::state::UiLanguage;
use crate::widgets::rounded_button as button;
use iced::widget::{column, container, row, scrollable, text};
use iced::{Element, Fill};

fn t(language: UiLanguage, english: &'static str, chinese: &'static str) -> &'static str {
    if language.is_chinese() {
        chinese
    } else {
        english
    }
}

fn command_label(command: DebugCommand, language: UiLanguage) -> &'static str {
    match command {
        DebugCommand::Capabilities => t(language, "Capabilities", "能力"),
        DebugCommand::Schema => t(language, "CLI schema", "CLI 契约"),
        DebugCommand::QuickAudit => t(language, "Quick audit", "Quick 审计"),
        DebugCommand::ConfigValidate => t(language, "Config validate", "配置校验"),
        DebugCommand::ConfigDoctor => t(language, "Config doctor", "配置诊断"),
    }
}

pub(crate) fn view(state: &MaintDesk) -> Element<'_, Message> {
    let language = state.preferences.language;
    let mut content = column![
        text(t(language, "CLI diagnostics", "CLI 调试")).size(28),
        text(t(
            language,
            "Run one of the fixed read-only maint.exe subcommands. Extra arguments and mutating commands are not accepted.",
            "运行固定的只读 maint.exe 子命令；不接受额外参数或修改类命令。",
        ))
        .size(14),
    ]
    .spacing(10);

    let mut choices = row![].spacing(6);
    for command in DebugCommand::ALL {
        let base = command_label(command, language);
        let label = if state.debug.selected == Some(command) && state.debug.loading {
            format!("[{base}]")
        } else {
            base.to_owned()
        };
        choices = choices.push(button(text(label)).on_press(Message::RunDebugCommand(command)));
    }
    content = content.push(choices);
    content = content.push(
        text(format!(
            "{}: {}",
            t(language, "Selected command", "当前命令"),
            state.debug.selected.map_or_else(
                || t(language, "none", "未选择").to_owned(),
                |command| { command_label(command, language).to_owned() }
            )
        ))
        .size(15),
    );
    if state.debug.loading {
        content =
            content.push(text(t(language, "Running command...", "正在运行子命令...")).size(15));
    }
    if let Some(error) = &state.debug.error {
        content = content.push(text(format!("{}: {error}", t(language, "Error", "错误"))).size(15));
    }
    if let Some(output) = &state.debug.output {
        content = content.push(
            text(format!(
                "{}: exit={} ok={}",
                t(language, "Result", "结果"),
                output.exit_code,
                output.ok
            ))
            .size(14),
        );
        let pretty = maint_core::to_pretty_json(&output.json)
            .unwrap_or_else(|error| format!("failed to render JSON debug output: {error}"));
        content = content.push(text(pretty).size(12));
    } else if !state.debug.loading && state.debug.error.is_none() {
        content = content.push(
            text(t(
                language,
                "Choose a command above to inspect the raw JSON result.",
                "选择上方子命令以查看原始 JSON 结果。",
            ))
            .size(15),
        );
    }

    container(scrollable(content))
        .padding(28)
        .width(Fill)
        .height(Fill)
        .into()
}
