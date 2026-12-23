//! Reports/logs view: selectable telemetry categories with pretty JSON detail.

use crate::app::{MaintDesk, Message};
use crate::backend::TelemetryKind;
use crate::pages::m0::state::UiLanguage;
use crate::widgets::rounded_button as button;
use iced::widget::{column, container, row, scrollable, text};
use iced::{Element, Fill};
use serde_json::Value;

fn t(language: UiLanguage, english: &'static str, chinese: &'static str) -> &'static str {
    if language.is_chinese() {
        chinese
    } else {
        english
    }
}

fn kind_label(kind: TelemetryKind, language: UiLanguage) -> &'static str {
    match kind {
        TelemetryKind::Digest => t(language, "Digest", "摘要"),
        TelemetryKind::Logs => t(language, "Logs", "日志"),
        TelemetryKind::StorageReclaim => t(language, "Storage reclaim", "存储回收"),
        TelemetryKind::MemoryFileCache => t(language, "Memory / file cache", "内存 / 文件缓存"),
        TelemetryKind::Sessions => t(language, "Sessions", "会话"),
    }
}

fn compact(value: &Value) -> String {
    value.to_string()
}

fn report_summary(kind: TelemetryKind, payload: &Value) -> Vec<String> {
    let Some(object) = payload.as_object() else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    let keys: &[&str] = match kind {
        TelemetryKind::Digest => &["ok", "generatedAtUtc", "schemaVersion", "window"],
        TelemetryKind::Logs => &[
            "ok",
            "triageVerdict",
            "totalMatchedEvents",
            "warnErrorCount",
            "uniqueClustersCount",
            "windowHours",
            "schemaVersion",
        ],
        TelemetryKind::StorageReclaim => &["ok", "summary"],
        TelemetryKind::MemoryFileCache => &["ok", "healthy", "verdict", "hours"],
        TelemetryKind::Sessions => &["ok", "total", "count", "schemaVersion"],
    };
    for key in keys {
        let Some(value) = object.get(*key) else {
            continue;
        };
        if *key == "window" {
            if let Some(label) = value.get("label").and_then(Value::as_str) {
                lines.push(format!("window: {label}"));
            }
        } else if *key == "summary" && value.is_object() {
            let count = value.as_object().map_or(0, |summary| summary.len());
            lines.push(format!("summary fields: {count}"));
        } else {
            lines.push(format!("{key}: {}", compact(value)));
        }
    }
    lines
}

pub(crate) fn view(state: &MaintDesk) -> Element<'_, Message> {
    let language = state.preferences.language;
    let mut content = column![
        text(t(language, "Reports & logs", "报告与日志")).size(28),
        text(t(
            language,
            "Read-only Maint telemetry. Reports are fetched only while this page is visible.",
            "Maint 只读遥测。只有当前页面可见时才会读取报告。"
        ))
        .size(14),
    ]
    .spacing(10);

    let mut tabs = row![].spacing(6);
    for kind in TelemetryKind::ALL {
        let label = if state.reports.selected == kind {
            format!("[{}]", kind_label(kind, language))
        } else {
            kind_label(kind, language).to_owned()
        };
        tabs = tabs.push(button(text(label)).on_press(Message::SelectReport(kind)));
    }
    content = content.push(tabs);

    let entry = state.reports.selected_entry();
    let refresh_label = t(language, "Refresh report", "刷新报告");
    let refresh = if entry.loading || !entry.gate.can_begin(std::time::Instant::now()) {
        button(refresh_label)
    } else {
        button(refresh_label).on_press(Message::RefreshReport)
    };
    content = content.push(refresh);
    content = content.push(
        text(format!(
            "{}: {}",
            t(language, "Category", "类别"),
            kind_label(state.reports.selected, language)
        ))
        .size(16),
    );

    if entry.loading {
        content = content.push(text(t(language, "Loading report...", "正在读取报告...")).size(15));
    }
    if let Some(error) = &entry.error {
        content = content.push(
            text(format!(
                "{}: {error}",
                t(language, "Last error", "上次错误")
            ))
            .size(15),
        );
    }
    if let Some(payload) = &entry.payload {
        let summary = report_summary(state.reports.selected, payload);
        if !summary.is_empty() {
            let mut block = column![].spacing(4);
            for line in summary {
                block = block.push(text(line).size(14));
            }
            content = content.push(block);
        }
        let pretty = maint_core::to_pretty_json(payload)
            .unwrap_or_else(|error| format!("failed to render report: {error}"));
        content = content.push(text(pretty).size(13));
    } else if !entry.loading && entry.error.is_none() {
        content = content.push(
            text(t(
                language,
                "No report loaded yet. Use Refresh to request the selected category.",
                "尚未加载报告。点击刷新请求所选类别。",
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
