//! Task-Manager-style hardware performance dashboard: one selected block and one live chart.

use crate::app::{MaintDesk, Message};
use crate::backend::{HardwareMetric, HardwareSnapshot};
use crate::pages::dashboard::chart::{CHART_WINDOW, HardwareChart};
use crate::pages::m0::state::{UiLanguage, UiTheme};
use crate::widgets::rounded_button as button;
use iced::widget::{canvas, column, container, row, scrollable, text};
use iced::{Color, Element, Fill, Length};
use std::time::Instant;

fn t(language: UiLanguage, english: &'static str, chinese: &'static str) -> &'static str {
    if language.is_chinese() {
        chinese
    } else {
        english
    }
}

fn metric_label(metric: HardwareMetric, language: UiLanguage) -> &'static str {
    match metric {
        HardwareMetric::Cpu => t(language, "CPU", "处理器"),
        HardwareMetric::Gpu => t(language, "GPU", "显卡"),
        HardwareMetric::Memory => t(language, "Memory", "内存"),
        HardwareMetric::Disk => t(language, "Disk", "磁盘"),
    }
}

fn accent(metric: HardwareMetric) -> Color {
    match metric {
        HardwareMetric::Cpu => Color::from_rgb(0.28, 0.72, 1.0),
        HardwareMetric::Gpu => Color::from_rgb(0.77, 0.51, 0.98),
        HardwareMetric::Memory => Color::from_rgb(0.34, 0.79, 0.46),
        HardwareMetric::Disk => Color::from_rgb(1.0, 0.67, 0.25),
    }
}

fn format_for(metric: HardwareMetric, value: Option<f32>, language: UiLanguage) -> String {
    match (metric, value) {
        (HardwareMetric::Cpu | HardwareMetric::Gpu, Some(value)) => format!("{value:.1} %"),
        (HardwareMetric::Memory | HardwareMetric::Disk, Some(value)) => {
            format!("{value:.1} GiB")
        }
        (_, None) => t(language, "N/A", "不可用").to_owned(),
    }
}

fn block_summary(
    snapshot: &HardwareSnapshot,
    metric: HardwareMetric,
    language: UiLanguage,
) -> String {
    match metric {
        HardwareMetric::Cpu => {
            let name = if snapshot.cpu_name.is_empty() {
                "CPU".to_owned()
            } else {
                snapshot.cpu_name.clone()
            };
            format!(
                "{name}\n{}: {} / {} | {} MHz",
                t(language, "cores", "核心"),
                snapshot.cpu_cores,
                snapshot.cpu_logical,
                snapshot.cpu_max_mhz
            )
        }
        HardwareMetric::Gpu => {
            let name = if snapshot.gpu_name.is_empty() {
                t(language, "NVML unavailable", "NVML 不可用")
            } else {
                snapshot.gpu_name.as_str()
            };
            format!(
                "{name}\n{}: {} | {}: {}",
                t(language, "Temp", "温度"),
                format_optional(snapshot.gpu_temp_c, "°C", language),
                t(language, "Power", "功耗"),
                format_optional(snapshot.gpu_power_w, "W", language)
            )
        }
        HardwareMetric::Memory => model_with_details(
            &snapshot.memory_name,
            format!(
                "{}: {} / {} | {}: {}",
                t(language, "Used", "已用"),
                format_optional(snapshot.memory_used_gib, "GiB", language),
                format_optional(snapshot.memory_total_gib, "GiB", language),
                t(language, "Commit", "提交"),
                format_optional(snapshot.memory_commit_pct, "%", language)
            ),
        ),
        HardwareMetric::Disk => model_with_details(
            &snapshot.disk_name,
            format!(
                "{}: {} / {} | {}: {}",
                t(language, "Used", "已用"),
                format_optional(snapshot.disk_used_gib, "GiB", language),
                format_optional(snapshot.disk_total_gib, "GiB", language),
                t(language, "Free", "可用"),
                format_optional(snapshot.disk_free_gib, "GiB", language)
            ),
        ),
    }
}

fn model_with_details(model: &str, details: String) -> String {
    if model.trim().is_empty() {
        details
    } else {
        format!("{model}\n{details}")
    }
}

fn hardware_model(snapshot: Option<&HardwareSnapshot>, metric: HardwareMetric) -> Option<&str> {
    let model = match metric {
        HardwareMetric::Cpu => snapshot?.cpu_name.as_str(),
        HardwareMetric::Gpu => snapshot?.gpu_name.as_str(),
        HardwareMetric::Memory => snapshot?.memory_name.as_str(),
        HardwareMetric::Disk => snapshot?.disk_name.as_str(),
    };
    (!model.trim().is_empty()).then_some(model)
}

fn format_optional(value: Option<f32>, unit: &str, language: UiLanguage) -> String {
    value.map_or_else(
        || t(language, "N/A", "不可用").to_owned(),
        |value| format!("{value:.1} {unit}"),
    )
}

pub(crate) fn view(state: &MaintDesk) -> Element<'_, Message> {
    let language = state.preferences.language;
    let selected = state.hardware.selected;
    let dark = state.preferences.theme == UiTheme::Dark;
    let now = Instant::now();
    let points = state.hardware.series(selected);
    let visible_points: Vec<(Instant, f32)> = points
        .iter()
        .copied()
        .filter(|(at, _)| now.saturating_duration_since(*at) <= CHART_WINDOW)
        .collect();
    let latest = state.hardware.latest_value(selected);
    let maximum = visible_points
        .iter()
        .map(|(_, value)| *value)
        .fold(0.0_f32, f32::max);
    let average = if visible_points.is_empty() {
        None
    } else {
        Some(
            visible_points.iter().map(|(_, value)| *value).sum::<f32>()
                / visible_points.len() as f32,
        )
    };
    let y_max = if matches!(selected, HardwareMetric::Cpu | HardwareMetric::Gpu) {
        100.0
    } else {
        let capacity = state
            .hardware
            .latest
            .as_ref()
            .and_then(|snapshot| match selected {
                HardwareMetric::Memory => snapshot.memory_total_gib,
                HardwareMetric::Disk => snapshot.disk_total_gib,
                HardwareMetric::Cpu | HardwareMetric::Gpu => None,
            });
        capacity.unwrap_or_else(|| (maximum * 1.15).max(1.0))
    };

    let mut left = column![].spacing(8);
    for metric in HardwareMetric::ALL {
        let value = state.hardware.latest_value(metric);
        let selected_marker = if metric == selected { "● " } else { "" };
        let label = format!("{selected_marker}{}", metric_label(metric, language));
        let value_text = format_for(metric, value, language);
        let mut block_content = column![text(label).size(18), text(value_text).size(22)].spacing(4);
        if let Some(model) = hardware_model(state.hardware.latest.as_ref(), metric) {
            block_content = block_content.push(text(model).size(11));
        }
        let block = button(container(block_content).padding(10).width(Fill))
            .on_press(Message::SelectHardware(metric))
            .width(Fill);
        left = left.push(block);
    }

    let mut right = column![
        text(format!(
            "{} {}",
            metric_label(selected, language),
            t(language, "performance", "性能")
        ))
        .size(26),
        text(format!(
            "{}: {} | {}: {} | {}: {}",
            t(language, "Now", "当前"),
            format_for(selected, latest, language),
            t(language, "Peak", "峰值"),
            format_for(selected, (maximum > 0.0).then_some(maximum), language),
            t(language, "Average", "平均"),
            format_for(selected, average, language)
        ))
        .size(15),
    ]
    .spacing(8);

    if state.hardware.running {
        right = right.push(
            canvas(HardwareChart {
                points: visible_points,
                now,
                y_max,
                accent: accent(selected),
                dark,
            })
            .width(Fill)
            .height(Length::Fixed(330.0)),
        );
    } else {
        right = right.push(
            text(t(
                language,
                "Maint Desk is minimized; hardware sampling is paused.",
                "Maint Desk 已最小化，硬件采样已暂停。",
            ))
            .size(16),
        );
    }

    if let Some(snapshot) = &state.hardware.latest {
        right = right.push(text(block_summary(snapshot, selected, language)).size(14));
    }
    right = right.push(
        text(format!(
            "{}: {} | {}",
            t(language, "Samples", "样本"),
            state.hardware.sample_count(),
            t(
                language,
                "1 sample/second while not minimized",
                "未最小化时每秒 1 个样本"
            )
        ))
        .size(13),
    );

    let mut content = column![
        text(t(language, "Performance", "性能监控")).size(28),
        text(t(
            language,
            "Local hardware observations update while Maint Desk is open and not minimized.",
            "Maint Desk 打开且未最小化时，本地硬件观测会持续更新。",
        ))
        .size(14),
        row![left.width(Length::Fixed(230.0)), right].spacing(18),
    ]
    .spacing(10);

    let mut audit_line = format!(
        "{}: {}",
        t(language, "Quick audit", "Quick 审计"),
        state.dashboard.audit.as_ref().map_or_else(
            || t(language, "not loaded yet", "尚未加载").to_owned(),
            |audit| format!(
                "{} | {} {} | {:.2}s",
                audit.verdict,
                t(language, "constraints", "约束"),
                audit.constraints_passed,
                audit.duration_sec
            ),
        )
    );
    if let Some(error) = &state.dashboard.error {
        audit_line.push_str(&format!(" | {}: {error}", t(language, "Error", "错误")));
    }
    content = content.push(text(audit_line).size(14));
    if let Some(_audit) = &state.dashboard.audit {
        content = content.push(
            text(format!(
                "{}: {}",
                t(language, "Audit timestamp", "审计时间"),
                state
                    .dashboard
                    .audit
                    .as_ref()
                    .map_or("", |audit| audit.timestamp.as_str())
            ))
            .size(13),
        );
    }
    let refresh_label = t(language, "Refresh Quick audit", "刷新 Quick 审计");
    content = content.push(button(refresh_label).on_press(Message::RefreshDashboard));

    container(scrollable(content))
        .padding(28)
        .width(Fill)
        .height(Fill)
        .into()
}
