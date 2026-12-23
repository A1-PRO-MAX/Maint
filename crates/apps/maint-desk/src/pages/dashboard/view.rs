//! Dashboard view: read-only Quick audit summary and explicit refresh action.

use crate::app::{MaintDesk, Message};
use crate::pages::m0::state::UiLanguage;
use iced::widget::{button, column, container, scrollable, text};
use iced::{Element, Fill};

fn t(language: UiLanguage, english: &'static str, chinese: &'static str) -> &'static str {
    if language.is_chinese() {
        chinese
    } else {
        english
    }
}

pub(crate) fn view(state: &MaintDesk) -> Element<'_, Message> {
    let language = state.preferences.language;
    let mut content = column![
        text(t(language, "Quick audit dashboard", "Quick 审计表盘")).size(28),
        text(t(
            language,
            "Read-only Maint observation. Quick audit does not change configurations or files.",
            "Maint 只读观测。Quick 审计不会修改配置或文件。"
        ))
        .size(14),
    ]
    .spacing(10);

    let refresh_label = t(language, "Refresh Quick audit", "刷新 Quick 审计");
    let refresh =
        if state.dashboard.loading || !state.dashboard.gate.can_begin(std::time::Instant::now()) {
            button(refresh_label)
        } else {
            button(refresh_label).on_press(Message::RefreshDashboard)
        };
    content = content.push(refresh);

    if state.dashboard.loading {
        content = content.push(
            text(t(
                language,
                "Running Quick audit...",
                "正在执行 Quick 审计...",
            ))
            .size(16),
        );
    }
    if let Some(error) = &state.dashboard.error {
        content = content.push(
            text(format!(
                "{}: {error}",
                t(language, "Last error", "上次错误")
            ))
            .size(15),
        );
    }

    if let Some(audit) = &state.dashboard.audit {
        let mut details = column![
            text(format!(
                "{}: {}",
                t(language, "Verdict", "结论"),
                audit.verdict
            ))
            .size(24),
            text(format!(
                "{}: {} | {}: {} | {}: {:.2}s",
                t(language, "Scope", "范围"),
                audit.scope,
                t(language, "Timestamp", "时间"),
                audit.timestamp,
                t(language, "Duration", "耗时"),
                audit.duration_sec
            ))
            .size(14),
            text(format!(
                "{}: {} | {}: {:.1}%",
                t(language, "Constraints", "约束"),
                audit.constraints_passed,
                t(language, "Commit", "提交内存"),
                audit.commit_pct
            ))
            .size(14),
            text(format!(
                "{}: {:.2} GiB | {}: {:.2} GiB | {}: {:.2} GiB",
                t(language, "System free", "系统可用"),
                audit.system_free_gib,
                t(language, "Memory used", "已用内存"),
                audit.mem_used_gib,
                t(language, "Dev free", "开发盘可用"),
                audit.dev_free_gib
            ))
            .size(14),
            text(format!(
                "{}: {} | {}: {:.2} ms",
                t(language, "GPU temp", "GPU 温度"),
                audit
                    .gpu_temp_celsius
                    .map_or_else(|| "n/a".to_owned(), |value| format!("{value:.0} C")),
                t(language, "Max disk latency", "最大磁盘延迟"),
                audit.max_disk_latency_ms
            ))
            .size(14),
            text(format!(
                "{}: {} | {}: {}",
                t(language, "Zones scanned", "扫描区域"),
                if audit.zones_scanned.is_empty() {
                    "none".to_owned()
                } else {
                    audit.zones_scanned.join(", ")
                },
                t(language, "Zones cached", "缓存区域"),
                if audit.zones_cached.is_empty() {
                    "none".to_owned()
                } else {
                    audit.zones_cached.join(", ")
                }
            ))
            .size(14),
        ]
        .spacing(6);
        if !audit.anomalies.is_empty() {
            details = details.push(
                text(format!(
                    "{}: {}",
                    t(language, "Anomalies", "异常"),
                    audit.anomalies.len()
                ))
                .size(14),
            );
        }
        if !audit.next_actions.is_empty() {
            details = details.push(
                text(format!(
                    "{}: {}",
                    t(language, "Suggested next actions", "建议下一步"),
                    audit.next_actions.len()
                ))
                .size(14),
            );
        }
        content = content.push(details);
    } else if !state.dashboard.loading {
        content = content.push(
            text(t(
                language,
                "No Quick audit data yet. Use Refresh to run the read-only audit.",
                "尚无 Quick 审计数据。点击刷新运行只读审计。",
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
