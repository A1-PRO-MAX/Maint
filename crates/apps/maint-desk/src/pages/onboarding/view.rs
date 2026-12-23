//! First-run wizard view: probe, explicit init, validation summary, and v4 hint.

use crate::app::{MaintDesk, Message};
use crate::pages::m0::state::{PageId, UiLanguage};
use crate::pages::onboarding::state::OnboardingStatus;
use crate::widgets::rounded_button as button;
use iced::widget::{column, container, row, scrollable, text, text_input};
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
    let onboarding = &state.onboarding;
    let mut content = column![
        text(t(language, "First-run setup", "首次运行向导")).size(28),
        text(t(
            language,
            "Check Maint capabilities and configuration before using the dashboard. Paths are stored in MaintDesk settings.json; blank means Maint defaults.",
            "使用表盘前先检查 Maint 能力与配置。路径保存在 MaintDesk settings.json；留空使用 Maint 默认路径。"
        ))
        .size(14),
    ]
    .spacing(10);

    let home_placeholder = t(language, "Maint home (optional)", "Maint home（可选）");
    let out_placeholder = t(language, "Output directory (optional)", "输出目录（可选）");
    content = content.push(
        row![
            text_input(home_placeholder, &onboarding.home_input)
                .on_input(Message::OnboardingHomeChanged)
                .padding(6),
            text_input(out_placeholder, &onboarding.out_dir_input)
                .on_input(Message::OnboardingOutChanged)
                .padding(6),
        ]
        .spacing(8),
    );
    let probe_label = t(language, "Save paths and probe", "保存路径并重新探测");
    content = content.push(if onboarding.busy {
        button(probe_label)
    } else {
        button(probe_label).on_press(Message::OnboardingProbe)
    });

    if let Some(message) = &onboarding.init_message {
        content = content.push(text(message).size(15));
    }

    match &onboarding.status {
        OnboardingStatus::Checking => {
            content = content.push(
                text(t(
                    language,
                    "Probing Maint capabilities...",
                    "正在探测 Maint 能力...",
                ))
                .size(18),
            );
        }
        OnboardingStatus::Error(error) => {
            content = content.push(
                text(format!(
                    "{}: {error}",
                    t(language, "Probe failed", "探测失败")
                ))
                .size(16),
            );
        }
        OnboardingStatus::Ready(probe) => {
            content = content.push(
                text(format!(
                    "{}: {} | {}: {}",
                    t(language, "Initialized", "已初始化"),
                    if probe.initialized { "yes" } else { "no" },
                    t(language, "Maint version", "Maint 版本"),
                    probe.version
                ))
                .size(20),
            );
            content = content.push(
                text(format!(
                    "{}: {}\n{}: {}\n{}: {}",
                    t(language, "Maint home", "Maint home"),
                    if probe.maint_home.is_empty() {
                        "default"
                    } else {
                        &probe.maint_home
                    },
                    t(language, "Output directory", "输出目录"),
                    if probe.out_dir.is_empty() {
                        "default"
                    } else {
                        &probe.out_dir
                    },
                    t(language, "Platform", "平台"),
                    probe.platform
                ))
                .size(14),
            );
            if let Some(validate) = &probe.validate {
                content = content.push(
                    text(format!(
                        "{}: {} — {}",
                        t(language, "Config validate", "配置校验"),
                        if validate.ok { "OK" } else { "FAILED" },
                        validate.summary
                    ))
                    .size(15),
                );
            }
            if let Some(doctor) = &probe.doctor {
                content = content.push(
                    text(format!(
                        "{}: {} — {}",
                        t(language, "Config doctor", "配置诊断"),
                        if doctor.ok { "OK" } else { "ISSUES" },
                        doctor.summary
                    ))
                    .size(15),
                );
            }
            if !probe.degraded.is_empty() {
                content = content.push(
                    text(format!(
                        "{}:\n{}",
                        t(
                            language,
                            "Degraded or skipped capabilities",
                            "降级或跳过能力"
                        ),
                        probe.degraded.join("\n")
                    ))
                    .size(14),
                );
            }
            if probe.legacy_v4_hint {
                content = content.push(text(t(
                    language,
                    "Legacy v4 configuration hint: preview migration with `maint config migrate --from-version 4 --to-version 5`; this wizard does not run the migration automatically.",
                    "检测到旧版 v4 配置：请先用 `maint config migrate --from-version 4 --to-version 5` 预览迁移；本向导不会自动执行迁移。"
                ))
                .size(15));
            }
            if !probe.initialized {
                let init_label = t(
                    language,
                    "Initialize Maint (init --discover)",
                    "初始化 Maint（init --discover）",
                );
                content = content.push(if onboarding.busy {
                    button(init_label)
                } else {
                    button(init_label).on_press(Message::OnboardingInitialize)
                });
                content = content.push(text(t(
                    language,
                    "Initialization writes Maint config in the paths above. It runs only after you click the button.",
                    "初始化会在上述路径写入 Maint 配置，只会在你点击按钮后执行。"
                ))
                .size(13));
            } else {
                content = content.push(
                    button(t(language, "Open dashboard", "进入表盘"))
                        .on_press(Message::Navigate(PageId::Dashboard)),
                );
            }
        }
    }

    container(scrollable(content))
        .padding(28)
        .width(Fill)
        .height(Fill)
        .into()
}
