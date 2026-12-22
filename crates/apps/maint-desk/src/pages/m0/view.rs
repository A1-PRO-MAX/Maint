//! Pure view functions for the M0 Maint Desk page.

use crate::app::{EngineState, MaintDesk, Message};
use crate::backend::{CompatibilityReport, Discovery, ToolContract};
use crate::pages::m0::state::{ContractChanges, M0PageState, PageId, UiLanguage};
use iced::widget::{button, column, container, row, scrollable, text};
use iced::{Element, Fill};

/// Render the M0 page for the current engine state.
pub(crate) fn view(state: &MaintDesk) -> Element<'_, Message> {
    let language = state.preferences.language;
    let body: Element<'_, Message> = match state.preferences.last_page {
        PageId::M0 => match &state.engine {
            EngineState::Connecting => {
                let mut content = column![
                    text("Maint Desk").size(14),
                    text(label(
                        language,
                        "Starting the Maint engine worker...",
                        "正在启动 Maint 引擎 worker..."
                    ))
                    .size(20),
                ]
                .spacing(8);
                if let Some(last) = last_known_view(state) {
                    content = content.push(
                        text(label(
                            language,
                            "Showing the last cached discovery while refreshing",
                            "正在后台刷新，显示上次缓存发现",
                        ))
                        .size(14),
                    );
                    content = content.push(last);
                }
                content.into()
            }
            EngineState::Failed(error) => {
                let mut content = column![
                    text("Maint Desk").size(14),
                    text(label(
                        language,
                        "Maint engine unavailable",
                        "Maint 引擎不可用"
                    ))
                    .size(22),
                    text(error.clone()).size(15),
                    text(label(
                        language,
                        "Install or build Maint v5, place maint.exe next to Maint Desk, \
                         or point MAINT_EXE at it.",
                        "请安装或构建 Maint v5，将 maint.exe 放到 Maint Desk 同目录，\
                         或设置 MAINT_EXE。",
                    ))
                    .size(14),
                ]
                .spacing(10);
                if let Some(last) = last_known_view(state) {
                    content = content.push(last);
                }
                content.into()
            }
            EngineState::Incompatible { discovery, report } => {
                let heading = match discovery {
                    Some(discovery) => format!(
                        "{}: {} {}",
                        label(language, "Incompatible Maint engine", "不兼容的 Maint 引擎"),
                        discovery.server.name,
                        discovery.server.version
                    ),
                    None => label(language, "Incompatible Maint engine", "不兼容的 Maint 引擎")
                        .to_owned(),
                };
                let mut content =
                    column![text("Maint Desk").size(14), text(heading).size(22),].spacing(8);
                content = content.push(compatibility_block(report.as_ref(), language));
                if let Some(last) = last_known_view(state) {
                    content = content.push(last);
                }
                content.into()
            }
            EngineState::Ready => {
                let mut content = column![text("Maint Desk").size(14)].spacing(8);
                if state.reloading {
                    content = content.push(
                        text(label(
                            language,
                            "Reloading the Maint engine worker to load the updated binary...",
                            "正在重载 Maint 引擎 worker 以加载新版本二进制...",
                        ))
                        .size(18),
                    );
                }
                if let Some(snapshot) = &state.snapshot {
                    content = content.push(compatibility_block(&snapshot.compatibility, language));
                    if !state.reloading && snapshot.discovery.server_meta.binary_stale == Some(true)
                    {
                        content = content.push(
                        text(label(
                            language,
                            "A newer Maint binary is on disk; the worker will reload automatically.",
                            "磁盘上有更新的 Maint 二进制，worker 将自动重载。",
                        ))
                        .size(15),
                    );
                    }
                    if let Some(changes) = &state.changes
                        && let Some(block) = changes_block(changes, language)
                    {
                        content = content.push(block);
                    }
                    content = content.push(snapshot_view(
                        &snapshot.discovery,
                        &snapshot.contracts,
                        &state.page,
                        language,
                    ));
                } else if let Some(last) = last_known_view(state) {
                    content = content.push(last);
                }
                content.into()
            }
        },
    };

    container(scrollable(body))
        .padding(28)
        .width(Fill)
        .height(Fill)
        .into()
}

fn label(language: UiLanguage, english: &'static str, chinese: &'static str) -> &'static str {
    if language.is_chinese() {
        chinese
    } else {
        english
    }
}

fn last_known_view(state: &MaintDesk) -> Option<Element<'_, Message>> {
    let language = state.preferences.language;
    if let Some(snapshot) = &state.snapshot {
        let mut content = column![
            text(label(
                language,
                "Last successful discovery (not live)",
                "上次成功发现（非实时）",
            ))
            .size(18)
        ]
        .spacing(6);
        content = content.push(snapshot_view(
            &snapshot.discovery,
            &snapshot.contracts,
            &state.page,
            language,
        ));
        Some(content.into())
    } else if let Some(cached) = &state.cached {
        let mut content = column![
            text(label(
                language,
                "Last cached discovery (not live)",
                "上次缓存的发现（非实时）",
            ))
            .size(18)
        ]
        .spacing(6);
        content = content.push(snapshot_view(
            &cached.discovery,
            &cached.tools,
            &state.page,
            language,
        ));
        Some(content.into())
    } else {
        None
    }
}

fn compatibility_block(report: &CompatibilityReport, language: UiLanguage) -> Element<'_, Message> {
    let summary = if report.is_compatible() {
        let protocol = report
            .selected_protocol_version
            .as_deref()
            .unwrap_or("unknown");
        if language.is_chinese() {
            format!("契约状态：兼容 · 已选 MCP {protocol}")
        } else {
            format!("Contract status: Compatible · selected MCP {protocol}")
        }
    } else if language.is_chinese() {
        "契约状态：需要审查或升级".to_owned()
    } else {
        "Contract status: needs review or upgrade".to_owned()
    };
    let mut content = column![
        text(label(
            language,
            "Compatibility & contract changes",
            "兼容性与契约变更",
        ))
        .size(20),
        text(summary).size(15),
    ]
    .spacing(4);
    for issue in &report.issues {
        content = content.push(text(issue.to_string()).size(14));
    }
    content.into()
}

fn changes_block(changes: &ContractChanges, language: UiLanguage) -> Option<Element<'_, Message>> {
    let zh = language.is_chinese();
    let mut lines = Vec::new();
    let discovery = &changes.discovery;
    if let Some(change) = &discovery.server_version_changed {
        lines.push(if zh {
            format!("Maint 版本：{} -> {}", change.from, change.to)
        } else {
            format!("Maint version: {} -> {}", change.from, change.to)
        });
    }
    if discovery.server_name_changed {
        lines.push(label(language, "Server name changed", "服务端名称已变化").to_owned());
    }
    if discovery.protocol_versions_changed {
        lines.push(
            label(
                language,
                "Protocol version list changed",
                "协议版本列表已变化",
            )
            .to_owned(),
        );
    }
    if let Some(change) = &discovery.default_protocol_changed {
        lines.push(if zh {
            format!("默认协议：{} -> {}", change.from, change.to)
        } else {
            format!("Default protocol: {} -> {}", change.from, change.to)
        });
    }
    if discovery.capabilities_changed {
        lines.push(label(language, "Discovery capabilities changed", "发现能力已变化").to_owned());
    }
    if !discovery.extensions_added.is_empty() {
        let joined = discovery.extensions_added.join(", ");
        lines.push(if zh {
            format!("新增扩展：{joined}")
        } else {
            format!("Extensions added: {joined}")
        });
    }
    if !discovery.extensions_removed.is_empty() {
        let joined = discovery.extensions_removed.join(", ");
        lines.push(if zh {
            format!("移除扩展：{joined}")
        } else {
            format!("Extensions removed: {joined}")
        });
    }

    let tools = &changes.tools;
    if !tools.added.is_empty() {
        let joined = tools.added.join(", ");
        lines.push(if zh {
            format!("新增工具（{}）：{joined}", tools.added.len())
        } else {
            format!("Tools added ({}): {joined}", tools.added.len())
        });
    }
    if !tools.removed.is_empty() {
        let joined = tools.removed.join(", ");
        lines.push(if zh {
            format!("移除工具（{}）：{joined}", tools.removed.len())
        } else {
            format!("Tools removed ({}): {joined}", tools.removed.len())
        });
    }
    for change in &tools.changed {
        let mut kinds = Vec::new();
        if change.description_changed {
            kinds.push(label(language, "description", "描述"));
        }
        if change.schema_changed {
            kinds.push(label(language, "schema/contract", "schema/契约"));
        }
        let kind_text = kinds.join(", ");
        lines.push(if zh {
            format!("工具变更：{}（{kind_text}）", change.name)
        } else {
            format!("Tool changed: {} ({kind_text})", change.name)
        });
    }
    if lines.is_empty() {
        return None;
    }

    let mut content = column![
        text(label(
            language,
            "Changes since last successful discovery",
            "与上次成功发现的差异",
        ))
        .size(18)
    ]
    .spacing(4);
    for line in lines {
        content = content.push(text(line).size(14));
    }
    Some(content.into())
}

fn snapshot_view<'a>(
    discovery: &'a Discovery,
    tools: &'a [ToolContract],
    page: &M0PageState,
    language: UiLanguage,
) -> Element<'a, Message> {
    let total = tools.len();
    let window = page.tool_window(total);
    let page_number = page.tool_page(total);
    let page_count = page.tool_page_count(total);
    let mut content = column![
        text(format!(
            "{} {}",
            discovery.server.name, discovery.server.version
        ))
        .size(36),
        text(if language.is_chinese() {
            format!(
                "MCP {} | 无状态 stdio worker",
                discovery.default_protocol_version
            )
        } else {
            format!(
                "MCP {} | stateless stdio worker",
                discovery.default_protocol_version
            )
        })
        .size(15),
        text(if language.is_chinese() {
            format!("工具（{total}）")
        } else {
            format!("Tools ({total})")
        })
        .size(22),
    ]
    .spacing(8);
    if page_count > 1 {
        content = content.push(page_controls(page_number, page_count, language));
    }
    for tool in &tools[window] {
        content = content.push(tool_card(tool));
    }
    content.into()
}

fn page_controls<'a>(page: usize, page_count: usize, language: UiLanguage) -> Element<'a, Message> {
    let previous_label = label(language, "Previous", "上一页");
    let next_label = label(language, "Next", "下一页");
    let page_label = if language.is_chinese() {
        format!("第 {} / {} 页", page + 1, page_count)
    } else {
        format!("Page {} / {}", page + 1, page_count)
    };
    let previous = if page > 0 {
        button(previous_label).on_press(Message::ToolPagePrevious)
    } else {
        button(previous_label)
    };
    let next = if page + 1 < page_count {
        button(next_label).on_press(Message::ToolPageNext)
    } else {
        button(next_label)
    };
    row![previous, text(page_label).size(14), next]
        .spacing(8)
        .into()
}

fn tool_card(tool: &ToolContract) -> Element<'_, Message> {
    container(
        column![
            text(tool.name.as_str()).size(18),
            text(tool.description.as_str()).size(14),
        ]
        .spacing(4),
    )
    .padding(12)
    .width(Fill)
    .into()
}
