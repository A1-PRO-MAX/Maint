//! Settings page: theme/language and engine path controls that persist immediately.

use crate::app::{MaintDesk, Message};
use crate::pages::m0::state::{PageId, UiLanguage, UiTheme};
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
    let mut content = column![
        text(t(language, "Settings", "设置")).size(28),
        text(t(
            language,
            "Changes are saved to MaintDesk settings.json immediately.",
            "修改会立即保存到 MaintDesk 的 settings.json。",
        ))
        .size(14),
    ]
    .spacing(12);

    content = content.push(text(t(language, "Theme", "主题")).size(18));
    let mut themes = row![].spacing(6);
    for (theme, english, chinese) in [
        (UiTheme::Light, "Light", "浅色"),
        (UiTheme::Dark, "Dark", "深色"),
    ] {
        let label = t(language, english, chinese);
        let label = if state.preferences.theme == theme {
            format!("[{label}]")
        } else {
            label.to_owned()
        };
        themes = themes.push(button(text(label)).on_press(Message::SelectTheme(theme)));
    }
    content = content.push(themes);

    content = content.push(text(t(language, "Language", "语言")).size(18));
    let mut languages = row![].spacing(6);
    for (option, label) in [
        (UiLanguage::English, "English"),
        (UiLanguage::Chinese, "简体中文"),
    ] {
        let label = if state.preferences.language == option {
            format!("[{label}]")
        } else {
            label.to_owned()
        };
        languages = languages.push(button(text(label)).on_press(Message::SelectLanguage(option)));
    }
    content = content.push(languages);

    content = content.push(text(t(language, "Engine paths", "引擎路径")).size(18));
    content = content.push(
        text_input(
            t(
                language,
                "maint.exe path (optional)",
                "maint.exe 路径（可选）",
            ),
            &state.settings.engine_path_input,
        )
        .on_input(Message::SettingsEnginePathChanged)
        .padding(6),
    );
    content = content.push(
        text_input(
            t(language, "Maint home (optional)", "Maint home（可选）"),
            &state.settings.home_input,
        )
        .on_input(Message::SettingsHomeChanged)
        .padding(6),
    );
    content = content.push(
        text_input(
            t(language, "Output directory (optional)", "输出目录（可选）"),
            &state.settings.out_dir_input,
        )
        .on_input(Message::SettingsOutDirChanged)
        .padding(6),
    );
    content = content.push(
        button(t(
            language,
            "Save paths and reload worker",
            "保存路径并重载 worker",
        ))
        .on_press(Message::SaveSettingsPaths),
    );

    if let Some(message) = &state.settings.message {
        content = content.push(text(message).size(15));
    }
    if let Some(error) = &state.settings.error {
        content = content.push(text(format!("{}: {error}", t(language, "Error", "错误"))).size(15));
    }

    content = content.push(text(t(language, "Worker", "Worker")).size(18));
    content = content.push(
        row![
            button(t(language, "Reload worker", "重载 worker")).on_press(Message::ReloadWorker),
            button(t(language, "Open setup checks", "环境检查 / 首次向导"))
                .on_press(Message::Navigate(PageId::Onboarding)),
        ]
        .spacing(6),
    );

    container(scrollable(content))
        .padding(28)
        .width(Fill)
        .height(Fill)
        .into()
}
