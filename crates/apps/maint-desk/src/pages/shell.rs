//! Application shell: top navigation plus the selected page view.

use crate::app::{MaintDesk, Message};
use crate::pages::m0::state::PageId;
use crate::pages::{dashboard, m0, onboarding, reports, settings};
use crate::widgets::rounded_button as button;
use iced::widget::{column, container, row, text};
use iced::{Element, Fill};

fn page_label(page: PageId, chinese: bool) -> &'static str {
    match (page, chinese) {
        (PageId::Dashboard, false) => "Dashboard",
        (PageId::Dashboard, true) => "表盘",
        (PageId::Reports, false) => "Reports / Logs",
        (PageId::Reports, true) => "报告 / 日志",
        (PageId::Onboarding, false) => "Setup",
        (PageId::Onboarding, true) => "首次向导",
        (PageId::Settings, false) => "Settings",
        (PageId::Settings, true) => "设置",
        (PageId::M0, false) => "Engine / Tools",
        (PageId::M0, true) => "引擎 / 工具",
    }
}

pub(crate) fn view(state: &MaintDesk) -> Element<'_, Message> {
    let chinese = state.preferences.language.is_chinese();
    let mut navigation = row![].spacing(6);
    for page in [
        PageId::Dashboard,
        PageId::Reports,
        PageId::Settings,
        PageId::Onboarding,
        PageId::M0,
    ] {
        let label = if state.preferences.last_page == page {
            format!("[{}]", page_label(page, chinese))
        } else {
            page_label(page, chinese).to_owned()
        };
        navigation = navigation.push(button(text(label)).on_press(Message::Navigate(page)));
    }

    let page: Element<'_, Message> = match state.preferences.last_page {
        PageId::Dashboard => dashboard::view::view(state),
        PageId::Reports => reports::view::view(state),
        PageId::Settings => settings::view::view(state),
        PageId::Onboarding => onboarding::view::view(state),
        PageId::M0 => m0::view::view(state),
    };

    column![container(navigation).padding([12, 20]).width(Fill), page]
        .width(Fill)
        .height(Fill)
        .into()
}
