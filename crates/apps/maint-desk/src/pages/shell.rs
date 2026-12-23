//! Application shell: top navigation plus the selected page view.

use crate::app::{MaintDesk, Message};
use crate::pages::m0::state::PageId;
use crate::pages::{dashboard, debug, m0, onboarding, reports, settings};
use crate::widgets::{WindowControl, rounded_button as button, window_control_button};
use iced::widget::{column, container, mouse_area, row, text};
use iced::{Alignment, Element, Fill};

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
        (PageId::Debug, false) => "Debug",
        (PageId::Debug, true) => "调试",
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
        PageId::Debug,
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
        PageId::Debug => debug::view::view(state),
        PageId::Onboarding => onboarding::view::view(state),
        PageId::M0 => m0::view::view(state),
    };

    let drag_region = mouse_area(
        container(text("Maint Desk").size(13))
            .padding([5, 10])
            .width(Fill),
    )
    .on_press(Message::DragWindow)
    .on_double_click(Message::ToggleMaximizeWindow);
    let maximize_label = "□";
    let window_controls = row![
        window_control_button("—", WindowControl::Minimize).on_press(Message::MinimizeWindow),
        window_control_button(maximize_label, WindowControl::Maximize)
            .on_press(Message::ToggleMaximizeWindow),
        window_control_button("×", WindowControl::Close).on_press(Message::CloseWindow),
    ]
    .spacing(4);
    let title_bar = container(row![drag_region, window_controls].align_y(Alignment::Center))
        .padding([10, 10])
        .width(Fill);

    column![
        title_bar,
        container(navigation).padding([8, 20]).width(Fill),
        page
    ]
    .width(Fill)
    .height(Fill)
    .into()
}
