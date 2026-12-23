//! Shared widget wrappers for consistent Maint Desk styling.

use iced::widget::button::{self, Button};
use iced::{Background, Color, Element, Theme};

/// Corner radius for every desktop button (Iced's default primary radius is 2 px).
pub const BUTTON_RADIUS: f32 = 10.0;
const WINDOW_CONTROL_CLOSE_HOVER: Color = Color::from_rgb(0.84, 0.16, 0.19);
const WINDOW_CONTROL_OTHER_HOVER: Color = Color::from_rgb(0.78, 0.80, 0.84);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowControl {
    Minimize,
    Maximize,
    Close,
}

/// Keep the built-in primary button colors/hover/disabled states and only soften the corners.
pub fn rounded_button_style(theme: &Theme, status: button::Status) -> button::Style {
    let mut style = button::primary(theme, status);
    style.border = style.border.rounded(BUTTON_RADIUS);
    style
}

/// Drop-in replacement for `iced::widget::button` with rounded corners.
pub fn rounded_button<'a, Message>(content: impl Into<Element<'a, Message>>) -> Button<'a, Message>
where
    Message: Clone + 'a,
{
    iced::widget::button(content).style(rounded_button_style)
}

/// Transparent title-bar buttons: red hover for Close, gray hover for Minimize/Maximize.
pub fn window_control_button<'a, Message>(
    label: &'a str,
    control: WindowControl,
) -> Button<'a, Message>
where
    Message: Clone + 'a,
{
    iced::widget::button(label)
        .style(move |theme, status| window_control_style(theme, status, control))
}

fn window_control_style(
    theme: &Theme,
    status: button::Status,
    control: WindowControl,
) -> button::Style {
    let palette = theme.extended_palette();
    let active_text = palette.background.base.text;
    let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
    let background = hovered.then_some({
        Background::Color(match control {
            WindowControl::Close => WINDOW_CONTROL_CLOSE_HOVER,
            WindowControl::Minimize | WindowControl::Maximize => WINDOW_CONTROL_OTHER_HOVER,
        })
    });
    let text_color = if hovered && control == WindowControl::Close {
        Color::WHITE
    } else {
        active_text
    };
    button::Style {
        background,
        text_color,
        border: iced::Border::default().rounded(BUTTON_RADIUS),
        ..button::Style::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounded_button_style_sets_all_corners() {
        let style = rounded_button_style(&Theme::Light, button::Status::Active);
        assert_eq!(style.border.radius.top_left, BUTTON_RADIUS);
        assert_eq!(style.border.radius.top_right, BUTTON_RADIUS);
        assert_eq!(style.border.radius.bottom_right, BUTTON_RADIUS);
        assert_eq!(style.border.radius.bottom_left, BUTTON_RADIUS);
    }

    #[test]
    fn window_controls_are_transparent_until_hovered() {
        let active =
            window_control_style(&Theme::Light, button::Status::Active, WindowControl::Close);
        assert!(active.background.is_none());
        let close =
            window_control_style(&Theme::Light, button::Status::Hovered, WindowControl::Close);
        let minimize = window_control_style(
            &Theme::Light,
            button::Status::Hovered,
            WindowControl::Minimize,
        );
        assert!(
            matches!(close.background, Some(Background::Color(color)) if color == WINDOW_CONTROL_CLOSE_HOVER)
        );
        assert!(
            matches!(minimize.background, Some(Background::Color(color)) if color == WINDOW_CONTROL_OTHER_HOVER)
        );
    }
}
