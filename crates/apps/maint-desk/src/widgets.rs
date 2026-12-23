//! Shared widget wrappers for consistent Maint Desk styling.

use iced::widget::button::{self, Button};
use iced::{Element, Theme};

/// Corner radius for every desktop button (Iced's default primary radius is 2 px).
pub const BUTTON_RADIUS: f32 = 10.0;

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
}
