//! Canvas-drawn line chart for one selected hardware metric.

use crate::app::Message;
use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke};
use iced::{Color, Point, Rectangle, Renderer, Theme};
use std::time::{Duration, Instant};

pub const CHART_WINDOW: Duration = Duration::from_secs(60);

pub struct HardwareChart {
    pub points: Vec<(Instant, f32)>,
    pub now: Instant,
    pub y_max: f32,
    pub accent: Color,
    pub dark: bool,
}

impl canvas::Program<Message> for HardwareChart {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let size = bounds.size();
        let mut frame = Frame::new(renderer, size);
        let (background, grid) = if self.dark {
            (
                Color::from_rgb(0.075, 0.095, 0.12),
                Color::from_rgb(0.20, 0.24, 0.29),
            )
        } else {
            (
                Color::from_rgb(0.965, 0.975, 0.985),
                Color::from_rgb(0.84, 0.87, 0.90),
            )
        };
        frame.fill_rectangle(Point::ORIGIN, size, background);

        let left = 12.0;
        let right = (size.width - 12.0).max(left + 1.0);
        let top = 12.0;
        let bottom = (size.height - 12.0).max(top + 1.0);
        let width = right - left;
        let height = bottom - top;
        let grid_stroke = Stroke::default().with_color(grid).with_width(1.0);
        for row in 0..=4 {
            let y = top + height * row as f32 / 4.0;
            let line = Path::line(Point::new(left, y), Point::new(right, y));
            frame.stroke(&line, grid_stroke);
        }
        for column in 0..=6 {
            let x = left + width * column as f32 / 6.0;
            let line = Path::line(Point::new(x, top), Point::new(x, bottom));
            frame.stroke(&line, grid_stroke);
        }

        let window_secs = CHART_WINDOW.as_secs_f32();
        let y_max = self.y_max.max(1.0);
        let plotted: Vec<(f32, f32)> = self
            .points
            .iter()
            .filter_map(|(at, value)| {
                let age = self.now.saturating_duration_since(*at).as_secs_f32();
                (age <= window_secs).then(|| {
                    let x = right - age / window_secs * width;
                    let ratio = (*value / y_max).clamp(0.0, 1.0);
                    let y = bottom - ratio * height;
                    (x, y)
                })
            })
            .collect();

        if let Some((last_x, last_y)) = plotted.last().copied() {
            if plotted.len() >= 2 {
                if let Some((first_x, _)) = plotted.first().copied() {
                    let area = Path::new(|builder| {
                        builder.move_to(Point::new(first_x, bottom));
                        for (x, y) in &plotted {
                            builder.line_to(Point::new(*x, *y));
                        }
                        builder.line_to(Point::new(last_x, bottom));
                        builder.close();
                    });
                    frame.fill(
                        &area,
                        Color {
                            a: 0.13,
                            ..self.accent
                        },
                    );
                }
                let line = Path::new(|builder| {
                    if let Some((first_x, first_y)) = plotted.first().copied() {
                        builder.move_to(Point::new(first_x, first_y));
                        for (x, y) in plotted.iter().skip(1) {
                            builder.line_to(Point::new(*x, *y));
                        }
                    }
                });
                frame.stroke(
                    &line,
                    Stroke::default().with_color(self.accent).with_width(2.2),
                );
            }
            let marker = Path::circle(Point::new(last_x, last_y), 3.5);
            frame.fill(&marker, self.accent);
        }

        vec![frame.into_geometry()]
    }
}
