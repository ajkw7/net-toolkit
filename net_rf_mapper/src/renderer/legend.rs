//! Draws a fixed on-screen legend for the voxel color scale, so a viewer
//! can read signal strength off color without already knowing
//! `shaders/voxel.wgsl`'s formula.

use crate::voxel::map::{MAX_DBM, MIN_DBM};

const BAR_WIDTH: f32 = 18.0;
const BAR_HEIGHT: f32 = 140.0;
const STEPS: usize = 64;

/// The same mapping `shaders/voxel.wgsl`'s `fs_main` applies to a voxel's
/// normalized strength, so the legend's gradient always matches what's
/// actually rendered.
fn strength_color(s: f32) -> egui::Color32 {
    let s = s.clamp(0.0, 1.0);
    egui::Color32::from_rgb(
        (s * 255.0) as u8,
        (s * 0.25 * 255.0) as u8,
        ((1.0 - s) * 255.0) as u8,
    )
}

pub fn draw(ctx: &egui::Context) {
    egui::Area::new(egui::Id::new("signal_legend"))
        .anchor(egui::Align2::RIGHT_TOP, egui::vec2(-12.0, 12.0))
        .interactable(false)
        .show(ctx, |ui| {
            egui::Frame::popup(ui.style()).show(ui, |ui| {
                ui.label(egui::RichText::new("Signal Strength").strong());
                ui.add_space(4.0);

                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(BAR_WIDTH, BAR_HEIGHT), egui::Sense::hover());
                let painter = ui.painter();

                let step_height = rect.height() / STEPS as f32;
                for i in 0..STEPS {
                    // Top of the bar is the strongest signal (s = 1).
                    let s = 1.0 - i as f32 / (STEPS - 1) as f32;
                    let band = egui::Rect::from_min_max(
                        egui::pos2(rect.left(), rect.top() + i as f32 * step_height),
                        egui::pos2(rect.right(), rect.top() + (i + 1) as f32 * step_height),
                    );
                    painter.rect_filled(band, 0.0, strength_color(s));
                }
                painter.rect_stroke(
                    rect,
                    0.0,
                    egui::Stroke::new(1.0, egui::Color32::from_gray(60)),
                    egui::StrokeKind::Outside,
                );

                let text_color = ui.visuals().text_color();
                painter.text(
                    rect.right_top() + egui::vec2(4.0, 0.0),
                    egui::Align2::LEFT_TOP,
                    format!("{MAX_DBM:.0} dBm"),
                    egui::FontId::proportional(11.0),
                    text_color,
                );
                painter.text(
                    rect.right_bottom() + egui::vec2(4.0, 0.0),
                    egui::Align2::LEFT_BOTTOM,
                    format!("{MIN_DBM:.0} dBm"),
                    egui::FontId::proportional(11.0),
                    text_color,
                );
            });
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strength_color_matches_the_shader_at_the_extremes() {
        assert_eq!(strength_color(0.0), egui::Color32::from_rgb(0, 0, 255));
        assert_eq!(strength_color(1.0), egui::Color32::from_rgb(255, 63, 0));
    }

    #[test]
    fn strength_color_clamps_out_of_range_input() {
        assert_eq!(strength_color(-1.0), strength_color(0.0));
        assert_eq!(strength_color(2.0), strength_color(1.0));
    }
}
