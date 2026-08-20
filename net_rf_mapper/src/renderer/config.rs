//! Renderer configuration: antialiasing level and clear color.

/// Antialiasing level. Modeled as an enum rather than a raw sample
/// count because `wgpu` only guarantees a handful of sample counts
/// are supported across backends — an arbitrary `u32` could silently
/// request something the adapter rejects at draw time. This type
/// makes "an unsupported sample count" unrepresentable instead of
/// something that fails at runtime.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Antialiasing {
    /// No antialiasing; one sample per pixel.
    #[default]
    None,
    /// 4x multisample antialiasing.
    Msaa4x,
}

impl Antialiasing {
    pub(super) fn sample_count(self) -> u32 {
        match self {
            Antialiasing::None => 1,
            Antialiasing::Msaa4x => 4,
        }
    }
}

/// Configuration for [`State`](super::State) construction. Defaults to
/// a solid dark-blue clear color with no antialiasing — override only
/// what you need.
#[derive(Clone, Copy, Debug)]
pub struct RenderConfig {
    /// Background color the viewport is cleared to before each frame.
    pub clear_color: wgpu::Color,
    /// Antialiasing level to render with.
    pub antialiasing: Antialiasing,
}

impl Default for RenderConfig {
    fn default() -> Self {
        Self {
            clear_color: wgpu::Color {
                r: 0.1,
                g: 0.2,
                b: 0.3,
                a: 1.0,
            },
            antialiasing: Antialiasing::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_has_no_antialiasing() {
        assert_eq!(RenderConfig::default().antialiasing, Antialiasing::None);
        assert_eq!(RenderConfig::default().antialiasing.sample_count(), 1);
    }

    #[test]
    fn msaa_4x_reports_four_samples() {
        assert_eq!(Antialiasing::Msaa4x.sample_count(), 4);
    }
}
