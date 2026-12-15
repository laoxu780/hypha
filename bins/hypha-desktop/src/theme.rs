use gpui::{rgb, Hsla, WindowAppearance};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub const OPTIONS: [(Self, &'static str); 3] = [
        (Self::System, "跟随系统"),
        (Self::Light, "浅色"),
        (Self::Dark, "深色"),
    ];

    pub fn dark(self, appearance: WindowAppearance) -> bool {
        match self {
            Self::Dark => true,
            Self::Light => false,
            Self::System => matches!(
                appearance,
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            ),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub surface: Hsla,
    pub sidebar: Hsla,
    pub card: Hsla,
    pub subtle: Hsla,
    pub border: Hsla,
    pub border_strong: Hsla,
    pub text: Hsla,
    pub muted: Hsla,
    pub quiet: Hsla,
    pub accent: Hsla,
    pub accent_hover: Hsla,
    pub accent_text: Hsla,
    pub selected: Hsla,
    pub nav_hover: Hsla,
    pub nav_active: Hsla,
    pub success: Hsla,
    pub success_soft: Hsla,
    pub success_text: Hsla,
    pub warning: Hsla,
    pub warning_soft: Hsla,
    pub warning_text: Hsla,
    pub purple: Hsla,
    pub purple_soft: Hsla,
    pub danger: Hsla,
    pub danger_soft: Hsla,
    pub toggle_off: Hsla,
    pub log_bg: Hsla,
    pub log_text: Hsla,
    pub log_info: Hsla,
}

impl Palette {
    pub fn new(dark: bool) -> Self {
        let color = |light, night| Hsla::from(rgb(if dark { night } else { light }));
        let opacity = |light, night| if dark { night } else { light };
        let accent = color(0x0d9488, 0x14b8a6);
        let success = color(0x10b981, 0x34d399);
        let warning = color(0xd97706, 0xf59e0b);
        let purple = color(0x7c3aed, 0xa78bfa);
        let danger = color(0xe11d48, 0xfb7185);
        let edge = color(0x0f172a, 0xf8fafc);
        Self {
            surface: color(0xf6f8fa, 0x11161d),
            sidebar: color(0xeef2f6, 0x161c24),
            card: color(0xffffff, 0x1b222c),
            subtle: color(0xf8fafc, 0x151b23),
            border: edge.opacity(opacity(0.09, 0.08)),
            border_strong: edge.opacity(opacity(0.16, 0.15)),
            text: color(0x0f172a, 0xf1f5f9),
            muted: color(0x475569, 0x94a3b8),
            quiet: color(0x64748b, 0x64748b),
            accent,
            accent_hover: color(0x0f766e, 0x2dd4bf),
            accent_text: color(0x0f766e, 0x5eead4),
            selected: accent.opacity(opacity(0.11, 0.16)),
            nav_hover: edge.opacity(opacity(0.045, 0.05)),
            nav_active: color(0xffffff, 0xf8fafc).opacity(opacity(1., 0.09)),
            success,
            success_soft: success.opacity(opacity(0.12, 0.15)),
            success_text: color(0x047857, 0x6ee7b7),
            warning,
            warning_soft: color(0xf59e0b, 0xf59e0b).opacity(opacity(0.12, 0.14)),
            warning_text: color(0x92400e, 0xfcd34d),
            purple,
            purple_soft: purple.opacity(opacity(0.11, 0.16)),
            danger,
            danger_soft: danger.opacity(opacity(0.10, 0.14)),
            toggle_off: color(0xcbd5e1, 0x334155),
            log_bg: color(0x0f172a, 0x0b0f14),
            log_text: color(0xe2e8f0, 0xcbd5e1),
            log_info: color(0x5eead4, 0x5eead4),
        }
    }
}

pub fn ui_font() -> &'static str {
    if cfg!(target_os = "macos") {
        ".AppleSystemUIFont"
    } else if cfg!(windows) {
        "Microsoft YaHei UI"
    } else {
        "sans-serif"
    }
}

pub fn mono_font() -> &'static str {
    if cfg!(target_os = "macos") {
        "Menlo"
    } else if cfg!(windows) {
        "Consolas"
    } else {
        "monospace"
    }
}
