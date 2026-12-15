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
    pub border: Hsla,
    pub text: Hsla,
    pub muted: Hsla,
    pub accent: Hsla,
    pub selected: Hsla,
    pub success: Hsla,
    pub warning: Hsla,
    pub danger: Hsla,
}

impl Palette {
    pub fn new(dark: bool) -> Self {
        let colors = if dark {
            [
                0x151920, 0x1a2029, 0x202733, 0x323d4a, 0xf0f5fa, 0xa4b0bd, 0x8ab9ff, 0x293951,
                0x54d7a3, 0xf1ba63, 0xff8f97,
            ]
        } else {
            [
                0xf4f6fa, 0xebeff6, 0xffffff, 0xdce3ec, 0x192637, 0x506075, 0x245cc6, 0xdce9ff,
                0x147252, 0x895515, 0xb5263b,
            ]
        };
        let [surface, sidebar, card, border, text, muted, accent, selected, success, warning, danger] =
            colors.map(|color| Hsla::from(rgb(color)));
        Self {
            surface,
            sidebar,
            card,
            border,
            text,
            muted,
            accent,
            selected,
            success,
            warning,
            danger,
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
