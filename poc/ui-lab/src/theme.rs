// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! The colors of the design system: light, dark, and the colors of a Windows contrast theme.

/// `0xRRGGBB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Color(pub u32);

impl Color {
    pub fn channel(self, shift: u32) -> u8 {
        (self.0 >> shift).to_le_bytes()[0]
    }

    /// This color with a share of another one; 0 keeps it, 1 replaces it.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a mix of two bytes is a byte"
    )]
    pub fn mix(self, other: Color, share: f32) -> Color {
        Color([16, 8, 0].into_iter().fold(0, |mixed, shift| {
            let (from, to) = (
                f32::from(self.channel(shift)),
                f32::from(other.channel(shift)),
            );
            mixed | (((from + (to - from) * share).round() as u32) << shift)
        }))
    }

    /// Contrast between two colors after WCAG 2.2, from 1 to 21.
    pub fn contrast(self, other: Color) -> f32 {
        let (a, b) = (self.luminance(), other.luminance());
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    fn luminance(self) -> f32 {
        [(16, 0.2126), (8, 0.7152), (0, 0.0722)]
            .into_iter()
            .map(|(shift, weight)| {
                let value = f32::from(self.channel(shift)) / 255.0;
                let linear = if value <= 0.040_45 {
                    value / 12.92
                } else {
                    ((value + 0.055) / 1.055).powf(2.4)
                };
                linear * weight
            })
            .sum()
    }
}

/// The meaning of an icon color; each has a strong and a light version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Hue {
    Green,
    Red,
    Amber,
    Blue,
    Yellow,
    Violet,
    Gray,
}

impl Hue {
    pub fn from_letter(letter: &str) -> Option<Hue> {
        Some(match letter {
            "g" => Hue::Green,
            "r" => Hue::Red,
            "a" => Hue::Amber,
            "b" => Hue::Blue,
            "y" => Hue::Yellow,
            "v" => Hue::Violet,
            "n" => Hue::Gray,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Palette {
    pub background: Color,
    pub surface: Color,
    pub raised: Color,
    pub text: Color,
    pub muted: Color,
    pub line: Color,
    pub control: Color,
    pub accent: Color,
    pub on_accent: Color,
    pub accent_soft: Color,
    pub stop: Color,
    pub pause: Color,
    pub pause_soft: Color,
    /// Color of all text on a selected row, when it is not the usual one.
    pub on_selected: Option<Color>,
    /// Strong and light color per [`Hue`].
    hues: [(Color, Color); 7],
}

impl Palette {
    pub fn hue(&self, hue: Hue) -> (Color, Color) {
        self.hues[hue as usize]
    }

    pub fn light() -> Palette {
        Palette {
            background: Color(0xED_F0_F3),
            surface: Color(0xFB_FC_FD),
            raised: Color(0xFF_FF_FF),
            text: Color(0x14_19_1F),
            muted: Color(0x52_5C_67),
            line: Color(0xD3_D9_DF),
            control: Color(0x7C_87_92),
            accent: Color(0x0A_5A_78),
            on_accent: Color(0xFF_FF_FF),
            accent_soft: Color(0xDD_EB_F1),
            stop: Color(0xA9_3A_1C),
            pause: Color(0x7A_52_00),
            pause_soft: Color(0xF6_EB_D2),
            on_selected: None,
            hues: [
                (Color(0x1B_7F_45), Color(0xC6_EB_D3)),
                (Color(0xB8_35_1A), Color(0xFB_D5_CB)),
                (Color(0x87_5B_00), Color(0xFF_DF_95)),
                (Color(0x0F_64_94), Color(0xC5_E4_F5)),
                (Color(0x8F_62_00), Color(0xFF_D7_68)),
                (Color(0x6A_4B_B5), Color(0xDF_D5_F7)),
                (Color(0x56_61_6C), Color(0xDD_E3_E8)),
            ],
        }
    }

    pub fn dark() -> Palette {
        Palette {
            background: Color(0x14_18_1C),
            surface: Color(0x1A_1E_23),
            raised: Color(0x22_27_2D),
            text: Color(0xE9_ED_F0),
            muted: Color(0xA3_AE_B8),
            line: Color(0x2F_36_3D),
            control: Color(0x74_80_8B),
            accent: Color(0x7C_C6_E0),
            on_accent: Color(0x10_13_17),
            accent_soft: Color(0x1C_35_41),
            stop: Color(0xFF_92_73),
            pause: Color(0xF0_BE_5E),
            pause_soft: Color(0x36_2B_14),
            on_selected: None,
            hues: [
                (Color(0x62_D1_91), Color(0x1D_46_30)),
                (Color(0xFF_8B_6E), Color(0x57_26_1A)),
                (Color(0xF0_BE_5E), Color(0x4D_3A_10)),
                (Color(0x74_C0_EA), Color(0x1A_42_5A)),
                (Color(0xF2_C5_52), Color(0x5E_48_12)),
                (Color(0xBB_A6_F5), Color(0x3C_31_60)),
                (Color(0xA9_B4_BE), Color(0x35_3D_45)),
            ],
        }
    }

    /// Only the colors that the user chose for their contrast theme. Shapes and words carry the state.
    pub fn contrast(system: &SystemColors) -> Palette {
        Palette {
            background: system.window,
            surface: system.window,
            raised: system.button,
            text: system.text,
            muted: system.text,
            line: system.text,
            control: system.text,
            accent: system.highlight,
            on_accent: system.on_highlight,
            accent_soft: system.highlight,
            stop: system.text,
            pause: system.text,
            pause_soft: system.window,
            on_selected: Some(system.on_highlight),
            hues: [(system.text, system.window); 7],
        }
    }
}

/// The colors that Windows names for programs in a contrast theme.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemColors {
    pub window: Color,
    pub text: Color,
    pub button: Color,
    pub highlight: Color,
    pub on_highlight: Color,
}

impl SystemColors {
    /// Stands in for a contrast theme where the one of the user must not be changed.
    pub fn example() -> SystemColors {
        SystemColors {
            window: Color(0x00_00_00),
            text: Color(0xFF_FF_FF),
            button: Color(0x00_00_00),
            highlight: Color(0x1A_EB_FF),
            on_highlight: Color(0x00_00_00),
        }
    }
}
