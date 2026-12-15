use tray_icon::Icon;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayVisualState {
    ConnectedDirect,
    ConnectedRelay,
    ConnectedExitNode,
    DegradedWarning,
    PausedOrOffline,
}

const SIZE: u32 = 32;

pub fn build_tray_icon(state: TrayVisualState, update_available: bool) -> Icon {
    Icon::from_rgba(pixels(state, update_available), SIZE, SIZE).expect("valid 32x32 RGBA icon")
}

fn pixels(state: TrayVisualState, update_available: bool) -> Vec<u8> {
    use TrayVisualState::*;
    let color = match state {
        ConnectedDirect => [16, 185, 129],
        ConnectedRelay => [34, 185, 214],
        ConnectedExitNode => [139, 92, 246],
        DegradedWarning => [217, 119, 6],
        PausedOrOffline => [148, 163, 184],
    };
    let mut rgba = Vec::with_capacity((SIZE * SIZE * 4) as usize);
    for y in 0..SIZE {
        for x in 0..SIZE {
            let (x, y) = (x as f32, y as f32);
            let (dx, dy) = (x - 15.5, y - 15.5);
            let radius = dx.hypot(dy);
            let dash = state != ConnectedRelay || (dy.atan2(dx) * 4.).sin() >= -0.2;
            let ring = if dash {
                (2.2 - (radius - 10.6).abs()).clamp(0., 1.)
            } else {
                0.
            };
            let core = if state == PausedOrOffline {
                0.
            } else {
                (4.7 - radius).clamp(0., 1.)
            };
            let mut pixel = color;
            let mut alpha = ring.max(core);
            if state == ConnectedExitNode {
                let arm = (21.0..=29.0).contains(&x) && (y - 3.5).abs() <= 1.
                    || (3.0..=11.0).contains(&y) && (x - 28.).abs() <= 1.;
                let diagonal = (19.0..=28.0).contains(&x) && (x + y - 31.5).abs() <= 1.4;
                if arm || diagonal {
                    alpha = 1.;
                }
            }
            if state == DegradedWarning && (x - 25.).hypot(y - 25.) < 5.5 {
                if (x - 25.).abs() < 1. && ((22.0..=25.0).contains(&y) || y == 28.) {
                    pixel = [255; 3];
                }
                alpha = 1.;
            }
            let update_x = if state == ConnectedExitNode { 5. } else { 26. };
            if update_available && (x - update_x).hypot(y - 5.) < 3.5 {
                pixel = [20, 184, 166];
                alpha = 1.;
            }
            rgba.extend_from_slice(&[pixel[0], pixel[1], pixel[2], (alpha * 255.).round() as u8]);
        }
    }
    rgba
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_states_are_distinct_and_update_preserves_the_center() {
        use TrayVisualState::*;
        let states = [
            ConnectedDirect,
            ConnectedRelay,
            ConnectedExitNode,
            DegradedWarning,
            PausedOrOffline,
        ];
        let icons: std::collections::HashSet<_> = states
            .into_iter()
            .map(|state| pixels(state, false))
            .collect();
        assert_eq!(icons.len(), states.len());
        let pixel = |x, y| ((y * SIZE + x) * 4) as usize;
        let center = pixel(15, 15);
        let off = pixels(PausedOrOffline, false);
        assert_eq!(off[center + 3], 0);
        for state in states {
            let original = pixels(state, false);
            let overlay = pixels(state, true);
            assert_ne!(original, overlay);
            assert_eq!(original[center..center + 4], overlay[center..center + 4]);
        }
    }
    #[test]
    fn update_badge_leaves_exit_arrow_unchanged() {
        let plain = pixels(TrayVisualState::ConnectedExitNode, false);
        let updated = pixels(TrayVisualState::ConnectedExitNode, true);
        for y in 0..12 {
            let start = ((y * SIZE + 18) * 4) as usize;
            let end = ((y + 1) * SIZE * 4) as usize;
            assert_eq!(&plain[start..end], &updated[start..end]);
        }
    }
}
