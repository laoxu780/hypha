use tray_icon::Icon;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayVisualState {
    /// Connected with at least one direct link (or solo node active)
    ConnectedDirect,
    /// Connected, all active peers currently relayed
    ConnectedRelay,
    ConnectedExitNode,
    DegradedWarning,
    Connecting,
    /// Paused or daemon not running
    Disconnected,
}

/// Procedurally renders a crisp 32x32 anti-aliased RGBA Hypha mycelium-ring status icon
/// with zero external image assets so the desktop client ships as a single standalone binary.
pub fn build_tray_icon(state: TrayVisualState, update_available: bool) -> Icon {
    const SIZE: u32 = 32;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];

    let (ring_rgb, core_rgb): ([u8; 3], [u8; 3]) = match state {
        TrayVisualState::ConnectedDirect => ([24, 151, 101], [16, 185, 129]), // cyan ring + emerald core
        TrayVisualState::ConnectedRelay => ([22, 158, 165], [65, 214, 222]),
        TrayVisualState::ConnectedExitNode => ([124, 94, 232], [111, 152, 255]),
        TrayVisualState::DegradedWarning => ([56, 189, 248], [245, 158, 11]),
        TrayVisualState::Connecting => ([56, 189, 248], [140, 194, 241]),
        TrayVisualState::Disconnected => ([148, 163, 184], [100, 116, 139]), // slate gray
    };

    let cx = 15.5f32;
    let cy = 15.5f32;

    // 3 outer mycelium mesh satellite nodes at 120-degree intervals
    let satellites: [(f32, f32); 3] = [(cx, cy - 11.2), (cx - 9.7, cy + 5.6), (cx + 9.7, cy + 5.6)];

    for y in 0..SIZE {
        for x in 0..SIZE {
            let px = x as f32;
            let py = y as f32;
            let dx = px - cx;
            let dy = py - cy;
            let dist = (dx * dx + dy * dy).sqrt();

            let mut r = 0.0f32;
            let mut g = 0.0f32;
            let mut b = 0.0f32;
            let mut a = 0.0f32;

            // Outer translucent mesh ring (radius 9.5..12.5)
            let ring_delta = (dist - 10.8).abs();
            if ring_delta < 2.2 {
                let alpha = (1.0 - (ring_delta / 2.2)).clamp(0.0, 1.0) * 0.92;
                r = ring_rgb[0] as f32;
                g = ring_rgb[1] as f32;
                b = ring_rgb[2] as f32;
                a = alpha;
            }

            // 3 satellite nodes on the outer ring
            for (sx, sy) in satellites {
                let sd = ((px - sx).powi(2) + (py - sy).powi(2)).sqrt();
                if sd < 3.4 {
                    let sa = ((3.4 - sd) / 1.1).clamp(0.0, 1.0);
                    if sa > a {
                        r = ring_rgb[0] as f32;
                        g = ring_rgb[1] as f32;
                        b = ring_rgb[2] as f32;
                        a = sa;
                    }
                }
            }

            // Glowing center status core (radius 5.8)
            if dist < 6.4 && state != TrayVisualState::Connecting {
                let ca = ((6.4 - dist) / 1.2).clamp(0.0, 1.0);
                // Blend core over ring
                let inv = 1.0 - ca;
                r = core_rgb[0] as f32 * ca + r * inv;
                g = core_rgb[1] as f32 * ca + g * inv;
                b = core_rgb[2] as f32 * ca + b * inv;
                a = (ca + a * inv).clamp(0.0, 1.0);
            }

            if state == TrayVisualState::DegradedWarning {
                let badge = ((px - 25.0).powi(2) + (py - 24.0).powi(2)).sqrt();
                if badge < 6.5 {
                    [r, g, b] =
                        if (px - 25.0).abs() < 1.3 && ((21.0..=24.0).contains(&py) || py == 27.0) {
                            [255., 255., 255.]
                        } else {
                            [231., 114., 22.]
                        };
                    a = (6.5 - badge).clamp(0.0, 1.0);
                }
            }

            if state == TrayVisualState::ConnectedExitNode
                && (12.0..=21.0).contains(&px)
                && ((py - 16.0).abs() < 0.9 || (px >= 17.0 && (py - 16.0).abs() == 21.0 - px))
            {
                [r, g, b] = [255., 255., 255.];
                a = 1.;
            }
            if update_available && (px - 25.).hypot(py - 6.) < 4.5 {
                [r, g, b] = [250., 190., 46.];
                a = 1.;
            }

            let idx = ((y * SIZE + x) * 4) as usize;
            rgba[idx] = r.round().clamp(0.0, 255.0) as u8;
            rgba[idx + 1] = g.round().clamp(0.0, 255.0) as u8;
            rgba[idx + 2] = b.round().clamp(0.0, 255.0) as u8;
            rgba[idx + 3] = (a * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }

    Icon::from_rgba(rgba, SIZE, SIZE).expect("valid 32x32 RGBA icon")
}
