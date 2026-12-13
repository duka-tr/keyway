//! Panel placement: restore the remembered position only if it is still on a screen,
//! otherwise use a default that does not cover the middle of the screen (where login
//! forms usually are).

/// A screen rectangle in physical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    /// Left edge.
    pub x: i32,
    /// Top edge.
    pub y: i32,
    /// Width.
    pub width: u32,
    /// Height.
    pub height: u32,
}

impl Rect {
    fn right(&self) -> i64 {
        i64::from(self.x) + i64::from(self.width)
    }
    fn bottom(&self) -> i64 {
        i64::from(self.y) + i64::from(self.height)
    }
}

/// Minimum part of the panel's top strip that must be on a screen so the user can grab it.
const GRAB_WIDTH: i64 = 120;
const GRAB_HEIGHT: i64 = 40;

/// Whether a panel at `pos` with `width` would have its top strip on some monitor.
pub fn is_reachable(pos: (i32, i32), width: u32, monitors: &[Rect]) -> bool {
    let (x, y) = (i64::from(pos.0), i64::from(pos.1));
    let strip_right = x + i64::from(width);
    monitors.iter().any(|m| {
        let overlap = strip_right.min(m.right()) - x.max(i64::from(m.x));
        overlap >= GRAB_WIDTH && y >= i64::from(m.y) && y + GRAB_HEIGHT <= m.bottom()
    })
}

/// Default position: top-right corner of the monitor, with a margin.
pub fn default_position(monitor: Rect, size: (u32, u32), margin: u32) -> (i32, i32) {
    let x = monitor.right() - i64::from(size.0) - i64::from(margin);
    let y = i64::from(monitor.y) + i64::from(margin);
    let clamp = |v: i64| i32::try_from(v).unwrap_or(0);
    (clamp(x.max(i64::from(monitor.x))), clamp(y))
}

/// A remembered panel size limited to what fits on `monitor` (and at least `min`), so a
/// size saved on a large screen never makes the panel taller than a laptop screen.
pub fn fit_size(saved: (u32, u32), min: (u32, u32), monitor: Rect) -> (u32, u32) {
    let fit = |v: u32, lo: u32, hi: u32| v.min(hi).max(lo);
    (
        fit(saved.0, min.0, monitor.width),
        fit(saved.1, min.1, monitor.height),
    )
}

/// Remembered position if still reachable, else the default on `fallback_monitor`.
pub fn choose_position(
    saved: Option<(i32, i32)>,
    size: (u32, u32),
    monitors: &[Rect],
    fallback_monitor: Rect,
    margin: u32,
) -> (i32, i32) {
    saved
        .filter(|p| is_reachable(*p, size.0, monitors))
        .unwrap_or_else(|| default_position(fallback_monitor, size, margin))
}

/// Position of the small sign-in panel for a full panel at `full` with `full_size`: the
/// same top edge, and the edge nearer the screen side kept (the right edge for a panel in
/// the right half of `monitor`), so the panel shrinks towards where it lives.
pub fn compact_position(
    full: (i32, i32),
    full_size: (u32, u32),
    compact_size: (u32, u32),
    monitor: Rect,
) -> (i32, i32) {
    let center = i64::from(full.0) + i64::from(full_size.0) / 2;
    let screen_center = i64::from(monitor.x) + i64::from(monitor.width) / 2;
    let x = if center > screen_center {
        i64::from(full.0) + i64::from(full_size.0) - i64::from(compact_size.0)
    } else {
        i64::from(full.0)
    };
    (i32::try_from(x).unwrap_or(full.0), full.1)
}
