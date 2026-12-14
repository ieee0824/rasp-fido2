//! Experimental BCM2835 pad sensing. Units are consecutive GPIO reads,
//! not microseconds. Both edges must slow down relative to an untouched pad.
pub const LIMIT: u8 = 32;
const BINS: usize = LIMIT as usize + 1;
const WINDOW: usize = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Calibrating,
    Invalid,
    Clear,
    Between,
    Contact,
}

pub struct Sensor {
    start: u32,
    windows: u16,
    histogram: [[u16; BINS]; 2],
    group: [[u8; WINDOW]; 2],
    used: usize,
    // Upper 95th percentile of each baseline, frozen after calibration.
    baseline: Option<[u8; 2]>,
    level: Level,
}

impl Sensor {
    pub const fn new(start: u32) -> Self {
        Self {
            start,
            windows: 0,
            histogram: [[0; BINS]; 2],
            group: [[0; WINDOW]; 2],
            used: 0,
            baseline: None,
            level: Level::Calibrating,
        }
    }

    fn percentile(&self, edge: usize, percent: u32) -> u8 {
        let mut sum = 0u32;
        for (i, n) in self.histogram[edge].iter().enumerate() {
            sum += u32::from(*n);
            if sum * 100 >= percent * u32::from(self.windows) {
                return i as u8;
            }
        }
        LIMIT
    }

    pub fn sample(&mut self, now: u32, pair: Option<[u8; 2]>) -> Level {
        let Some(pair) = pair.filter(|p| p.iter().all(|&x| x <= LIMIT)) else {
            // Missing edges, shorts and floating power-up glitches are not
            // releases. Discard the entire partial window.
            self.used = 0;
            if self.baseline.is_none() {
                *self = Self::new(now);
            }
            self.level = Level::Invalid;
            return self.level;
        };
        for (i, value) in pair.into_iter().enumerate() {
            self.group[i][self.used] = value;
        }
        self.used += 1;
        if self.used < WINDOW {
            return self.level;
        }
        self.used = 0;
        let value = self.group.each_mut().map(|g| {
            g.sort_unstable();
            g[WINDOW / 2]
        });
        if let Some([a, b]) = self.baseline {
            self.level = if value[0] <= a + 1 && value[1] <= b + 1 {
                Level::Clear
            } else if value[0] >= a + 3 && value[1] >= b + 3 {
                Level::Contact
            } else {
                Level::Between
            };
        } else {
            // A stalled clock must not wrap the calibration histogram.
            if self.windows == u16::MAX {
                *self = Self::new(now);
                self.level = Level::Invalid;
                return self.level;
            }
            self.windows += 1;
            for (i, n) in value.into_iter().enumerate() {
                self.histogram[i][n as usize] += 1;
            }
            self.level = Level::Calibrating;
            if now.wrapping_sub(self.start) >= 1500 && self.windows >= 64 {
                let upper = [self.percentile(0, 95), self.percentile(1, 95)];
                // Leave margin for a measurable touch. Do not learn a noisy or
                // saturated input as a valid calibration.
                if upper
                    .iter()
                    .enumerate()
                    .any(|(i, &n)| n > LIMIT - 5 || n > self.percentile(i, 5) + 2)
                {
                    *self = Self::new(now);
                    self.level = Level::Invalid;
                } else {
                    self.baseline = Some(upper);
                }
            }
        }
        self.level
    }
}

/// A fresh, two-contact confirmation for a one-time storage migration.
/// The second contact has to last at least two seconds, followed by release.
pub fn confirm_migration(
    start: u32,
    mut sample: impl FnMut() -> (u32, Option<[u8; 2]>),
    mut indicate: impl FnMut(u32, Level),
) -> bool {
    let mut sensor = Sensor::new(start);
    let mut gesture = Gesture::new(start);
    loop {
        let (now, raw) = sample();
        if now.wrapping_sub(start) >= 30_000 {
            return false;
        }
        let level = sensor.sample(now, raw);
        indicate(now, level);
        if gesture.advance(now, level, true) {
            return true;
        }
    }
}

/// Created only after CTAP starts a fresh user-presence request.
/// No gesture is buffered while idle. Reset requires a second, longer tap.
pub(crate) struct Gesture {
    phase: u8,
    last: Level,
    since: u32,
    contact_start: u32,
    sample_time: u32,
}
impl Gesture {
    pub(crate) fn new(now: u32) -> Self {
        Self {
            phase: 0,
            last: Level::Invalid,
            since: now,
            contact_start: now,
            sample_time: now,
        }
    }
    pub(crate) fn advance(&mut self, now: u32, level: Level, reset: bool) -> bool {
        if now.wrapping_sub(self.sample_time) > 20
            || matches!(level, Level::Calibrating | Level::Invalid)
        {
            *self = Self::new(now);
        }
        self.sample_time = now;
        if level != self.last {
            self.last = level;
            self.since = now;
        }
        let elapsed = now.wrapping_sub(self.since);
        if (level == Level::Between && elapsed >= 60)
            || (matches!(self.phase, 2 | 4) && now.wrapping_sub(self.contact_start) >= 5000)
        {
            *self = Self::new(now);
            return false;
        }
        match (self.phase, level) {
            (0, Level::Clear) if elapsed >= 150 => self.phase = 1,
            (1, Level::Contact) if elapsed >= 100 => {
                self.phase = 2;
                self.contact_start = self.since;
            }
            (2, Level::Clear) if elapsed >= 100 => {
                if !reset {
                    return true;
                }
                self.phase = 3;
            }
            (3, Level::Contact) if elapsed >= 2000 => {
                self.phase = 4;
                self.contact_start = self.since;
            }
            (4, Level::Clear) if elapsed >= 100 => return true,
            _ => {}
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_needs_two_complete_intentional_touches() {
        fn confirm(down: impl Fn(u32) -> bool) -> bool {
            let mut elapsed = 0;
            let start = u32::MAX - 800;
            confirm_migration(
                start,
                || {
                    elapsed += 2;
                    (
                        start.wrapping_add(elapsed),
                        Some(if down(elapsed) { [11, 14] } else { [1, 3] }),
                    )
                },
                |_, _| {},
            )
        }
        assert!(!confirm(|_| false));
        assert!(!confirm(|t| t >= 2000));
        assert!(!confirm(|t| matches!(t,2000..2500|3500..4000)));
        assert!(!confirm(|t| matches!(t,2000..2500|3500..)));
        assert!(confirm(|t| matches!(t,2000..2500|3500..6100)));
    }

    fn feed(s: &mut Sensor, now: u32, pair: [u8; 2]) -> Level {
        for _ in 0..WINDOW {
            s.sample(now, Some(pair));
        }
        s.level
    }

    #[test]
    fn median_both_edges_and_fail_closed() {
        let mut s = Sensor::new(0);
        for t in 0..=150 {
            assert_eq!(feed(&mut s, 10 * t, [2, 4]), Level::Calibrating);
        }
        assert_eq!(feed(&mut s, 1510, [2, 5]), Level::Clear);
        for i in 0..WINDOW {
            let x = if i < 3 { [30, 30] } else { [2, 4] };
            assert_eq!(s.sample(1520, Some(x)), Level::Clear);
        }
        assert_eq!(feed(&mut s, 1530, [11, 4]), Level::Between);
        assert_eq!(feed(&mut s, 1540, [12, 15]), Level::Contact);
        assert_eq!(s.sample(1541, None), Level::Invalid);
        assert_eq!(feed(&mut s, 1550, [2, 4]), Level::Clear);
    }

    #[test]
    fn saturated_or_unstable_baseline_never_arms() {
        for pattern in [[32, 32], [1, 9]] {
            let mut s = Sensor::new(0);
            for t in 0..=500 {
                let value = pattern[t % 2];
                assert!(matches!(
                    feed(&mut s, 10 * t as u32, [value; 2]),
                    Level::Invalid | Level::Calibrating
                ));
            }
        }
    }

    fn hold(g: &mut Gesture, clock: &mut u32, level: Level, duration: u32, reset: bool) -> bool {
        for _ in 0..duration / 5 {
            *clock = clock.wrapping_add(5);
            if g.advance(*clock, level, reset) {
                return true;
            }
        }
        false
    }
    #[test]
    fn held_before_request_noise_and_stuck_pad_never_approve() {
        use Level::*;
        let mut now = u32::MAX - 250;
        let mut g = Gesture::new(now);
        for (level, ms) in [
            (Contact, 300),
            (Clear, 200),
            (Contact, 70),
            (Clear, 200),
            (Contact, 200),
            (Invalid, 10),
            (Clear, 300),
            (Contact, 5300),
            (Clear, 200),
        ] {
            assert!(!hold(&mut g, &mut now, level, ms, false));
        }
        assert!(!hold(&mut g, &mut now, Contact, 200, false));
        assert!(hold(&mut g, &mut now, Clear, 150, false));
    }
    #[test]
    fn sample_gap_cancels_contact_before_release() {
        use Level::*;
        let mut now = 0;
        let mut g = Gesture::new(now);
        assert!(!hold(&mut g, &mut now, Clear, 200, false));
        assert!(!hold(&mut g, &mut now, Contact, 200, false));
        now += 100;
        assert!(!hold(&mut g, &mut now, Clear, 200, false));
    }

    #[test]
    fn reset_needs_second_long_contact_and_release() {
        use Level::*;
        let mut now = 0;
        let mut g = Gesture::new(now);
        for (level, ms) in [
            (Clear, 200),
            (Contact, 300),
            (Clear, 150),
            (Contact, 300),
            (Clear, 120),
            (Contact, 2200),
        ] {
            assert!(!hold(&mut g, &mut now, level, ms, true));
        }
        assert!(hold(&mut g, &mut now, Clear, 150, true));
    }
}
