//! Fan control (port of `main/fan_controller.cpp` and the PID library
//! `main/pid/PID_v1_bc.cpp`): up to two fan channels, each in manual, PID or
//! linked mode, the PID with back-calculation anti-windup in float32 as
//! before, and the overheat detection (fan to 100 %, the caller switches the
//! ASIC voltage off). The fans are driven through the caller's board hooks;
//! the settings come from the C++ side (`Config` and board defaults).
//! Verified against the C++ code by
//! `tests/fan_control.rs`.
//!
//! The PID is a port of the Arduino PID Library 1.2.x with back-calculation
//! anti-windup (Brett Beauregard, David Forrest; MIT license), as vendored
//! in `main/pid/PID_v1_bc.cpp` before.
//!
//! Behaviour notes:
//! - settings reloads (HTTP and CAN tasks) and the control cycle (power
//!   management task) are serialized by a lock, so `loadSettings()` never
//!   changes the channel configuration or the PID tunings during `update()`;
//! - a NaN temperature drives the channel to 100 % and leaves the PID state
//!   untouched, so the PID keeps working once the readings are valid again.

use core::ffi::{c_int, CStr};
use std::sync::Mutex;

use crate::log::log;
use crate::util::cutil::fixed;

const TAG: &CStr = c"fan_ctrl";
pub const MAX_FANS: usize = 2;

pub const MODE_MANUAL: u8 = 0;
pub const MODE_PID: u8 = 2;
pub const MODE_LINKED: u8 = 3;

/// `PID_v1_bc` as used here: proportional on error, back-calculation
/// anti-windup, the sample time ignored by `Compute()`. The operations and
/// their order are those of the C++ code (float32).
#[derive(Clone, Copy, Debug, Default)]
pub struct Pid {
    kp: f32,
    ki: f32,
    kd: f32,
    reverse: bool,
    in_auto: bool,
    sample_time: f32,
    out_min: f32,
    out_max: f32,
    output_sum: f32,
    last_input: f32,
    pub target: f32,
    pub output: f32,
}

impl Pid {
    /// `new PID(...)`, `SetSampleTime()`, `SetOutputLimits(15, 100)`,
    /// `SetMode(AUTOMATIC)`, `SetControllerDirection(REVERSE)`,
    /// `Initialize()` as in `FanController::init()`; `input` and `output`
    /// are the (zero) values the PID reads at that point.
    pub fn new_reverse(p: f32, i: f32, d: f32, target: f32, sample_ms: c_int) -> Self {
        let mut pid = Self {
            out_min: 0.0,
            out_max: 255.0,
            sample_time: 100.0,
            target,
            ..Self::default()
        };
        pid.set_tunings(p, i, d);
        if sample_ms > 0 {
            let ratio = sample_ms as f32 / pid.sample_time;
            pid.ki *= ratio;
            pid.kd /= ratio;
            pid.sample_time = sample_ms as f32;
        }
        pid.out_min = PID_MIN_OUTPUT;
        pid.out_max = 100.0;
        // SetMode(AUTOMATIC)
        pid.initialize(0.0);
        pid.in_auto = true;
        // SetControllerDirection(REVERSE)
        pid.kp = -pid.kp;
        pid.ki = -pid.ki;
        pid.kd = -pid.kd;
        pid.reverse = true;
        pid.initialize(0.0);
        pid
    }

    /// `SetOutputLimits()`: the output and the integral clamped to the new
    /// range.
    pub fn set_output_limits(&mut self, min: f32, max: f32) {
        if min >= max {
            return;
        }
        self.out_min = min;
        self.out_max = max;
        if self.in_auto {
            self.output = self.output.clamp(min, max);
            self.output_sum = self.output_sum.clamp(min, max);
        }
    }

    fn initialize(&mut self, input: f32) {
        self.output_sum = self.output;
        self.last_input = input;
        if self.output_sum > self.out_max {
            self.output_sum = self.out_max;
        } else if self.output_sum < self.out_min {
            self.output_sum = self.out_min;
        }
    }

    pub fn set_tunings(&mut self, p: f32, i: f32, d: f32) {
        if p < 0.0 || i < 0.0 || d < 0.0 {
            return;
        }
        let sample_time_in_sec = self.sample_time / 1000.0;
        self.kp = p;
        self.ki = i * sample_time_in_sec;
        self.kd = d / sample_time_in_sec;
        if self.reverse {
            self.kp = -self.kp;
            self.ki = -self.ki;
            self.kd = -self.kd;
        }
    }

    pub fn compute(&mut self, input: f32) {
        if !self.in_auto {
            return;
        }
        let error = self.target - input;
        let d_input = input - self.last_input;
        self.output_sum += self.ki * error;
        if self.output_sum > self.out_max {
            self.output_sum = self.out_max;
        } else if self.output_sum < self.out_min {
            self.output_sum = self.out_min;
        }
        let mut output = self.kp * error;
        output += self.output_sum - self.kd * d_input;
        if output > self.out_max {
            self.output_sum -= output - self.out_max;
            output = self.out_max;
        } else if output < self.out_min {
            self.output_sum += self.out_min - output;
            output = self.out_min;
        }
        self.output = output;
        self.last_input = input;
    }
}

/// `fan_channel_config_t`: one channel's settings.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelConfig {
    /// 0 manual, 2 PID, 3 linked to channel 0 (channel 1 only)
    pub mode: u8,
    /// %
    pub manual_speed: u16,
    /// °C; 0 disables the overheat check
    pub overheat_temp: u16,
    pub target_temp: u16,
    /// gains ×100
    pub p: u16,
    pub i: u16,
    pub d: u16,
}

impl Default for ChannelConfig {
    fn default() -> Self {
        Self {
            mode: MODE_LINKED,
            manual_speed: 100,
            overheat_temp: 70,
            target_temp: 60,
            p: 600,
            i: 10,
            d: 1000,
        }
    }
}

/// The board's fans.
pub trait Fans {
    fn rpm(&mut self, ch: usize) -> u16;
    /// `fraction` 0..1
    fn set_speed(&mut self, ch: usize, fraction: f32);
}

#[derive(Default)]
struct State {
    config: [ChannelConfig; MAX_FANS],
    pid: [Option<Pid>; MAX_FANS],
    pid_use_max: bool,
    rpm: [u16; MAX_FANS],
    perc: [u16; MAX_FANS],
    overheated: [bool; MAX_FANS],
    /// the ASIC chain is off (paused or shut down)
    idle: bool,
    /// one fan: the regulator's overheat temperature (0: none), checked
    /// as channel 1 (without a fan)
    vr_max_temp: f32,
}

/// The PID's lowest output while mining (%).
pub const PID_MIN_OUTPUT: f32 = 15.0;
/// The PID's lowest output while the chain is off (%): the fans may stop
/// when the board is cool.
pub const PID_MIN_OUTPUT_IDLE: f32 = 0.0;

pub struct FanController {
    channels: usize,
    s: Mutex<State>,
}

fn gains(c: &ChannelConfig) -> (f32, f32, f32) {
    (c.p as f32 / 100.0, c.i as f32 / 100.0, c.d as f32 / 100.0)
}

impl FanController {
    /// `channels` fans (at most 2), the PIDs created from `config`.
    pub fn new(
        channels: usize,
        sample_ms: c_int,
        config: [ChannelConfig; MAX_FANS],
        pid_use_max: bool,
    ) -> Self {
        let channels = channels.min(MAX_FANS);
        log!(Info, TAG, "initialising for {channels} fan channel(s)");
        let mut s = State {
            config,
            pid_use_max,
            ..State::default()
        };
        for (ch, &c) in config.iter().enumerate().take(channels) {
            let (p, i, d) = gains(&c);
            s.pid[ch] = Some(Pid::new_reverse(p, i, d, c.target_temp as f32, sample_ms));
            log!(
                Info,
                TAG,
                "ch{ch}: mode={} manual={}% overheat={}°C pid-target={}°C p={} i={} d={}",
                c.mode,
                c.manual_speed,
                c.overheat_temp,
                c.target_temp,
                fixed(p as f64, 2),
                fixed(i as f64, 2),
                fixed(d as f64, 2)
            );
        }
        Self {
            channels,
            s: Mutex::new(s),
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.s.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// New settings at runtime: the PID keeps its state (bumpless).
    pub fn load(&self, config: [ChannelConfig; MAX_FANS], pid_use_max: bool) {
        self.with(|s| {
            s.pid_use_max = pid_use_max;
            for (ch, c) in config.iter().enumerate().take(self.channels) {
                s.config[ch] = *c;
                if let Some(pid) = s.pid[ch].as_mut() {
                    let (p, i, d) = gains(c);
                    pid.set_tunings(p, i, d);
                    pid.target = c.target_temp as f32;
                    log!(
                        Info,
                        TAG,
                        "ch{ch} PID: target={}°C p={} i={} d={}",
                        fixed(pid.target as f64, 1),
                        fixed(p as f64, 2),
                        fixed(i as f64, 2),
                        fixed(d as f64, 2)
                    );
                }
            }
        });
    }

    /// The ASIC chain is off (mining paused or shut down) or on again.
    ///
    /// While idle every channel runs the PID towards its target temperature
    /// whatever its mode (a linked channel still follows channel 0), with
    /// `PID_MIN_OUTPUT_IDLE` as the lowest output: a manual 100 % or the
    /// mining minimum of 15 % would keep the fans loud for nothing. The
    /// board sensors are still read, so the fans speed up when it warms up;
    /// the overheat check and the NaN fallback (100 %) stay as they are.
    pub fn set_idle(&self, idle: bool) {
        self.with(|s| {
            if s.idle == idle {
                return;
            }
            s.idle = idle;
            let min = if idle {
                PID_MIN_OUTPUT_IDLE
            } else {
                PID_MIN_OUTPUT
            };
            for pid in s.pid.iter_mut().flatten() {
                pid.set_output_limits(min, 100.0);
            }
            log!(Info, TAG, "idle mode {}", if idle { "on" } else { "off" });
        });
    }

    pub fn idle(&self) -> bool {
        self.with(|s| s.idle)
    }

    /// One fan: the board's regulator maximum (°C, 0: none). The regulator
    /// has no fan channel of its own; above it, it counts as channel 1
    /// overheated all the same (the power task switches the chain off).
    pub fn set_vr_max_temp(&self, t: f32) {
        self.with(|s| s.vr_max_temp = t);
    }

    /// One control cycle: reads the RPMs, runs the PIDs, drives the fans.
    pub fn update(&self, fans: &mut impl Fans, chip_temp_max: f32, vr_temp: f32) {
        let channels = self.channels;
        self.with(|s| {
            let overheat_input = [chip_temp_max, vr_temp];
            let mut temp_input = [chip_temp_max, vr_temp];
            if (channels > 1 && s.config[1].mode == MODE_LINKED) || (channels == 1 && s.pid_use_max)
            {
                temp_input[0] = chip_temp_max.max(vr_temp);
            }
            for ch in 0..channels {
                s.rpm[ch] = fans.rpm(ch);
                let nan = temp_input[ch].is_nan() || overheat_input[ch].is_nan();
                if !nan {
                    if let Some(pid) = s.pid[ch].as_mut() {
                        pid.compute(temp_input[ch]);
                    }
                }
                let c = s.config[ch];
                if nan || (c.overheat_temp != 0 && overheat_input[ch] > c.overheat_temp as f32) {
                    s.overheated[ch] = !nan;
                    s.perc[ch] = 100;
                    fans.set_speed(ch, 1.0);
                    continue;
                }
                s.overheated[ch] = false;
                if c.mode == MODE_LINKED && ch > 0 {
                    s.perc[ch] = s.perc[0];
                    fans.set_speed(ch, s.perc[ch] as f32 / 100.0);
                    continue;
                }
                let mode = if s.idle { MODE_PID } else { c.mode };
                s.perc[ch] = match mode {
                    MODE_MANUAL => c.manual_speed,
                    MODE_PID => s.pid[ch].map_or(100, |p| p.output.round() as u16),
                    m => {
                        log!(Error, TAG, "ch{ch}: unknown mode {m}, defaulting to 100%");
                        100
                    }
                };
                fans.set_speed(ch, s.perc[ch] as f32 / 100.0);
            }
            if channels == 1 {
                // false for NaN, as for a fan channel
                s.overheated[1] = s.vr_max_temp > 0.0 && vr_temp > s.vr_max_temp;
            }
        });
    }

    /// Channel 1 of a one-fan board: the regulator's overheat check only.
    fn vr_only(&self, ch: c_int) -> bool {
        self.channels == 1 && ch == 1
    }

    fn channel<T: Default>(&self, ch: c_int, f: impl FnOnce(&State, usize) -> T) -> T {
        if ch < 0 || ch as usize >= self.channels {
            return T::default();
        }
        self.with(|s| f(s, ch as usize))
    }

    pub fn rpm(&self, ch: c_int) -> u16 {
        self.channel(ch, |s, c| s.rpm[c])
    }

    pub fn speed_perc(&self, ch: c_int) -> u16 {
        self.channel(ch, |s, c| s.perc[c])
    }

    pub fn overheated(&self, ch: c_int) -> bool {
        if self.vr_only(ch) {
            return self.with(|s| s.overheated[1]);
        }
        self.channel(ch, |s, c| s.overheated[c])
    }

    pub fn overheat_temp(&self, ch: c_int) -> u16 {
        if self.vr_only(ch) {
            return self.with(|s| s.vr_max_temp as u16);
        }
        self.channel(ch, |s, c| s.config[c].overheat_temp)
    }

    pub fn pid_use_max(&self) -> bool {
        self.with(|s| s.pid_use_max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct F {
        set: Vec<(usize, f32)>,
    }
    impl Fans for F {
        fn rpm(&mut self, ch: usize) -> u16 {
            1000 + ch as u16
        }
        fn set_speed(&mut self, ch: usize, fraction: f32) {
            self.set.push((ch, fraction));
        }
    }

    #[test]
    fn nan_and_overheat() {
        let cfg = [
            ChannelConfig {
                mode: MODE_PID,
                ..Default::default()
            },
            ChannelConfig::default(),
        ];
        let fc = FanController::new(2, 2000, cfg, true);
        let mut f = F { set: vec![] };
        fc.update(&mut f, 50.0, 40.0);
        fc.update(&mut f, 50.0, 40.0);
        assert!(fc.speed_perc(0) < 100);
        // NaN -> 100 %, the PID keeps working afterwards
        fc.update(&mut f, f32::NAN, 40.0);
        assert_eq!(fc.speed_perc(0), 100);
        assert!(!fc.overheated(0));
        fc.update(&mut f, 50.0, 40.0);
        assert!(fc.speed_perc(0) < 100);
        fc.update(&mut f, 71.0, 40.0);
        assert!(fc.overheated(0));
        assert_eq!(fc.rpm(1), 1001);
        assert_eq!(fc.rpm(2), 0);
    }

    fn manual(speed: u16) -> ChannelConfig {
        ChannelConfig {
            mode: MODE_MANUAL,
            manual_speed: speed,
            ..Default::default()
        }
    }

    #[test]
    fn one_fan_boards_check_the_regulator_too() {
        let cfg = [manual(50), ChannelConfig::default()];
        let fc = FanController::new(1, 2000, cfg, true);
        let mut f = F { set: vec![] };
        // the board has no regulator maximum: no check
        fc.update(&mut f, 50.0, 150.0);
        assert!(!fc.overheated(1));
        assert_eq!(fc.overheat_temp(1), 0);
        // 105 °C (Gamma, Gaia)
        fc.set_vr_max_temp(105.0);
        fc.update(&mut f, 50.0, 104.0);
        assert!(!fc.overheated(1));
        assert_eq!(fc.overheat_temp(1), 105);
        fc.update(&mut f, 50.0, 106.0);
        assert!(fc.overheated(1) && !fc.overheated(0));
        fc.update(&mut f, 50.0, f32::NAN);
        assert!(!fc.overheated(1));
        // still one fan: nothing else of channel 1
        assert!(f.set.iter().all(|&(ch, _)| ch == 0));
        assert_eq!((fc.rpm(1), fc.speed_perc(1)), (0, 0));
        // two fans: channel 1's own setting, not the maximum
        let vr = ChannelConfig {
            overheat_temp: 110,
            ..manual(50)
        };
        let fc = FanController::new(2, 2000, [manual(50), vr], true);
        fc.set_vr_max_temp(105.0);
        fc.update(&mut f, 50.0, 106.0);
        assert!(!fc.overheated(1));
        assert_eq!(fc.overheat_temp(1), 110);
    }

    #[test]
    fn idle_lets_a_cool_board_stop_the_fans() {
        // manual 100 % on both channels, the board well below the target
        let fc = FanController::new(2, 2000, [manual(100), manual(100)], false);
        let mut f = F { set: vec![] };
        fc.update(&mut f, 35.0, 30.0);
        assert_eq!((fc.speed_perc(0), fc.speed_perc(1)), (100, 100));

        fc.set_idle(true);
        assert!(fc.idle());
        fc.update(&mut f, 35.0, 30.0);
        assert_eq!((fc.speed_perc(0), fc.speed_perc(1)), (0, 0));
        assert_eq!(f.set.last(), Some(&(1, 0.0)));

        // mining again: the configured mode
        fc.set_idle(false);
        fc.update(&mut f, 35.0, 30.0);
        assert_eq!((fc.speed_perc(0), fc.speed_perc(1)), (100, 100));
    }

    #[test]
    fn pid_floor_is_lowered_only_while_idle() {
        let pid = ChannelConfig {
            mode: MODE_PID,
            ..Default::default()
        };
        let fc = FanController::new(1, 2000, [pid, pid], false);
        let mut f = F { set: vec![] };
        for _ in 0..5 {
            fc.update(&mut f, 30.0, 30.0);
        }
        assert_eq!(fc.speed_perc(0), PID_MIN_OUTPUT as u16);
        fc.set_idle(true);
        fc.update(&mut f, 30.0, 30.0);
        assert_eq!(fc.speed_perc(0), 0);
        fc.set_idle(false);
        fc.update(&mut f, 30.0, 30.0);
        assert_eq!(fc.speed_perc(0), PID_MIN_OUTPUT as u16);
    }

    #[test]
    fn idle_still_cools_a_warm_board_and_detects_overheat() {
        let fc = FanController::new(2, 2000, [manual(100), manual(100)], false);
        let mut f = F { set: vec![] };
        fc.set_idle(true);
        // above the 60 °C target: the PID spins the fans up
        for _ in 0..5 {
            fc.update(&mut f, 66.0, 30.0);
        }
        assert!(fc.speed_perc(0) > 0);
        // over the 70 °C threshold: 100 % and the flag, as when mining
        fc.update(&mut f, 75.0, 30.0);
        assert_eq!(fc.speed_perc(0), 100);
        assert!(fc.overheated(0));
        // a missing reading still means 100 %
        fc.update(&mut f, f32::NAN, 30.0);
        assert_eq!(fc.speed_perc(0), 100);
    }

    #[test]
    fn a_linked_channel_follows_channel_0_while_idle() {
        let pid = ChannelConfig {
            mode: MODE_PID,
            ..Default::default()
        };
        // channel 1 linked (the default)
        let fc = FanController::new(2, 2000, [pid, ChannelConfig::default()], false);
        let mut f = F { set: vec![] };
        fc.set_idle(true);
        fc.update(&mut f, 30.0, 30.0);
        assert_eq!(fc.speed_perc(1), fc.speed_perc(0));
        assert_eq!(fc.speed_perc(0), 0);
    }
}
