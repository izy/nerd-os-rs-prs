//! Which jobs of a pool belong to the chain it mostly mines. Some pools mix
//! in jobs of other chains (Braiins' hashrate market sends Qbit or Bitcoin
//! Cash jobs now and then); a share on such a job can beat that chain's low
//! network difficulty and looked like a found Bitcoin block.
//!
//! The block height in a job's coinbase (BIP 34) only rises on one chain,
//! by one per block. The median of the heights of the pool's last
//! [`WINDOW`] jobs is the height of the chain it mostly mines; a job far
//! from it belongs to another chain. Every job counts into the median, so
//! a few foreign jobs do not move it, and a pool that switches chains for
//! good moves it after half a window. The window starts empty on every
//! connection.
//!
//! The network difficulty (the job's nbits) is checked the same way: a job
//! much easier than the median of the window is another chain's, or its
//! nbits are wrong, and a share beating it is no block of the pool's chain.
//! A retarget lowers the difficulty four times at most (Bitcoin), so a job
//! down to a quarter of the median fits. Until the window is warmed up, a
//! job is checked against the hardest one seen since the connection (the
//! first job fits). Nbits without a target (a zero, infinite or NaN
//! difficulty) never fit and stay out of the window. For a pool user of a
//! test network, a job at difficulty 1 (nbits `0x1d00ffff`) is not checked:
//! testnet allows a block at that minimum after 20 minutes without one (on
//! mainnet such a job is another chain's like any other).

use std::collections::VecDeque;

use crate::pool::coinbase::network_difficulty;

/// Jobs whose heights make up the median.
pub const WINDOW: usize = 32;
/// Until this many jobs were seen, every job fits.
const WARMUP: usize = 8;
/// A job fits from this many blocks below the median (a reorg)…
const BELOW: u32 = 3;
/// …to this many above it (new blocks within the window).
const ABOVE: u32 = 6;
/// A job fits down to the median network difficulty divided by this.
const EASIER: f64 = 4.0;
/// Testnet's minimum difficulty (1): not checked on a test network.
const MIN_DIFFICULTY_NBITS: u32 = 0x1d00_ffff;

#[derive(Default)]
pub struct ChainGuard {
    heights: VecDeque<u32>,
    difficulties: VecDeque<f64>,
    /// the last jobs: (job ID, height, nbits, fits)
    jobs: VecDeque<(Vec<u8>, u32, u32, bool)>,
    /// the pool user's address is a test network's
    test_network: bool,
}

impl ChainGuard {
    /// A new connection: start over.
    pub fn reset(&mut self) {
        self.heights.clear();
        self.difficulties.clear();
        self.jobs.clear();
    }

    /// Whether the pool user's address is a test network's (its jobs at the
    /// minimum difficulty fit).
    pub fn set_test_network(&mut self, on: bool) {
        self.test_network = on;
    }

    /// The median of the window, once warmed up.
    pub fn median(&self) -> Option<u32> {
        if self.heights.len() < WARMUP {
            return None;
        }
        let mut h: Vec<u32> = self.heights.iter().copied().collect();
        h.sort_unstable();
        Some(h[h.len() / 2])
    }

    /// The network difficulty a job is checked against: the median of the
    /// window, or while it warms up the highest one seen (None before the
    /// first). The window holds finite, positive difficulties only.
    pub fn reference_difficulty(&self) -> Option<f64> {
        if self.difficulties.len() < WARMUP {
            return self.difficulties.iter().copied().reduce(f64::max);
        }
        let mut d: Vec<f64> = self.difficulties.iter().copied().collect();
        d.sort_unstable_by(f64::total_cmp);
        Some(d[d.len() / 2])
    }

    /// A new job at `height` with `nbits`: whether it belongs to the pool's
    /// chain. The verdict is kept for the job's shares.
    pub fn on_job(&mut self, job_id: &[u8], height: u32, nbits: u32) -> bool {
        let difficulty = network_difficulty(nbits);
        // nbits without a target: no chain's
        let valid = difficulty.is_finite() && difficulty > 0.0;
        let height_fits = self.median().map_or(true, |m| {
            height.saturating_add(BELOW) >= m && height <= m.saturating_add(ABOVE)
        });
        let difficulty_fits = self.test_network && nbits == MIN_DIFFICULTY_NBITS
            || valid
                && self
                    .reference_difficulty()
                    .map_or(true, |m| difficulty * EASIER >= m);
        let fits = height_fits && difficulty_fits;
        self.heights.push_back(height);
        if self.heights.len() > WINDOW {
            self.heights.pop_front();
        }
        if valid {
            self.difficulties.push_back(difficulty);
            if self.difficulties.len() > WINDOW {
                self.difficulties.pop_front();
            }
        }
        self.jobs.push_back((job_id.to_vec(), height, nbits, fits));
        if self.jobs.len() > WINDOW {
            self.jobs.pop_front();
        }
        fits
    }

    /// The height and nbits of `job_id` if it is another chain's; None for
    /// a job of the pool's chain or one not seen (no coinbase decoded).
    pub fn foreign(&self, job_id: &[u8]) -> Option<(u32, u32)> {
        self.jobs
            .iter()
            .rev()
            .find(|(id, ..)| id == job_id)
            .and_then(|&(_, h, nbits, fits)| (!fits).then_some((h, nbits)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a mainnet block's (difficulty 134.8 T)
    const NBITS: u32 = 0x1702_1673;

    fn id(n: u32) -> Vec<u8> {
        n.to_string().into_bytes()
    }

    #[test]
    fn learns_the_chain_and_spots_foreign_jobs() {
        let mut g = ChainGuard::default();
        // warming up: everything fits, even a foreign first job
        assert!(g.on_job(&id(0), 930_000, NBITS));
        for n in 1..10 {
            assert!(g.on_job(&id(n), 978_600, NBITS));
        }
        assert_eq!(g.median(), Some(978_600));
        // new blocks and a reorg fit, other chains do not
        assert!(g.on_job(&id(10), 978_601, NBITS));
        assert!(g.on_job(&id(11), 978_606, NBITS));
        assert!(g.on_job(&id(12), 978_597, NBITS));
        assert!(!g.on_job(&id(13), 930_123, NBITS));
        assert!(!g.on_job(&id(14), 12_345, NBITS));
        assert!(!g.on_job(&id(15), 978_607, NBITS));
        // the verdict stays with the job for its shares
        assert_eq!(g.foreign(&id(13)), Some((930_123, NBITS)));
        assert_eq!(g.foreign(&id(11)), None);
        assert_eq!(g.foreign(b"unknown"), None);
    }

    #[test]
    fn a_job_far_easier_than_the_chain_is_foreign() {
        // regtest's nbits; a quarter and a fifth of NBITS' difficulty
        const EASY: u32 = 0x207f_ffff;
        const QUARTER: u32 = 0x1708_59cc;
        const FIFTH: u32 = 0x170a_703f;
        let mut g = ChainGuard::default();
        // warming up: everything fits
        assert!(g.on_job(&id(0), 978_600, EASY));
        for n in 1..10 {
            assert!(g.on_job(&id(n), 978_600, NBITS));
        }
        assert_eq!(g.reference_difficulty(), Some(network_difficulty(NBITS)));
        // at the chain's height, an easy nbits does not fit
        assert!(!g.on_job(&id(10), 978_601, EASY));
        assert_eq!(g.foreign(&id(10)), Some((978_601, EASY)));
        // a retarget lowers it four times at most; harder fits
        assert!(g.on_job(&id(11), 978_601, QUARTER));
        assert!(!g.on_job(&id(12), 978_601, FIFTH));
        assert!(g.on_job(&id(13), 978_601, 0x1701_0000));
        // a pool that mines an easier chain for good: after half a window
        let mut switched = None;
        for n in 0..WINDOW as u32 {
            if g.on_job(&id(100 + n), 978_601, EASY) && switched.is_none() {
                switched = Some(n);
            }
        }
        assert!(
            switched.is_some_and(|n| n <= WINDOW as u32 / 2 + 4),
            "{switched:?}"
        );
    }

    #[test]
    fn while_warming_up_the_hardest_job_seen_counts() {
        const EASY: u32 = 0x207f_ffff;
        let mut g = ChainGuard::default();
        assert_eq!(g.reference_difficulty(), None);
        assert!(g.on_job(&id(0), 978_600, NBITS));
        // the window is not warmed up yet: an easy job does not fit all
        // the same
        assert!(!g.on_job(&id(1), 978_600, EASY));
        assert!(g.on_job(&id(2), 978_600, NBITS));
        assert_eq!(g.reference_difficulty(), Some(network_difficulty(NBITS)));
        // the first job fits (nothing to check it against)
        let mut g = ChainGuard::default();
        assert!(g.on_job(&id(0), 978_600, EASY));
        assert!(g.on_job(&id(1), 978_600, NBITS));
    }

    #[test]
    fn nbits_without_a_target_never_fit_nor_count() {
        // NaN (mantissa 0, huge exponent), infinite (mantissa 0) and zero
        // (huge exponent) difficulties
        let bad = [0x8300_0000, 0x1700_0000, 0xff7f_ffff];
        for nbits in bad {
            let d = network_difficulty(nbits);
            assert!(!(d.is_finite() && d > 0.0), "{nbits:#x}: {d}");
        }
        let mut g = ChainGuard::default();
        // not even as the first job
        assert!(!g.on_job(&id(0), 978_600, bad[0]));
        for n in 1..10 {
            assert!(g.on_job(&id(n), 978_600, NBITS));
        }
        // more than half a window of them: the median stays the chain's
        for n in 0..WINDOW as u32 {
            let nbits = bad[n as usize % bad.len()];
            assert!(!g.on_job(&id(100 + n), 978_600, nbits), "{nbits:#x}");
        }
        assert_eq!(g.reference_difficulty(), Some(network_difficulty(NBITS)));
        assert!(g.on_job(&id(200), 978_601, NBITS));
    }

    #[test]
    fn testnets_minimum_difficulty_fits_on_a_test_network() {
        let mut g = ChainGuard::default();
        for n in 0..10 {
            assert!(g.on_job(&id(n), 978_600, NBITS));
        }
        // mainnet: a job at difficulty 1 is another chain's
        assert_eq!(network_difficulty(MIN_DIFFICULTY_NBITS), 1.0);
        assert!(!g.on_job(&id(10), 978_601, MIN_DIFFICULTY_NBITS));
        // a test network: a block at difficulty 1 (20 minutes without one)
        // among jobs at the real difficulty
        g.set_test_network(true);
        assert!(g.on_job(&id(11), 978_601, MIN_DIFFICULTY_NBITS));
        // (the height is still checked, and other easy jobs are)
        assert!(!g.on_job(&id(12), 930_000, MIN_DIFFICULTY_NBITS));
        assert!(!g.on_job(&id(13), 978_601, 0x207f_ffff));
    }

    #[test]
    fn a_few_foreign_jobs_do_not_move_it_a_switch_does() {
        let mut g = ChainGuard::default();
        for n in 0..WINDOW as u32 {
            g.on_job(&id(n), 978_600, NBITS);
        }
        // one foreign job in every eight: the median stays
        for n in 0..64u32 {
            let foreign = n % 8 == 0;
            let fits = g.on_job(&id(100 + n), if foreign { 930_000 } else { 978_600 }, NBITS);
            assert_eq!(fits, !foreign, "job {n}");
        }
        // the pool mines another chain for good: after half a window it is
        // the pool's chain
        let mut switched = None;
        for n in 0..WINDOW as u32 {
            if g.on_job(&id(200 + n), 930_000, NBITS) && switched.is_none() {
                switched = Some(n);
            }
        }
        assert!(
            switched.is_some_and(|n| n <= WINDOW as u32 / 2 + 4),
            "{switched:?}"
        );
    }

    #[test]
    fn heights_at_the_top_of_the_range_do_not_overflow() {
        let mut g = ChainGuard::default();
        for n in 0..10 {
            g.on_job(&id(n), u32::MAX - 1, NBITS);
        }
        assert!(g.on_job(&id(10), u32::MAX, NBITS));
        assert!(!g.on_job(&id(11), 5, NBITS));
    }

    #[test]
    fn a_new_connection_starts_over() {
        let mut g = ChainGuard::default();
        for n in 0..20 {
            g.on_job(&id(n), 978_600, NBITS);
        }
        g.reset();
        assert_eq!(g.median(), None);
        assert!(g.on_job(&id(0), 930_000, NBITS));
        assert_eq!(g.foreign(&id(0)), None);
    }
}
