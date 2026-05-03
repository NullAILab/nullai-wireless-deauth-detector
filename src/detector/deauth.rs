//! Sliding-window deauthentication / disassociation flood detector.
//!
//! Each call to [`DeauthFloodDetector::record`] logs a deauth or disassoc
//! frame from `src_mac`.  If the count of frames from that source within
//! the configured window exceeds the threshold an [`Alert`] is returned.
//!
//! The clock is injectable so tests can run without sleeping.

use std::collections::{HashMap, VecDeque};

use crate::alert::Alert;
use crate::frames::MacAddr;

/// Detects deauthentication floods using a per-source sliding window.
pub struct DeauthFloodDetector {
    window_ms: u64,
    threshold: usize,
    /// Per-source MAC: queue of timestamps (ms) in the current window.
    records: HashMap<[u8; 6], VecDeque<u64>>,
    /// Injectable clock — returns current time in milliseconds.
    now_fn: Box<dyn Fn() -> u64 + Send>,
}

impl DeauthFloodDetector {
    /// Create a detector using the real wall clock.
    pub fn new(window_ms: u64, threshold: usize) -> Self {
        Self::with_clock(window_ms, threshold, Box::new(wall_clock_ms))
    }

    /// Create a detector with an injectable clock (useful for tests).
    pub fn with_clock(
        window_ms: u64,
        threshold: usize,
        now_fn: Box<dyn Fn() -> u64 + Send>,
    ) -> Self {
        Self {
            window_ms,
            threshold,
            records: HashMap::new(),
            now_fn,
        }
    }

    /// Record a deauth or disassoc frame from `src`.
    ///
    /// Returns `Some(Alert)` if the flood threshold is exceeded, `None` otherwise.
    /// After an alert fires the counter is **not** reset — it will fire again
    /// on every subsequent frame until the window drains.
    pub fn record(&mut self, src: &MacAddr) -> Option<Alert> {
        let now = (self.now_fn)();
        let cutoff = now.saturating_sub(self.window_ms);

        let times = self.records.entry(src.0).or_default();

        // Prune entries older than the window.
        while times.front().map_or(false, |&t| t < cutoff) {
            times.pop_front();
        }

        times.push_back(now);

        if times.len() >= self.threshold {
            Some(Alert::deauth_flood(*src, times.len(), self.window_ms, now))
        } else {
            None
        }
    }

    /// Evict all sources whose last frame is older than `idle_ms`.
    /// Returns the number of sources evicted.
    pub fn evict_idle(&mut self, idle_ms: u64) -> usize {
        let now = (self.now_fn)();
        let cutoff = now.saturating_sub(idle_ms);
        let before = self.records.len();
        self.records
            .retain(|_, times| times.back().map_or(false, |&t| t >= cutoff));
        before - self.records.len()
    }

    /// Number of unique source MACs currently tracked.
    pub fn tracked_sources(&self) -> usize {
        self.records.len()
    }
}

// ---------------------------------------------------------------------------
// Clock helpers
// ---------------------------------------------------------------------------

fn wall_clock_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
