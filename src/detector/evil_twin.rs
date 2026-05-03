//! Evil Twin / Rogue AP detector.
//!
//! Maintains a map of SSID → first-seen BSSID.  When a beacon is received
//! for an SSID that was previously advertised by a *different* BSSID an
//! [`Alert`] is returned.
//!
//! This is a conservative first-signal detector: it flags the second BSSID
//! as rogue.  A production tool would correlate channel, signal strength,
//! and timing; here we prioritise false-negative safety for the demo.

use std::collections::HashMap;

use crate::alert::Alert;
use crate::frames::MacAddr;

/// Detects Evil Twin attacks by tracking SSID → BSSID bindings.
pub struct EvilTwinDetector {
    /// SSID → first-observed BSSID (treated as legitimate).
    known: HashMap<String, MacAddr>,
    /// Injectable clock for alert timestamps.
    now_fn: Box<dyn Fn() -> u64 + Send>,
}

impl EvilTwinDetector {
    /// Create a detector using the real wall clock.
    pub fn new() -> Self {
        Self::with_clock(Box::new(wall_clock_ms))
    }

    /// Create a detector with an injectable clock.
    pub fn with_clock(now_fn: Box<dyn Fn() -> u64 + Send>) -> Self {
        Self {
            known: HashMap::new(),
            now_fn,
        }
    }

    /// Process a beacon frame.
    ///
    /// * If the SSID is new, records the BSSID and returns `None`.
    /// * If the SSID is known from a *different* BSSID, returns an alert.
    /// * If the SSID is seen from the *same* BSSID, returns `None`.
    pub fn observe_beacon(&mut self, ssid: &str, bssid: &MacAddr) -> Option<Alert> {
        if ssid.is_empty() {
            // Hidden SSID — skip.
            return None;
        }

        match self.known.get(ssid) {
            None => {
                self.known.insert(ssid.to_owned(), *bssid);
                None
            }
            Some(known_bssid) if known_bssid == bssid => None,
            Some(known_bssid) => {
                let ts = (self.now_fn)();
                Some(Alert::evil_twin(
                    ssid.to_owned(),
                    *known_bssid,
                    *bssid,
                    ts,
                ))
            }
        }
    }

    /// Number of unique SSIDs currently tracked.
    pub fn tracked_ssids(&self) -> usize {
        self.known.len()
    }

    /// Update the legitimate BSSID for an SSID (e.g. after manual review).
    pub fn trust_bssid(&mut self, ssid: &str, bssid: MacAddr) {
        self.known.insert(ssid.to_owned(), bssid);
    }

    /// Remove an SSID from the known set.
    pub fn forget_ssid(&mut self, ssid: &str) {
        self.known.remove(ssid);
    }
}

impl Default for EvilTwinDetector {
    fn default() -> Self {
        Self::new()
    }
}

fn wall_clock_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
