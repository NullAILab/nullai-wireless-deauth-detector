//! Alert types emitted by the detectors.

use crate::frames::MacAddr;
use std::fmt;

/// Severity level for an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info     => write!(f, "INFO"),
            Self::Low      => write!(f, "LOW"),
            Self::Medium   => write!(f, "MEDIUM"),
            Self::High     => write!(f, "HIGH"),
            Self::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// The kind of attack detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertKind {
    /// A burst of deauth/disassoc frames from a single source.
    DeauthFlood {
        /// Source MAC sending the flood.
        attacker: MacAddr,
        /// Number of frames counted in the detection window.
        frame_count: usize,
        /// Window size (milliseconds) used for the count.
        window_ms: u64,
    },
    /// Two beacons advertising the same SSID with different BSSIDs.
    EvilTwin {
        ssid: String,
        /// Known-good BSSID (first observed).
        known_bssid: MacAddr,
        /// Suspicious second BSSID.
        rogue_bssid: MacAddr,
    },
}

impl fmt::Display for AlertKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeauthFlood { attacker, frame_count, window_ms } => {
                write!(
                    f,
                    "Deauth flood from {} — {} frames in {}ms window",
                    attacker, frame_count, window_ms
                )
            }
            Self::EvilTwin { ssid, known_bssid, rogue_bssid } => {
                write!(
                    f,
                    "Evil twin: SSID '{}' seen from {} and {}",
                    ssid, known_bssid, rogue_bssid
                )
            }
        }
    }
}

/// A security alert produced by a detector.
#[derive(Debug, Clone)]
pub struct Alert {
    pub severity: Severity,
    pub kind: AlertKind,
    /// Timestamp in ms since Unix epoch (or monotonic ms in tests).
    pub timestamp_ms: u64,
}

impl Alert {
    pub fn deauth_flood(
        attacker: MacAddr,
        frame_count: usize,
        window_ms: u64,
        timestamp_ms: u64,
    ) -> Self {
        Self {
            severity: Severity::High,
            kind: AlertKind::DeauthFlood { attacker, frame_count, window_ms },
            timestamp_ms,
        }
    }

    pub fn evil_twin(
        ssid: String,
        known_bssid: MacAddr,
        rogue_bssid: MacAddr,
        timestamp_ms: u64,
    ) -> Self {
        Self {
            severity: Severity::Critical,
            kind: AlertKind::EvilTwin { ssid, known_bssid, rogue_bssid },
            timestamp_ms,
        }
    }
}

impl fmt::Display for Alert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.severity, self.kind)
    }
}
