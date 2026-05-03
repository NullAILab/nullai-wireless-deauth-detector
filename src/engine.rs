//! Scan engine — feeds parsed frames through all detectors.

use crate::alert::Alert;
use crate::detector::{DeauthFloodDetector, EvilTwinDetector};
use crate::frames::{parse_dot11, strip_radiotap, Dot11Frame};

/// Link types understood by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    /// Raw 802.11 (DLT 105).
    Raw80211,
    /// 802.11 with radiotap header (DLT 127).
    Radiotap,
}

impl LinkType {
    pub fn from_dlt(dlt: u32) -> Option<Self> {
        match dlt {
            105 => Some(Self::Raw80211),
            127 => Some(Self::Radiotap),
            _ => None,
        }
    }
}

/// Processes raw packet bytes from a PCAP stream, runs detectors, and
/// collects [`Alert`]s.
pub struct Engine {
    link_type: LinkType,
    deauth: DeauthFloodDetector,
    evil_twin: EvilTwinDetector,
}

impl Engine {
    pub fn new(link_type: LinkType) -> Self {
        Self {
            link_type,
            deauth: DeauthFloodDetector::new(1_000, 10),
            evil_twin: EvilTwinDetector::new(),
        }
    }

    /// Create an engine with custom detectors (injectable clock in tests).
    pub fn with_detectors(
        link_type: LinkType,
        deauth: DeauthFloodDetector,
        evil_twin: EvilTwinDetector,
    ) -> Self {
        Self { link_type, deauth, evil_twin }
    }

    /// Process one raw packet.  Returns any alerts generated.
    pub fn process_packet(&mut self, data: &[u8]) -> Vec<Alert> {
        let frame_bytes = match self.link_type {
            LinkType::Raw80211 => data,
            LinkType::Radiotap => match strip_radiotap(data) {
                Some(b) => b,
                None => return vec![],
            },
        };

        let frame = match parse_dot11(frame_bytes) {
            Some(f) => f,
            None => return vec![],
        };

        self.process_frame(&frame)
    }

    /// Process a pre-parsed frame.
    pub fn process_frame(&mut self, frame: &Dot11Frame) -> Vec<Alert> {
        let mut alerts = Vec::new();

        match frame {
            Dot11Frame::Deauth { src, .. } | Dot11Frame::Disassoc { src, .. } => {
                if let Some(alert) = self.deauth.record(src) {
                    alerts.push(alert);
                }
            }
            Dot11Frame::Beacon { bssid, ssid } => {
                if let Some(alert) = self.evil_twin.observe_beacon(ssid, bssid) {
                    alerts.push(alert);
                }
            }
            Dot11Frame::Other { .. } => {}
        }

        alerts
    }

    /// Drain idle entries from the deauth tracker.
    pub fn evict_idle(&mut self, idle_ms: u64) -> usize {
        self.deauth.evict_idle(idle_ms)
    }
}
