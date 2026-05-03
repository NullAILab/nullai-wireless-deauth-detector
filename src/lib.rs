/// Wireless deauthentication attack detector.
///
/// Parses raw 802.11 management frames, detects deauth floods via a sliding
/// window counter, and identifies Evil Twin / Rogue AP attacks by tracking
/// SSID → BSSID mappings.  No external crates; no hardware required for
/// tests — all detection logic is exercised via crafted byte vectors.

pub mod alert;
pub mod detector;
pub mod engine;
pub mod frames;
pub mod pcap_reader;
