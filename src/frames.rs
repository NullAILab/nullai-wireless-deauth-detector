//! 802.11 management frame parsing.
//!
//! Only management frames (type = 0) are parsed in detail.  The parser is
//! deliberately minimal: it handles Beacon, Deauth, and Disassoc frames and
//! returns `Dot11Frame::Other` for everything else.
//!
//! Frame-control layout (two bytes, little-endian on-wire):
//!
//!   Byte 0  bits 0-1 : Protocol version (always 0)
//!           bits 2-3 : Frame type (0=Management, 1=Control, 2=Data)
//!           bits 4-7 : Subtype
//!   Byte 1  bits 0-7 : Flags (ToDS, FromDS, …)
//!
//! Management-frame header (after frame control):
//!   Duration   2 bytes
//!   DA         6 bytes
//!   SA         6 bytes
//!   BSSID      6 bytes
//!   Seq ctrl   2 bytes
//!   Body       variable

use std::fmt;

// ---------------------------------------------------------------------------
// MAC address
// ---------------------------------------------------------------------------

/// A six-byte IEEE 802 MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub fn broadcast() -> Self {
        MacAddr([0xFF; 6])
    }

    pub fn is_broadcast(&self) -> bool {
        self.0 == [0xFF; 6]
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

// ---------------------------------------------------------------------------
// Frame type helpers
// ---------------------------------------------------------------------------

/// Management subtypes we care about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MgmtSubtype {
    Beacon,          // 8
    Disassoc,        // 10
    Deauth,          // 12
    Other(u8),
}

impl MgmtSubtype {
    fn from_u8(n: u8) -> Self {
        match n {
            8 => Self::Beacon,
            10 => Self::Disassoc,
            12 => Self::Deauth,
            other => Self::Other(other),
        }
    }
}

// ---------------------------------------------------------------------------
// Parsed frame variants
// ---------------------------------------------------------------------------

/// A parsed 802.11 frame.  Variants carry only the fields used by the
/// detectors; everything else is discarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dot11Frame {
    /// Deauthentication management frame.
    Deauth {
        src: MacAddr,
        dst: MacAddr,
        bssid: MacAddr,
        reason_code: u16,
    },
    /// Disassociation management frame.
    Disassoc {
        src: MacAddr,
        dst: MacAddr,
        bssid: MacAddr,
        reason_code: u16,
    },
    /// Beacon frame — carries the AP's SSID.
    Beacon {
        bssid: MacAddr,
        ssid: String,
    },
    /// Any frame we don't parse in detail.
    Other {
        frame_type: u8,
        subtype: u8,
    },
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/// Parse a raw 802.11 frame from a byte slice.
///
/// Returns `None` if the slice is too short or malformed.
/// Radiotap headers must be stripped before calling this function.
pub fn parse_dot11(data: &[u8]) -> Option<Dot11Frame> {
    if data.len() < 2 {
        return None;
    }

    let fc0 = data[0];
    let frame_type = (fc0 >> 2) & 0x03;
    let subtype = (fc0 >> 4) & 0x0F;

    if frame_type != 0 {
        // Not a management frame — skip.
        return Some(Dot11Frame::Other { frame_type, subtype });
    }

    // Management frame header:
    // [0..2]  frame control (already read)
    // [2..4]  duration
    // [4..10] DA
    // [10..16] SA
    // [16..22] BSSID
    // [22..24] sequence control
    // [24..]  body
    if data.len() < 24 {
        return None;
    }

    let dst = mac(&data[4..10]);
    let src = mac(&data[10..16]);
    let bssid = mac(&data[16..22]);
    let body = &data[24..];

    match MgmtSubtype::from_u8(subtype) {
        MgmtSubtype::Deauth => {
            let reason_code = if body.len() >= 2 {
                u16::from_le_bytes([body[0], body[1]])
            } else {
                0
            };
            Some(Dot11Frame::Deauth { src, dst, bssid, reason_code })
        }
        MgmtSubtype::Disassoc => {
            let reason_code = if body.len() >= 2 {
                u16::from_le_bytes([body[0], body[1]])
            } else {
                0
            };
            Some(Dot11Frame::Disassoc { src, dst, bssid, reason_code })
        }
        MgmtSubtype::Beacon => {
            // Beacon body: timestamp(8) + interval(2) + capability(2) + IEs
            let ssid = if body.len() >= 12 {
                extract_ssid(&body[12..]).unwrap_or_default()
            } else {
                String::new()
            };
            Some(Dot11Frame::Beacon { bssid, ssid })
        }
        MgmtSubtype::Other(_) => Some(Dot11Frame::Other { frame_type, subtype }),
    }
}

/// Strip a radiotap header and return the 802.11 payload.
///
/// Returns `None` if the data is too short or the length field is invalid.
pub fn strip_radiotap(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 4 {
        return None;
    }
    // Radiotap header length is at bytes [2..4] (little-endian).
    let hdr_len = u16::from_le_bytes([data[2], data[3]]) as usize;
    if hdr_len > data.len() {
        return None;
    }
    Some(&data[hdr_len..])
}

// ---------------------------------------------------------------------------
// Tagged-element (IE) parser
// ---------------------------------------------------------------------------

/// Search the IE stream for the SSID element (tag 0) and return its value.
pub fn extract_ssid(ies: &[u8]) -> Option<String> {
    let mut pos = 0;
    while pos + 2 <= ies.len() {
        let tag = ies[pos];
        let len = ies[pos + 1] as usize;
        pos += 2;
        if pos + len > ies.len() {
            break;
        }
        if tag == 0 {
            // SSID element
            return Some(String::from_utf8_lossy(&ies[pos..pos + len]).into_owned());
        }
        pos += len;
    }
    None
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn mac(b: &[u8]) -> MacAddr {
    MacAddr([b[0], b[1], b[2], b[3], b[4], b[5]])
}

// ---------------------------------------------------------------------------
// Frame builders (used in tests)
// ---------------------------------------------------------------------------

/// Build a minimal 802.11 deauthentication frame as a byte vector.
pub fn build_deauth(src: [u8; 6], dst: [u8; 6], bssid: [u8; 6], reason: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(26);
    // Frame control: type=management(0), subtype=deauth(12) → byte0 = 0xC0
    v.extend_from_slice(&[0xC0, 0x00]);
    // Duration
    v.extend_from_slice(&[0x00, 0x00]);
    v.extend_from_slice(&dst);
    v.extend_from_slice(&src);
    v.extend_from_slice(&bssid);
    // Sequence control
    v.extend_from_slice(&[0x00, 0x00]);
    // Reason code
    v.extend_from_slice(&reason.to_le_bytes());
    v
}

/// Build a minimal 802.11 disassociation frame.
pub fn build_disassoc(src: [u8; 6], dst: [u8; 6], bssid: [u8; 6], reason: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(26);
    // Subtype 10 = 0b1010; byte0 = (10 << 4) | (0 << 2) | 0 = 0xA0
    v.extend_from_slice(&[0xA0, 0x00]);
    v.extend_from_slice(&[0x00, 0x00]);
    v.extend_from_slice(&dst);
    v.extend_from_slice(&src);
    v.extend_from_slice(&bssid);
    v.extend_from_slice(&[0x00, 0x00]);
    v.extend_from_slice(&reason.to_le_bytes());
    v
}

/// Build a minimal 802.11 beacon frame with the given SSID.
pub fn build_beacon(bssid: [u8; 6], ssid: &str) -> Vec<u8> {
    let broadcast = [0xFF_u8; 6];
    let mut v = Vec::new();
    // Subtype 8 = 0b1000; byte0 = (8 << 4) | 0 = 0x80
    v.extend_from_slice(&[0x80, 0x00]);
    v.extend_from_slice(&[0x00, 0x00]);       // duration
    v.extend_from_slice(&broadcast);           // DA (broadcast)
    v.extend_from_slice(&bssid);               // SA
    v.extend_from_slice(&bssid);               // BSSID
    v.extend_from_slice(&[0x00, 0x00]);        // sequence control
    // Beacon body fixed fields (12 bytes)
    v.extend_from_slice(&[0u8; 8]);            // timestamp
    v.extend_from_slice(&[0x64, 0x00]);        // beacon interval = 100 TUs
    v.extend_from_slice(&[0x01, 0x00]);        // capability info
    // SSID IE (tag 0)
    let ssid_bytes = ssid.as_bytes();
    v.push(0x00);
    v.push(ssid_bytes.len() as u8);
    v.extend_from_slice(ssid_bytes);
    v
}
