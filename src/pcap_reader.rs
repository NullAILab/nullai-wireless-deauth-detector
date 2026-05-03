//! Minimal PCAP file reader.
//!
//! Supports the classic pcap format (magic 0xa1b2c3d4 / 0xd4c3b2a1).
//! Does not support pcapng.
//!
//! Link-type constants (DLT values):
//!   105 — IEEE 802.11 raw (no radiotap)
//!   127 — IEEE 802.11 with radiotap header
//!
//! Use with `std::io::Cursor<Vec<u8>>` in tests.

use std::io::{self, Read};

/// PCAP global header fields we care about.
#[derive(Debug, Clone)]
pub struct PcapHeader {
    /// True if the file is big-endian (magic = 0xd4c3b2a1).
    pub big_endian: bool,
    /// Data link type (DLT).
    pub link_type: u32,
}

/// A single captured packet.
#[derive(Debug, Clone)]
pub struct PcapPacket {
    pub ts_sec: u32,
    pub ts_usec: u32,
    pub data: Vec<u8>,
}

/// A streaming PCAP reader.
pub struct PcapReader<R: Read> {
    reader: R,
    pub header: PcapHeader,
}

impl<R: Read> PcapReader<R> {
    /// Open a PCAP stream.  Reads and validates the global header.
    pub fn new(mut reader: R) -> io::Result<Self> {
        let mut buf = [0u8; 24];
        reader.read_exact(&mut buf)?;

        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let big_endian = match magic {
            0xa1b2c3d4 => false,
            0xd4c3b2a1 => true,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unrecognised PCAP magic: 0x{:08X}", other),
                ))
            }
        };

        let read_u32 = |b: &[u8]| -> u32 {
            if big_endian {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            } else {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            }
        };

        let link_type = read_u32(&buf[20..24]);

        Ok(Self {
            reader,
            header: PcapHeader { big_endian, link_type },
        })
    }

    /// Read the next packet record.  Returns `None` at end-of-file.
    pub fn next_packet(&mut self) -> io::Result<Option<PcapPacket>> {
        let mut rec_hdr = [0u8; 16];
        match self.reader.read_exact(&mut rec_hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }

        let read_u32 = |b: &[u8]| -> u32 {
            if self.header.big_endian {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            } else {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            }
        };

        let ts_sec = read_u32(&rec_hdr[0..4]);
        let ts_usec = read_u32(&rec_hdr[4..8]);
        let cap_len = read_u32(&rec_hdr[8..12]) as usize;
        // orig_len at [12..16] is ignored.

        let mut data = vec![0u8; cap_len];
        self.reader.read_exact(&mut data)?;

        Ok(Some(PcapPacket { ts_sec, ts_usec, data }))
    }
}

// ---------------------------------------------------------------------------
// PCAP builder (for tests)
// ---------------------------------------------------------------------------

/// Build a minimal PCAP byte stream containing the given raw packets.
///
/// `link_type` should be 105 (raw 802.11) or 127 (radiotap + 802.11).
pub fn build_pcap(link_type: u32, packets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();

    // Global header (little-endian, magic 0xa1b2c3d4)
    out.extend_from_slice(&0xa1b2c3d4_u32.to_le_bytes()); // magic
    out.extend_from_slice(&2_u16.to_le_bytes());           // major
    out.extend_from_slice(&4_u16.to_le_bytes());           // minor
    out.extend_from_slice(&0_i32.to_le_bytes());           // timezone
    out.extend_from_slice(&0_u32.to_le_bytes());           // sig figs
    out.extend_from_slice(&65535_u32.to_le_bytes());       // snaplen
    out.extend_from_slice(&link_type.to_le_bytes());       // link type

    for (i, pkt) in packets.iter().enumerate() {
        let ts_sec = i as u32;
        let cap_len = pkt.len() as u32;
        out.extend_from_slice(&ts_sec.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes()); // usec
        out.extend_from_slice(&cap_len.to_le_bytes());
        out.extend_from_slice(&cap_len.to_le_bytes()); // orig len
        out.extend_from_slice(pkt);
    }

    out
}
