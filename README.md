# Wireless Deauth Detector

![Rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust)
![Tests](https://img.shields.io/badge/tests-33%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT%20%2B%20Responsible%20Use-blue)

The 802.11 deauthentication frame has no authentication requirement — any device can forge one and silently disconnect every client on a Wi-Fi network. Attackers use deauth floods to force clients off a legitimate AP, drive them to a rogue Evil Twin, and intercept credentials in transit. This tool parses raw 802.11 management frames from a PCAP file, detects deauth/disassoc floods via a sliding-window counter, and identifies Evil Twin attacks by tracking SSID → BSSID bindings. Every detection component uses an injectable clock so all 33 tests run fully offline without sleeping or real hardware.

## Features

- **802.11 frame parser** — decodes management frames: Beacon (subtype 8), Disassociation (10), Deauthentication (12)
- **Deauth flood detector** — sliding window counts deauth + disassoc frames per source MAC; alerts on threshold breach
- **Evil Twin detector** — maps SSID → first-seen BSSID; alerts when the same SSID broadcasts from a different BSSID
- **Injectable clock** — `Box<dyn Fn() -> u64 + Send>` parameter for deterministic time-based testing
- **Minimal PCAP reader** — reads libpcap files with no external crates; skips Ethernet/IP/UDP headers to raw 802.11
- **CLI** — `--file`, `--threshold`, `--window` flags; exits with code 2 when threats are detected
- **Zero external crates** — pure Rust stdlib

## Tech Stack

| Component | Technology |
|-----------|------------|
| Language | Rust (stable) |
| Binary parsing | `std::io`, manual byte slicing |
| PCAP reading | Custom reader (no external crates) |
| Testing | `cargo test` |

## Project Structure

```
31-wireless-deauth-detector/
├── Cargo.toml
├── src/
│   ├── lib.rs              ← Re-exports all modules
│   ├── frames.rs           ← 802.11 frame parsing + test frame builders
│   ├── pcap_reader.rs      ← Minimal PCAP file reader
│   ├── alert.rs            ← Alert / AlertKind / Severity types
│   ├── engine.rs           ← Orchestrates detectors over a packet stream
│   ├── detector/
│   │   ├── mod.rs
│   │   ├── deauth.rs       ← Sliding-window flood detector
│   │   └── evil_twin.rs    ← SSID→BSSID binding tracker
│   └── main.rs             ← CLI entry point
└── tests/
    └── test_detector.rs    ← 33 integration tests, fully offline
```

## Build & Run

```bash
# Requires Rust stable (https://rustup.rs)
cargo build --release

# Scan a PCAP file for deauth floods and evil twins
./target/release/deauth-detect --file capture.pcap

# Custom threshold (5 frames) and window (2000 ms)
./target/release/deauth-detect \
  --file capture.pcap \
  --threshold 5 \
  --window 2000

# Capture live traffic first (requires monitor mode + root)
sudo iw wlan0 set monitor none
sudo tcpdump -i wlan0 -w capture.pcap type mgt
./target/release/deauth-detect --file capture.pcap
```

**Exit codes:**

| Code | Meaning              |
|------|----------------------|
| 0    | No threats detected  |
| 1    | Error / invalid file |
| 2    | Threats detected     |

## Running Tests

```bash
cargo test
```

All 33 tests are fully offline — crafted byte vectors replace real frames; injectable clock eliminates real-time waits.

## How It Works

**Deauth flood detection:**
A sliding window of `window_ms` milliseconds tracks the count of deauth + disassoc frames seen from each source MAC. When `count >= threshold`, a HIGH-severity alert fires. The window resets automatically when more than `window_ms` has elapsed since the first frame.

**Evil Twin detection:**
On every Beacon frame, the SSID is looked up in a hash map. If no entry exists, the current BSSID is stored. If an entry exists with a *different* BSSID, a CRITICAL-severity alert fires — two APs are advertising the same network name from different hardware.

## 802.11 Management Frame Layout

```
Byte 0       : Frame Control byte 0 (Protocol | Type | Subtype)
Byte 1       : Frame Control byte 1 (Flags)
Bytes  2..4  : Duration
Bytes  4..10 : Destination MAC
Bytes 10..16 : Source MAC
Bytes 16..22 : BSSID
Bytes 22..24 : Sequence Control
Bytes 24..   : Frame Body (reason code, IEs, …)
```

## References

- [IEEE 802.11-2020 Standard](https://standards.ieee.org/ieee/802.11/7028/)
- [OWASP Wireless Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [Aircrack-ng Deauth Attack Documentation](https://www.aircrack-ng.org/doku.php?id=deauthentication)

## License

MIT License + Responsible Use Guidelines. See [LICENSE](LICENSE) for full terms.
