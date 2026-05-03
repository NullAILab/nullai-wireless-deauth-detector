//! CLI entry point for the wireless deauth detector.
//!
//! Usage:
//!   deauth-detect --file capture.pcap [--threshold 10] [--window 1000]
//!   deauth-detect --help

use std::env;
use std::fs::File;
use std::io::{self, BufReader};
use std::process;

use deauth_detector::alert::{Alert, AlertKind};
use deauth_detector::detector::{DeauthFloodDetector, EvilTwinDetector};
use deauth_detector::engine::{Engine, LinkType};
use deauth_detector::pcap_reader::PcapReader;

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return;
    }

    let mut file_path: Option<String> = None;
    let mut threshold: usize = 10;
    let mut window_ms: u64 = 1_000;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--file" | "-f" => {
                i += 1;
                file_path = args.get(i).cloned();
            }
            "--threshold" | "-t" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    threshold = v.parse().unwrap_or(10);
                }
            }
            "--window" | "-w" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    window_ms = v.parse().unwrap_or(1_000);
                }
            }
            _ => {}
        }
        i += 1;
    }

    let path = match file_path {
        Some(p) => p,
        None => {
            eprintln!("Error: --file <capture.pcap> is required");
            print_help();
            process::exit(1);
        }
    };

    match scan_file(&path, threshold, window_ms) {
        Ok(alerts) => {
            if alerts.is_empty() {
                println!("No threats detected.");
            } else {
                println!("{} alert(s) found:\n", alerts.len());
                for a in &alerts {
                    print_alert(a);
                }
                process::exit(2);
            }
        }
        Err(e) => {
            eprintln!("Error reading '{}': {}", path, e);
            process::exit(1);
        }
    }
}

fn scan_file(
    path: &str,
    threshold: usize,
    window_ms: u64,
) -> io::Result<Vec<Alert>> {
    let f = File::open(path)?;
    let reader = BufReader::new(f);
    let mut pcap = PcapReader::new(reader)?;

    let link_type = LinkType::from_dlt(pcap.header.link_type).unwrap_or_else(|| {
        eprintln!(
            "Warning: unknown link type {} — treating as raw 802.11",
            pcap.header.link_type
        );
        LinkType::Raw80211
    });

    let deauth = DeauthFloodDetector::new(window_ms, threshold);
    let evil_twin = EvilTwinDetector::new();
    let mut engine = Engine::with_detectors(link_type, deauth, evil_twin);

    let mut all_alerts: Vec<Alert> = Vec::new();

    while let Some(pkt) = pcap.next_packet()? {
        let mut alerts = engine.process_packet(&pkt.data);
        all_alerts.append(&mut alerts);
    }

    Ok(all_alerts)
}

fn print_alert(a: &Alert) {
    match &a.kind {
        AlertKind::DeauthFlood { attacker, frame_count, window_ms } => {
            println!(
                "  [DEAUTH FLOOD] {} — {} frames in {}ms",
                attacker, frame_count, window_ms
            );
        }
        AlertKind::EvilTwin { ssid, known_bssid, rogue_bssid } => {
            println!(
                "  [EVIL TWIN] SSID '{}' — legit: {} rogue: {}",
                ssid, known_bssid, rogue_bssid
            );
        }
    }
}

fn print_help() {
    println!(
        "deauth-detect — 802.11 deauth flood and evil-twin detector\n\
         \n\
         USAGE:\n\
         \  deauth-detect --file <capture.pcap> [options]\n\
         \n\
         OPTIONS:\n\
         \  -f, --file <path>        PCAP file to analyse (required)\n\
         \  -t, --threshold <n>      Deauth frames per window to trigger alert (default: 10)\n\
         \  -w, --window <ms>        Sliding window size in milliseconds (default: 1000)\n\
         \  -h, --help               Show this help\n\
         \n\
         EXIT CODES:\n\
         \  0  No threats detected\n\
         \  1  Error (file not found, invalid format)\n\
         \  2  Threats detected"
    );
}
