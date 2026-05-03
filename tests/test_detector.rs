use std::io::Cursor;
use std::sync::{Arc, Mutex};

use deauth_detector::alert::{AlertKind, Severity};
use deauth_detector::detector::{DeauthFloodDetector, EvilTwinDetector};
use deauth_detector::engine::{Engine, LinkType};
use deauth_detector::frames::{
    build_beacon, build_deauth, build_disassoc, extract_ssid, parse_dot11,
    strip_radiotap, Dot11Frame, MacAddr,
};
use deauth_detector::pcap_reader::{build_pcap, PcapReader};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn mac(b: [u8; 6]) -> MacAddr {
    MacAddr(b)
}

fn make_clock(start_ms: u64) -> (Box<dyn Fn() -> u64 + Send>, Arc<Mutex<u64>>) {
    let t = Arc::new(Mutex::new(start_ms));
    let t2 = Arc::clone(&t);
    let get = move || *t2.lock().unwrap();
    (Box::new(get), t)
}

fn advance(clock: &Arc<Mutex<u64>>, by_ms: u64) {
    *clock.lock().unwrap() += by_ms;
}

// ---------------------------------------------------------------------------
// MacAddr
// ---------------------------------------------------------------------------

#[test]
fn mac_addr_display() {
    let m = mac([0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33]);
    assert_eq!(m.to_string(), "AA:BB:CC:11:22:33");
}

#[test]
fn mac_addr_broadcast() {
    let b = MacAddr::broadcast();
    assert!(b.is_broadcast());
    assert!(!mac([0xAA; 6]).is_broadcast());
}

#[test]
fn mac_addr_equality() {
    assert_eq!(mac([1, 2, 3, 4, 5, 6]), mac([1, 2, 3, 4, 5, 6]));
    assert_ne!(mac([1, 2, 3, 4, 5, 6]), mac([6, 5, 4, 3, 2, 1]));
}

// ---------------------------------------------------------------------------
// Frame builder / parser round-trips
// ---------------------------------------------------------------------------

#[test]
fn parse_deauth_frame() {
    let src = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let dst = [0xFF; 6];
    let bssid = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let data = build_deauth(src, dst, bssid, 7);

    match parse_dot11(&data) {
        Some(Dot11Frame::Deauth {
            src: s,
            dst: d,
            bssid: b,
            reason_code,
        }) => {
            assert_eq!(s.0, src);
            assert_eq!(d.0, dst);
            assert_eq!(b.0, bssid);
            assert_eq!(reason_code, 7);
        }
        other => panic!("Expected Deauth, got {:?}", other),
    }
}

#[test]
fn parse_disassoc_frame() {
    let src = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01];
    let dst = [0xFF; 6];
    let bssid = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let data = build_disassoc(src, dst, bssid, 3);

    match parse_dot11(&data) {
        Some(Dot11Frame::Disassoc { reason_code, .. }) => {
            assert_eq!(reason_code, 3);
        }
        other => panic!("Expected Disassoc, got {:?}", other),
    }
}

#[test]
fn parse_beacon_with_ssid() {
    let bssid = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let data = build_beacon(bssid, "MyNetwork");

    match parse_dot11(&data) {
        Some(Dot11Frame::Beacon { bssid: b, ssid }) => {
            assert_eq!(b.0, bssid);
            assert_eq!(ssid, "MyNetwork");
        }
        other => panic!("Expected Beacon, got {:?}", other),
    }
}

#[test]
fn parse_beacon_empty_ssid() {
    let data = build_beacon([0u8; 6], "");
    match parse_dot11(&data) {
        Some(Dot11Frame::Beacon { ssid, .. }) => assert_eq!(ssid, ""),
        other => panic!("Expected Beacon, got {:?}", other),
    }
}

#[test]
fn parse_returns_none_for_short_frame() {
    assert!(parse_dot11(&[]).is_none());
    assert!(parse_dot11(&[0xC0]).is_none());
    // 2 bytes FC only — less than 24 needed for mgmt frame
    assert!(parse_dot11(&[0xC0, 0x00, 0x00, 0x00]).is_none());
}

#[test]
fn parse_non_management_returns_other() {
    // Frame type = 2 (data), so byte0 = (0 << 4) | (2 << 2) = 0x08
    let mut data = vec![0x08_u8, 0x00];
    data.extend_from_slice(&[0u8; 22]);
    match parse_dot11(&data) {
        Some(Dot11Frame::Other { frame_type, .. }) => assert_eq!(frame_type, 2),
        other => panic!("Expected Other, got {:?}", other),
    }
}

// ---------------------------------------------------------------------------
// extract_ssid
// ---------------------------------------------------------------------------

#[test]
fn extract_ssid_from_ie_stream() {
    let ssid = b"CoffeeShop";
    let mut ies = vec![0u8, ssid.len() as u8];
    ies.extend_from_slice(ssid);
    ies.extend_from_slice(&[1, 4, 0x82, 0x84, 0x8b, 0x96]); // supported rates
    assert_eq!(extract_ssid(&ies), Some("CoffeeShop".to_owned()));
}

#[test]
fn extract_ssid_missing_returns_none() {
    // Only supported-rates IE, no SSID
    let ies = [1u8, 4, 0x82, 0x84, 0x8b, 0x96];
    assert_eq!(extract_ssid(&ies), None);
}

// ---------------------------------------------------------------------------
// strip_radiotap
// ---------------------------------------------------------------------------

#[test]
fn strip_radiotap_removes_header() {
    // Build a fake radiotap header of length 8, followed by 802.11 payload
    let payload = b"dot11data";
    let mut pkt = vec![0u8, 0, 8, 0]; // revision, pad, len=8 (LE), present
    pkt.extend_from_slice(&[0u8; 4]); // rest of 8-byte header
    pkt.extend_from_slice(payload);
    assert_eq!(strip_radiotap(&pkt), Some(payload.as_ref()));
}

#[test]
fn strip_radiotap_too_short_returns_none() {
    assert_eq!(strip_radiotap(&[0u8; 2]), None);
    // Length field says 100 but data is only 10 bytes
    let pkt = vec![0u8, 0, 100, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(strip_radiotap(&pkt), None);
}

// ---------------------------------------------------------------------------
// PCAP reader
// ---------------------------------------------------------------------------

#[test]
fn pcap_reader_round_trip() {
    let ap = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let client = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    let pkt1 = build_deauth(ap, client, ap, 7);
    let pkt2 = build_beacon(ap, "TestNet");

    let pcap_data = build_pcap(105, &[pkt1.clone(), pkt2.clone()]);
    let cursor = Cursor::new(pcap_data);
    let mut reader = PcapReader::new(cursor).unwrap();

    assert_eq!(reader.header.link_type, 105);
    assert!(!reader.header.big_endian);

    let p1 = reader.next_packet().unwrap().unwrap();
    assert_eq!(p1.data, pkt1);
    assert_eq!(p1.ts_sec, 0);

    let p2 = reader.next_packet().unwrap().unwrap();
    assert_eq!(p2.data, pkt2);
    assert_eq!(p2.ts_sec, 1);

    assert!(reader.next_packet().unwrap().is_none());
}

#[test]
fn pcap_reader_empty_file_returns_header_then_none() {
    let pcap_data = build_pcap(105, &[]);
    let cursor = Cursor::new(pcap_data);
    let mut reader = PcapReader::new(cursor).unwrap();
    assert!(reader.next_packet().unwrap().is_none());
}

#[test]
fn pcap_reader_invalid_magic_errors() {
    let mut bad = vec![0xDE_u8, 0xAD, 0xBE, 0xEF];
    bad.extend_from_slice(&[0u8; 20]);
    let cursor = Cursor::new(bad);
    assert!(PcapReader::new(cursor).is_err());
}

// ---------------------------------------------------------------------------
// DeauthFloodDetector
// ---------------------------------------------------------------------------

#[test]
fn deauth_no_alert_below_threshold() {
    let (clock, _t) = make_clock(0);
    let mut det = DeauthFloodDetector::with_clock(1000, 5, clock);
    let src = mac([0xAA; 6]);
    for _ in 0..4 {
        assert!(det.record(&src).is_none());
    }
}

#[test]
fn deauth_alert_at_threshold() {
    let (clock, _t) = make_clock(0);
    let mut det = DeauthFloodDetector::with_clock(1000, 5, clock);
    let src = mac([0xBB; 6]);
    for _ in 0..4 {
        det.record(&src);
    }
    let alert = det.record(&src).expect("Expected alert at threshold");
    assert_eq!(alert.severity, Severity::High);
    match &alert.kind {
        AlertKind::DeauthFlood { attacker, frame_count, .. } => {
            assert_eq!(*attacker, src);
            assert_eq!(*frame_count, 5);
        }
        _ => panic!("Wrong alert kind"),
    }
}

#[test]
fn deauth_window_expiry_resets_count() {
    let (clock, t) = make_clock(0);
    let mut det = DeauthFloodDetector::with_clock(1000, 5, clock);
    let src = mac([0xCC; 6]);
    // Send 4 frames, then advance past the window
    for _ in 0..4 {
        det.record(&src);
    }
    advance(&t, 1500); // past 1-second window
    // These 4 new frames should not trigger an alert (window reset)
    for _ in 0..4 {
        assert!(det.record(&src).is_none());
    }
}

#[test]
fn deauth_separate_sources_tracked_independently() {
    let (clock, _t) = make_clock(0);
    let mut det = DeauthFloodDetector::with_clock(1000, 5, clock);
    let src_a = mac([0x0A; 6]);
    let src_b = mac([0x0B; 6]);
    // 4 from A, 4 from B — neither should trigger
    for _ in 0..4 {
        assert!(det.record(&src_a).is_none());
        assert!(det.record(&src_b).is_none());
    }
}

#[test]
fn deauth_tracked_sources_count() {
    let (clock, _t) = make_clock(0);
    let mut det = DeauthFloodDetector::with_clock(1000, 5, clock);
    det.record(&mac([0x01; 6]));
    det.record(&mac([0x02; 6]));
    assert_eq!(det.tracked_sources(), 2);
}

#[test]
fn deauth_evict_idle() {
    let (clock, t) = make_clock(0);
    let mut det = DeauthFloodDetector::with_clock(1000, 5, clock);
    det.record(&mac([0x01; 6]));
    advance(&t, 5000);
    let evicted = det.evict_idle(3000);
    assert_eq!(evicted, 1);
    assert_eq!(det.tracked_sources(), 0);
}

// ---------------------------------------------------------------------------
// EvilTwinDetector
// ---------------------------------------------------------------------------

#[test]
fn evil_twin_first_beacon_no_alert() {
    let mut det = EvilTwinDetector::new();
    let bssid = mac([0xAA; 6]);
    assert!(det.observe_beacon("MyNet", &bssid).is_none());
    assert_eq!(det.tracked_ssids(), 1);
}

#[test]
fn evil_twin_same_bssid_no_alert() {
    let mut det = EvilTwinDetector::new();
    let bssid = mac([0xBB; 6]);
    det.observe_beacon("MyNet", &bssid);
    assert!(det.observe_beacon("MyNet", &bssid).is_none());
}

#[test]
fn evil_twin_different_bssid_triggers_alert() {
    let (clock, _t) = make_clock(1000);
    let mut det = EvilTwinDetector::with_clock(clock);
    let legit = mac([0xAA; 6]);
    let rogue = mac([0xBB; 6]);
    det.observe_beacon("CoffeeShop", &legit);
    let alert = det
        .observe_beacon("CoffeeShop", &rogue)
        .expect("Expected evil twin alert");
    assert_eq!(alert.severity, Severity::Critical);
    match &alert.kind {
        AlertKind::EvilTwin { ssid, known_bssid, rogue_bssid } => {
            assert_eq!(ssid, "CoffeeShop");
            assert_eq!(*known_bssid, legit);
            assert_eq!(*rogue_bssid, rogue);
        }
        _ => panic!("Wrong alert kind"),
    }
}

#[test]
fn evil_twin_hidden_ssid_skipped() {
    let mut det = EvilTwinDetector::new();
    let bssid1 = mac([0xAA; 6]);
    let bssid2 = mac([0xBB; 6]);
    // Empty SSID = hidden network — should never alert
    assert!(det.observe_beacon("", &bssid1).is_none());
    assert!(det.observe_beacon("", &bssid2).is_none());
}

#[test]
fn evil_twin_trust_bssid_updates_known() {
    let mut det = EvilTwinDetector::new();
    let legit = mac([0xAA; 6]);
    let rogue = mac([0xBB; 6]);
    det.observe_beacon("Corp", &legit);
    // Attacker's AP detected — admin trusts the rogue after investigation
    det.trust_bssid("Corp", rogue);
    // Now rogue is the trusted BSSID — legit comes in, should not alert
    // (legit is now the "rogue" from the detector's perspective)
    assert!(det.observe_beacon("Corp", &rogue).is_none());
}

#[test]
fn evil_twin_forget_ssid_clears_entry() {
    let mut det = EvilTwinDetector::new();
    let b = mac([0xCC; 6]);
    det.observe_beacon("Net", &b);
    det.forget_ssid("Net");
    assert_eq!(det.tracked_ssids(), 0);
    // Re-adding should not alert
    assert!(det.observe_beacon("Net", &mac([0xDD; 6])).is_none());
}

// ---------------------------------------------------------------------------
// Engine integration
// ---------------------------------------------------------------------------

#[test]
fn engine_deauth_flood_via_process_frame() {
    let (clock, _t) = make_clock(0);
    let deauth_det = DeauthFloodDetector::with_clock(1000, 3, clock);
    let mut engine = Engine::with_detectors(
        LinkType::Raw80211,
        deauth_det,
        EvilTwinDetector::new(),
    );

    let ap = [0xAA; 6];
    let client = [0xBB; 6];
    let frame = Dot11Frame::Deauth {
        src: MacAddr(ap),
        dst: MacAddr(client),
        bssid: MacAddr(ap),
        reason_code: 7,
    };

    assert!(engine.process_frame(&frame).is_empty());
    assert!(engine.process_frame(&frame).is_empty());
    // Third frame hits threshold = 3
    let alerts = engine.process_frame(&frame);
    assert_eq!(alerts.len(), 1);
}

#[test]
fn engine_process_raw_packet_deauth() {
    let (clock, _t) = make_clock(0);
    let deauth_det = DeauthFloodDetector::with_clock(1000, 1, clock);
    let mut engine = Engine::with_detectors(
        LinkType::Raw80211,
        deauth_det,
        EvilTwinDetector::new(),
    );

    let pkt = build_deauth([0xAA; 6], [0xFF; 6], [0xAA; 6], 7);
    let alerts = engine.process_packet(&pkt);
    assert_eq!(alerts.len(), 1);
}

#[test]
fn engine_evil_twin_via_process_frame() {
    let mut engine = Engine::new(LinkType::Raw80211);
    let ssid = "Hotel_WiFi";
    let legit_bssid = MacAddr([0x10; 6]);
    let rogue_bssid = MacAddr([0x20; 6]);

    let b1 = Dot11Frame::Beacon { bssid: legit_bssid, ssid: ssid.to_owned() };
    let b2 = Dot11Frame::Beacon { bssid: rogue_bssid, ssid: ssid.to_owned() };

    assert!(engine.process_frame(&b1).is_empty());
    let alerts = engine.process_frame(&b2);
    assert_eq!(alerts.len(), 1);
    assert!(matches!(alerts[0].kind, AlertKind::EvilTwin { .. }));
}

#[test]
fn engine_processes_full_pcap() {
    let ap = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let client = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];

    // Build a PCAP with 5 deauth frames (threshold=3) + 1 beacon
    let mut pkts: Vec<Vec<u8>> = (0..5)
        .map(|_| build_deauth(ap, client, ap, 7))
        .collect();
    pkts.push(build_beacon(ap, "LegitNet"));

    let pcap_bytes = build_pcap(105, &pkts);
    let cursor = Cursor::new(pcap_bytes);
    let mut reader = PcapReader::new(cursor).unwrap();

    let link_type = LinkType::from_dlt(reader.header.link_type).unwrap();
    let deauth_det = DeauthFloodDetector::new(1_000, 3);
    let mut engine = Engine::with_detectors(link_type, deauth_det, EvilTwinDetector::new());

    let mut all_alerts = Vec::new();
    while let Some(pkt) = reader.next_packet().unwrap() {
        all_alerts.extend(engine.process_packet(&pkt.data));
    }

    // Should have at least one flood alert (frames 3, 4, 5 all trigger)
    assert!(!all_alerts.is_empty());
    assert!(all_alerts
        .iter()
        .any(|a| matches!(a.kind, AlertKind::DeauthFlood { .. })));
}

#[test]
fn link_type_from_dlt() {
    assert_eq!(LinkType::from_dlt(105), Some(LinkType::Raw80211));
    assert_eq!(LinkType::from_dlt(127), Some(LinkType::Radiotap));
    assert_eq!(LinkType::from_dlt(1), None);
}
