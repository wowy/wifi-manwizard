//! Replays scrubbed recordings of a real Wizard on firmware 1.4.0 and 1.9.0
//! (`tools/scrub_capture.py`), and tests what they do not hold.

use std::collections::BTreeSet;

use miniz_oxide::deflate::compress_to_vec_zlib;
use wifi_manwizard::{
    Akm, Cipher, Decoder, Error, Message, Request, Security, Width, parse_scan_results,
    write_pieces,
};

const ADDRESS: [u8; 6] = [2, 0, 0, 0, 0, 0];

const V1_4_0: &str = include_str!("data/scan-1.4.0.txt");
const V1_9_0: &str = include_str!("data/scan-1.9.0.txt");

fn recording(way: &str) -> Vec<Vec<u8>> {
    pieces(V1_4_0, way)
}

fn pieces(recording: &str, way: &str) -> Vec<Vec<u8>> {
    recording
        .lines()
        .filter_map(|line| line.strip_prefix(way)?.strip_prefix(' '))
        .map(|hex| {
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect()
        })
        .collect()
}

fn decode(pieces: impl IntoIterator<Item = Vec<u8>>) -> Vec<Message> {
    let mut decoder = Decoder::new();
    let mut messages = Vec::new();
    for piece in pieces {
        decoder.push(&piece);
        while let Some(message) = decoder.next_message() {
            messages.push(message.unwrap());
        }
    }
    messages
}

#[test]
fn requests_match_the_bytes_a_real_wizard_answered() {
    let sent: Vec<u8> = recording("tx").concat();
    let mut ours = Vec::new();
    for (i, request) in [
        Request::Version,
        Request::Device,
        Request::TriggerScan,
        Request::ScanResults,
    ]
    .into_iter()
    .enumerate()
    {
        ours.extend(request.encode(i as u16, i as u64, 1_700_000_000_000, ADDRESS));
    }
    assert!(sent.starts_with(&ours));
}

#[test]
fn a_sweep_decodes() {
    let messages = decode(recording("rx"));
    assert_eq!(
        messages.iter().filter(|m| **m == Message::ScanDone).count(),
        7
    );
    let Message::Response {
        id: Some(0),
        status: 200,
        body,
    } = &messages[0]
    else {
        panic!("{:?}", messages[0])
    };
    assert!(body.starts_with(br#"{"fwv":"1.4.0""#));

    let mut heard = Vec::new();
    for message in &messages {
        if let Message::Response { body, .. } = message
            && body.starts_with(br#"{"scan_result""#)
        {
            let batch = parse_scan_results(body);
            assert_eq!(batch.skipped, 0);
            heard.extend(batch.access_points);
        }
    }
    assert_eq!(heard.len(), 40);
    let channels: BTreeSet<u16> = heard.iter().map(|ap| ap.channel).collect();
    assert_eq!(
        channels,
        BTreeSet::from([1, 6, 10, 11, 40, 56, 64, 108, 149, 153, 157])
    );
    assert!(
        heard
            .iter()
            .all(|ap| (2412..=5885).contains(&ap.freq_mhz) && (-100..0).contains(&ap.rssi))
    );
    assert!(
        heard
            .iter()
            .all(|ap| ap.bssid[0] == 2 && ap.ssid.starts_with(b"net-"))
    );
    assert!(
        heard
            .iter()
            .any(|ap| ap.akm.is_some_and(|a| a.any(Akm::SAE) && a.any(Akm::PSK)))
    );
    assert!(heard.iter().any(|ap| ap.width == Some(Width::Mhz80)));
}

#[test]
fn firmware_1_9_0_adds_hidden_networks() {
    let mut batches = Vec::new();
    for message in decode(pieces(V1_9_0, "rx")) {
        if let Message::Response { body, .. } = message
            && body.starts_with(br#"{"scan_result""#)
        {
            batches.push(parse_scan_results(&body));
        }
    }
    assert!(batches.iter().all(|b| b.skipped == 0));
    let counts: Vec<usize> = batches.iter().map(|b| b.access_points.len()).collect();
    // The first is what was left from the scan before.
    assert_eq!(counts, [41, 15, 0, 10, 20, 5, 16]);
    let heard: Vec<_> = batches.into_iter().flat_map(|b| b.access_points).collect();
    assert_eq!(heard.iter().filter(|ap| ap.ssid.is_empty()).count(), 29);
    assert!(heard.iter().any(|ap| ap.is_open() == Some(true)));
    assert!(
        heard
            .iter()
            .any(|ap| ap.akm.is_some_and(|a| a.any(Akm::WPS) && a.any(Akm::PSK)))
    );
}

#[test]
fn how_notifications_are_split_does_not_matter() {
    let whole = recording("rx");
    let bytes = whole.concat();
    let expected = decode(whole);
    assert_eq!(decode(bytes.iter().map(|b| vec![*b])), expected);
    assert_eq!(decode([bytes]), expected);
}

#[test]
fn a_bad_frame_does_not_stop_the_next() {
    let mut decoder = Decoder::new();
    decoder.push(&[0, 0, 0, 6, 0, 0, 1, 0]);
    assert_eq!(decoder.next_message(), Some(Err(Error::Protocol(1))));
    decoder.push(&[0, 6, 0, 1, 3, 9]);
    assert!(matches!(
        decoder.next_message(),
        Some(Err(Error::Malformed(_)))
    ));
    let mut next = recording("rx")[0].clone();
    next[3] = 2; // its sequence number
    decoder.push(&next);
    assert!(matches!(
        decoder.next_message(),
        Some(Ok(Message::Response { id: Some(0), .. }))
    ));
}

/// What a decoder makes of a reply with this compressed body. Checks that it can read the next reply.
fn inflate(compressed: &[u8]) -> Result<Vec<u8>, Error> {
    let header = br#"{"type":"httpResponse","statusCode":200}"#;
    let mut decoder = Decoder::new();
    let mut read = |sequence: u16, flag: u8, body: &[u8]| {
        let mut packet = sequence.to_be_bytes().to_vec();
        packet.push(3);
        for (part, flag, content) in [(1, 0, &header[..]), (2, flag, body)] {
            packet.extend([part, 1, flag, 0]);
            packet.extend((content.len() as u32).to_be_bytes());
            packet.extend(content);
        }
        decoder.push(&u16::try_from(packet.len() + 2).unwrap().to_be_bytes());
        decoder.push(&packet);
        match decoder.next_message().unwrap()? {
            Message::Response { body, .. } => Ok(body),
            other => panic!("{other:?}"),
        }
    };
    let result = read(0, 1, compressed);
    assert_eq!(read(1, 0, b"{}"), Ok(b"{}".to_vec()));
    result
}

#[test]
fn a_damaged_compressed_body_does_not_inflate() {
    let body = br#"{"scan_result":[]}"#;
    let good = compress_to_vec_zlib(body, 6);
    assert_eq!(inflate(&good), Ok(body.to_vec()));
    for length in 1..good.len() {
        assert_eq!(
            inflate(&good[..length]),
            Err(Error::Inflate),
            "{length} bytes"
        );
    }
    // The header, then the checksum at the end.
    for at in [0, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert_eq!(inflate(&bad), Err(Error::Inflate), "byte {at}");
    }
}

#[test]
fn an_incomplete_huffman_table_does_not_inflate() {
    // "a", with a table of one distance code, of 1 bit. That much is allowed.
    let mut stream = [
        0x78, 0x9c, 0x05, 0xc0, 0x81, 0x00, 0x00, 0x00, 0x00, 0x80, 0x20, 0xd6, 0xfc, 0x25, 0x4a,
        0x00, 0x62, 0x00, 0x62,
    ];
    assert_eq!(inflate(&stream), Ok(b"a".to_vec()));
    // Now the code has 2 bits, which leaves others with no meaning. zlib refuses this too.
    stream[14] ^= 0x10;
    assert_eq!(inflate(&stream), Err(Error::Inflate));
}

#[test]
fn a_body_inflates_to_1_mib_at_most() {
    const LIMIT: usize = 1 << 20;
    let zeros = |length| compress_to_vec_zlib(&vec![0; length], 6);
    assert_eq!(inflate(&zeros(LIMIT)).map(|b| b.len()), Ok(LIMIT));
    assert_eq!(inflate(&zeros(LIMIT + 1)), Err(Error::Inflate));
}

#[test]
fn a_frame_too_short_for_a_sequence_number_is_lost_data_however_it_is_split() {
    for short in [&[0, 2][..], &[0, 3, 0]] {
        let bytes = [short, &[0, 6, 0, 1, 3, 9]].concat();
        for size in 1..=bytes.len() {
            let mut decoder = Decoder::new();
            let mut results = Vec::new();
            for piece in bytes.chunks(size) {
                decoder.push(piece);
                results.extend(std::iter::from_fn(|| decoder.next_message()));
            }
            assert_eq!(results, [Err(Error::OutOfStep)], "{short:?} by {size}");
        }
    }
}

#[test]
fn pieces_fit_the_connection_and_make_up_the_frame() {
    let frame = vec![7; 1300];
    for (mtu, longest) in [(0, 20), (23, 20), (247, 244), (515, 512), (517, 512)] {
        let pieces: Vec<_> = write_pieces(&frame, mtu).collect();
        assert_eq!(pieces.iter().map(|p| p.len()).max(), Some(longest));
        assert_eq!(pieces.concat(), frame);
    }
}

#[test]
fn a_lost_notification_is_reported_once() {
    let mut pieces = recording("rx");
    // Lose the end of the longest reply, as if it had come in a notification of its own.
    let longest = pieces.iter_mut().max_by_key(|p| p.len()).unwrap();
    longest.truncate(longest.len() / 2);
    let mut decoder = Decoder::new();
    let mut errors = Vec::new();
    for piece in &pieces {
        decoder.push(piece);
        while let Some(message) = decoder.next_message() {
            errors.extend(message.err());
        }
    }
    assert_eq!(errors.last(), Some(&Error::OutOfStep));
    assert_eq!(errors.iter().filter(|e| **e == Error::OutOfStep).count(), 1);
}

#[test]
fn ordinary_json_reads_too() {
    let entry = r#"{"ssid":"a","bssid":"02:00:00:00:00:01","freq":"5180","ch":"36","rssi":"-50"}"#;
    let batch = parse_scan_results(format!(r#"{{"scan_result":[{entry},{entry}]}}"#).as_bytes());
    assert_eq!((batch.access_points.len(), batch.skipped), (2, 0));
    assert_eq!(batch.access_points[0].akm, None);
    // One entry with no address does not cost the other.
    let batch =
        parse_scan_results(format!(r#"{{"scan_result":[{{"ssid":"b"}},{entry}]}}"#).as_bytes());
    assert_eq!((batch.access_points.len(), batch.skipped), (1, 1));
}

#[test]
fn a_bad_entry_costs_only_itself() {
    let row = r#""freq":"2412","ch":"1","rssi":"-50","akm":"0x0000","bw":"0""#;
    let mut body = format!("{{\"scan_result\":[\n{{\"ssid\":\"a\"b\",\"bssid\":\"02:00:00:00:00:01\",{row}}},\n{{\"ssid\":\"").into_bytes();
    body.extend_from_slice(&[0xff, 0xfe]);
    body.extend_from_slice(format!("\",\"bssid\":\"02:00:00:00:00:02\",{row}}},\n]}}").as_bytes());
    let batch = parse_scan_results(&body);
    assert_eq!(batch.skipped, 1);
    assert_eq!(batch.access_points.len(), 1);
    assert_eq!(batch.access_points[0].ssid, [0xff, 0xfe]);
    assert!(batch.access_points[0].is_open() == Some(true));
    assert_eq!(
        parse_scan_results(b"{\"scan_result\":[\n]}"),
        Default::default()
    );
}

#[test]
fn open_means_no_key_management_and_no_cipher() {
    let open = |security: &str| {
        let body = format!(
            r#"{{"scan_result":[{{"bssid":"02:00:00:00:00:01","freq":"2412","ch":"1","rssi":"-50"{security}}}]}}"#
        );
        parse_scan_results(body.as_bytes()).access_points[0].is_open()
    };
    assert_eq!(open(r#","akm":"0x0000","cipher":"0x0000""#), Some(true));
    assert_eq!(open(r#","akm":"0x0000""#), Some(true));
    assert_eq!(open(r#","akm":"0x0200","cipher":"0x0000""#), Some(true)); // WPS alone
    assert_eq!(open(r#","akm":"0x0000","cipher":"0x0002""#), Some(false)); // probably WEP
    assert_eq!(open(r#","akm":"0x0002","cipher":"0x0010""#), Some(false));
    assert_eq!(open(""), None);
    // A cipher that does not read is still a sign that the network is not open.
    assert_eq!(open(r#","akm":"0x0000","cipher":"16""#), None);
    assert_eq!(open(r#","akm":"0x0000","cipher":"0x100000000""#), None);
    assert_eq!(open(r#","akm":"0x0002","cipher":"16""#), Some(false));
}

#[test]
fn security_is_the_strongest_kind_offered() {
    let read = |security: &str| {
        let body = format!(
            r#"{{"scan_result":[{{"bssid":"02:00:00:00:00:01","freq":"2412","ch":"1","rssi":"-50"{security}}}]}}"#
        );
        parse_scan_results(body.as_bytes()).access_points.remove(0)
    };
    for (akm, cipher, expected) in [
        // Firmware 1.9.0 sent these for networks set up to test it.
        ("0x4000000", "0x0004", Security::WpaPsk),
        ("0x4000000", "0x0010", Security::WpaPsk),
        ("0x0002", "0x0010", Security::Wpa2Psk),
        ("0x0002", "0x0004", Security::Wpa2Psk),
        ("0x0100", "0x0010", Security::Wpa2Psk), // protected management frames required
        ("0x0042", "0x0010", Security::Wpa2Psk), // fast transition
        ("0x0400", "0x0010", Security::Sae),
        ("0x0c00", "0x0010", Security::Sae), // fast transition
        ("0x0402", "0x0010", Security::PskSae),
        ("0x0c02", "0x0010", Security::PskSae), // fast transition for SAE alone
        // The Wizard sent these for other networks.
        ("0x0000", "0x0000", Security::Open),
        ("0x0202", "0x0014", Security::Wpa2Psk), // and WPS
        ("0x0001", "0x0010", Security::Enterprise),
        ("0x0080", "0x0010", Security::Enterprise),
        // These have not been seen.
        ("0x0200", "0x0000", Security::Open), // WPS alone
        ("0x0000", "0x0002", Security::Wep),
        ("0x0200", "0x0002", Security::Wep),
        ("0x4000002", "0x0014", Security::WpaWpa2Psk),
        ("0x10000", "0x0000", Security::Enterprise), // Suite B
        ("0x4000400", "0x0010", Security::Sae),      // bit 26 may be a newer SAE here
        ("0x400000", "0x0010", Security::Owe),
        ("0x0000", "nonsense", Security::Unknown), // a cipher, but which?
        ("0x0002", "nonsense", Security::Wpa2Psk),
        ("0x8000", "0x0010", Security::Unknown),
        ("nonsense", "0x0010", Security::Unknown),
    ] {
        let ap = read(&format!(r#","akm":"{akm}","cipher":"{cipher}""#));
        assert_eq!(ap.security(), expected, "{akm} {cipher}");
    }
    assert_eq!(read("").security(), Security::Unknown);
    // Firmware 1.4.0 sends no cipher.
    assert_eq!(read(r#","akm":"0x0000""#).security(), Security::Open);
    let mixed = read(r#","akm":"0x0002","cipher":"0x0014""#).cipher.unwrap();
    assert!(mixed.any(Cipher::TKIP) && mixed.any(Cipher::CCMP));
}
