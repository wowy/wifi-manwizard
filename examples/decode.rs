//! Decode a raw recording from `tools/wizard_probe.py`: `cargo run --example decode -- FILE`.
//! Prints one line per access point heard: address, frequency, signal and security bits.

use wifi_manwizard::{Decoder, Message, parse_scan_results};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("give a -wire.jsonl file")?;
    let mut decoder = Decoder::new();
    let mut started = false;
    for line in std::fs::read_to_string(path)?.lines() {
        let record: serde_json::Value = serde_json::from_str(line)?;
        if record["dir"] != "rx" {
            continue;
        }
        let hex = record["hex"].as_str().ok_or("no hex")?;
        let bytes: Result<Vec<u8>, _> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect();
        decoder.push(&bytes?);
        while let Some(message) = decoder.next_message() {
            let body = match message {
                Ok(Message::Response { body, .. }) => body,
                Ok(_) => continue,
                Err(e) => {
                    eprintln!("{e}");
                    continue;
                }
            };
            if !body.starts_with(br#"{"scan_result""#) {
                continue;
            }
            let batch = parse_scan_results(&body);
            if !std::mem::replace(&mut started, true) {
                let left = batch.access_points.len();
                eprintln!("left out the first batch, {left} access points that may be old");
                continue;
            }
            if batch.skipped > 0 {
                eprintln!("skipped {}", batch.skipped);
            }
            for ap in batch.access_points {
                let mac: Vec<String> = ap.bssid.iter().map(|b| format!("{b:02x}")).collect();
                let akm = ap
                    .akm
                    .map_or("unknown".to_owned(), |a| format!("{:#06x}", a.0));
                println!("{} {} {} {akm}", mac.join(":"), ap.freq_mhz, ap.rssi);
            }
        }
    }
    Ok(())
}
