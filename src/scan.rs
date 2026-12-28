//! A batch of scan results.

use serde::Deserialize;

/// An access point the Wizard heard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPoint {
    /// Its address.
    pub bssid: [u8; 6],
    /// Its name's bytes, empty when hidden. Firmware 1.4.0 leaves hidden networks out.
    pub ssid: Vec<u8>,
    /// The primary channel's center, in MHz, which names the band.
    pub freq_mhz: u16,
    /// The primary channel's number.
    pub channel: u16,
    /// Its signal strength, in dBm.
    pub rssi: i16,
    /// Its key management, or `None` when the Wizard gave none that reads.
    pub akm: Option<Akm>,
    /// Its ciphers as a bit mask: bit 2 is TKIP and bit 4 CCMP. `None` on firmware 1.4.0, which
    /// sends none.
    pub cipher: Option<u32>,
    /// The channel width in use, when known.
    pub width: Option<Width>,
}

impl AccessPoint {
    /// Whether it is unencrypted, or `None` when its key management did not read.
    ///
    /// Open means no key management, whether or not it offers WPS, and no cipher. A cipher alone
    /// is probably WEP, which has not been in range to check. Firmware 1.4.0 sends no cipher, so
    /// there a WEP network would probably read as open.
    #[must_use]
    pub fn is_open(&self) -> Option<bool> {
        let akm = self.akm?;
        Some(akm.0 & !Akm::WPS == 0 && self.cipher.unwrap_or(0) == 0)
    }
}

/// The key managements an access point offers, as `wpa_supplicant`'s `WPA_KEY_MGMT_*` bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Akm(pub u32);

impl Akm {
    /// WPA or WPA2 Enterprise: 802.1X, its fast transition and its SHA-256 form.
    pub const ENTERPRISE: u32 = 1 | 1 << 5 | 1 << 7;
    /// WPA or WPA2 Personal: PSK, its fast transition and its SHA-256 form.
    pub const PSK: u32 = 1 << 1 | 1 << 6 | 1 << 8;
    /// Wi-Fi Protected Setup, which is offered beside a key management and is not one itself.
    pub const WPS: u32 = 1 << 9;
    /// WPA3 Personal: SAE and its fast transition.
    pub const SAE: u32 = 1 << 10 | 1 << 11;
    /// WPA3 Enterprise's 192-bit mode: Suite B and its fast transition.
    pub const SUITE_B: u32 = 1 << 16 | 1 << 17 | 1 << 24;
    /// Enhanced Open.
    pub const OWE: u32 = 1 << 22;

    /// Whether it offers any of `bits`.
    #[must_use]
    pub const fn any(self, bits: u32) -> bool {
        self.0 & bits != 0
    }
}

/// A channel width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    /// 20 MHz.
    Mhz20,
    /// 40 MHz.
    Mhz40,
    /// 80 MHz.
    Mhz80,
    /// 160 MHz.
    Mhz160,
    /// Two separate 80 MHz halves.
    Mhz80Plus80,
}

/// What [`parse_scan_results`] read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanResults {
    /// The access points, in the Wizard's order.
    pub access_points: Vec<AccessPoint>,
    /// Entries that did not read, such as one with no address.
    pub skipped: usize,
}

#[derive(Deserialize)]
struct Body {
    scan_result: Vec<Row>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Row {
    // Bytes, since a name need not be UTF-8.
    #[serde(with = "serde_bytes")]
    ssid: Vec<u8>,
    bssid: String,
    freq: String,
    ch: String,
    rssi: String,
    akm: Option<String>,
    cipher: Option<String>,
    bw: Option<String>,
}

const OPENING: &[u8] = br#"{"scan_result":["#;
const CLOSING: &[u8] = b"]}";

/// Read the body of a response to [`crate::Request::ScanResults`].
///
/// The Wizard puts a comma after the last entry, which is not JSON, so that is dropped first. If the
/// body still does not read, as when a name breaks the quoting, it is read a line at a time: there is
/// one entry a line, so a bad entry costs only itself.
#[must_use]
pub fn parse_scan_results(body: &[u8]) -> ScanResults {
    let mut results = ScanResults::default();
    let mut add = |row: Option<Row>| match row.and_then(read_row) {
        Some(ap) => results.access_points.push(ap),
        None => results.skipped += 1,
    };
    if let Some(body) = read_body(body) {
        body.scan_result.into_iter().for_each(|row| add(Some(row)));
        return results;
    }
    for line in body.split(|&b| b == b'\n') {
        let line = line.trim_ascii();
        let line = line.strip_prefix(OPENING).unwrap_or(line);
        let line = line.strip_suffix(CLOSING).unwrap_or(line).trim_ascii();
        let line = line.strip_suffix(b",").unwrap_or(line);
        if !line.is_empty() {
            add(serde_json::from_slice(line).ok());
        }
    }
    results
}

fn read_body(body: &[u8]) -> Option<Body> {
    if let Ok(body) = serde_json::from_slice(body) {
        return Some(body);
    }
    let open = body
        .trim_ascii()
        .strip_suffix(b"}")?
        .trim_ascii_end()
        .strip_suffix(b"]")?;
    let mut closed = open.trim_ascii_end().strip_suffix(b",")?.to_vec();
    closed.extend_from_slice(CLOSING);
    serde_json::from_slice(&closed).ok()
}

fn read_row(row: Row) -> Option<AccessPoint> {
    Some(AccessPoint {
        bssid: read_address(&row.bssid)?,
        ssid: row.ssid,
        freq_mhz: row.freq.parse().ok()?,
        channel: row.ch.parse().ok()?,
        rssi: row.rssi.parse().ok()?,
        akm: row.akm.as_deref().and_then(read_hex).map(Akm),
        cipher: row.cipher.as_deref().and_then(read_hex),
        width: row.bw.and_then(|text| match text.as_str() {
            "0" => Some(Width::Mhz20),
            "1" => Some(Width::Mhz40),
            "2" => Some(Width::Mhz80),
            "3" => Some(Width::Mhz160),
            "4" => Some(Width::Mhz80Plus80),
            _ => None,
        }),
    })
}

fn read_hex(text: &str) -> Option<u32> {
    u32::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}

fn read_address(text: &str) -> Option<[u8; 6]> {
    let mut address = [0; 6];
    let mut parts = text.split(':');
    for byte in &mut address {
        let part = parts.next().filter(|p| p.len() == 2)?;
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(address)
}
