//! A batch of scan results.

use std::fmt;

use serde::Deserialize;

/// An access point the Wizard heard. Its `Debug` leaves out the address and name.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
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
    /// Its ciphers, or `None` when they did not read, and on firmware 1.4.0, which sends none.
    pub cipher: Option<Cipher>,
    cipher_unread: bool,
    /// The channel width in use, when known.
    pub width: Option<Width>,
}

impl fmt::Debug for AccessPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessPoint")
            .field("freq_mhz", &self.freq_mhz)
            .field("channel", &self.channel)
            .field("rssi", &self.rssi)
            .field("akm", &self.akm)
            .field("cipher", &self.cipher)
            .field("width", &self.width)
            .finish_non_exhaustive()
    }
}

impl AccessPoint {
    /// Its security, from [`Self::akm`] and [`Self::cipher`]. The strongest kind it offers wins.
    #[must_use]
    pub fn security(&self) -> Security {
        let Some(akm) = self.akm else {
            return Security::Unknown;
        };
        if akm.any(Akm::OWE) {
            Security::Owe
        } else if akm.any(Akm::SAE) {
            // Not `WPA_PSK`: see its note.
            if akm.any(Akm::PSK) {
                Security::PskSae
            } else {
                Security::Sae
            }
        } else if akm.any(Akm::ENTERPRISE) || akm.any(Akm::SUITE_B) {
            Security::Enterprise
        } else if akm.any(Akm::PSK) {
            if akm.any(Akm::WPA_PSK) {
                Security::WpaWpa2Psk
            } else {
                Security::Wpa2Psk
            }
        } else if akm.any(Akm::WPA_PSK) {
            Security::WpaPsk
        } else {
            match self.is_open() {
                Some(true) => Security::Open,
                // No key management but WPS, so the cipher is what keeps it from being open.
                Some(false) if akm.0 & !Akm::WPS.0 == 0 => Security::Wep,
                _ => Security::Unknown,
            }
        }
    }

    /// Whether it is unencrypted, or `None` when what would say so did not read.
    ///
    /// Open means no key management, whether or not it offers WPS, and no cipher. A cipher alone
    /// is probably WEP, which has not been in range to check. Firmware 1.4.0 sends no cipher, so
    /// there a WEP network would probably read as open.
    #[must_use]
    pub fn is_open(&self) -> Option<bool> {
        let akm = self.akm?;
        if akm.0 & !Akm::WPS.0 != 0 {
            Some(false)
        } else if self.cipher_unread {
            None
        } else {
            Some(self.cipher.is_none_or(|c| c.0 == 0))
        }
    }
}

/// What [`AccessPoint::security`] makes of an access point's key management and ciphers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Security {
    /// Unencrypted. On firmware 1.4.0, which sends no cipher, a WEP network would probably read
    /// as this too.
    Open,
    /// A cipher but no key management. This is a guess: no WEP network has been in range to check.
    Wep,
    /// Enhanced Open. Its bit is a guess: no such network has been in range to check.
    Owe,
    /// WPA Personal, the first version. How the Wizard reports a network that takes WPA2 as well has
    /// not been seen, so this may be one. See [`Akm::WPA_PSK`] for another doubt.
    WpaPsk,
    /// WPA2 Personal. As with [`Self::WpaPsk`], it may take WPA as well.
    Wpa2Psk,
    /// WPA and WPA2 Personal both. This is a guess: no network has been seen with both bits.
    WpaWpa2Psk,
    /// WPA3 Personal that also takes WPA2.
    PskSae,
    /// WPA3 Personal alone.
    Sae,
    /// WPA2 or WPA3 with 802.1X. The first WPA's bit for it is not known, so that probably reads as
    /// [`Self::Unknown`].
    Enterprise,
    /// Its key management was not sent, did not read or is not known here, or it has none and its
    /// cipher did not read.
    Unknown,
}

/// The key managements an access point offers, as `wpa_supplicant`'s `WPA_KEY_MGMT_*` bits but for
/// [`Self::WPA_PSK`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Akm(pub u32);

impl Akm {
    /// WPA2 Enterprise: 802.1X, its fast transition and its SHA-256 form.
    pub const ENTERPRISE: Self = Self(1 | 1 << 5 | 1 << 7);
    /// WPA2 Personal: PSK, its fast transition and its SHA-256 form.
    pub const PSK: Self = Self(1 << 1 | 1 << 6 | 1 << 8);
    /// WPA Personal, the first version. This bit is the Wizard's own: `wpa_supplicant` uses it for
    /// SAE-EXT-KEY, a form of WPA3 Personal that Wi-Fi 7 brought. What the Wizard sends for that has not
    /// been seen, so beside [`Self::SAE`] this may not mean WPA.
    pub const WPA_PSK: Self = Self(1 << 26);
    /// Wi-Fi Protected Setup, which is offered beside a key management and is not one itself.
    pub const WPS: Self = Self(1 << 9);
    /// WPA3 Personal: SAE and its fast transition.
    pub const SAE: Self = Self(1 << 10 | 1 << 11);
    /// WPA3 Enterprise's 192-bit mode: Suite B and its fast transition.
    pub const SUITE_B: Self = Self(1 << 16 | 1 << 17 | 1 << 24);
    /// Enhanced Open.
    pub const OWE: Self = Self(1 << 22);

    /// Whether it offers any of `those`.
    #[must_use]
    pub const fn any(self, those: Self) -> bool {
        self.0 & those.0 != 0
    }
}

/// The ciphers an access point offers, as the Wizard's own bits, which are not `wpa_supplicant`'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cipher(pub u32);

impl Cipher {
    /// TKIP. It came with the first WPA, but a WPA2 network can offer it too.
    pub const TKIP: Self = Self(1 << 2);
    /// CCMP, which is AES.
    pub const CCMP: Self = Self(1 << 4);

    /// Whether it offers any of `those`.
    #[must_use]
    pub const fn any(self, those: Self) -> bool {
        self.0 & those.0 != 0
    }
}

/// A channel width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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
#[non_exhaustive]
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
    let cipher = row.cipher.as_deref().map(read_hex);
    Some(AccessPoint {
        bssid: read_address(&row.bssid)?,
        ssid: row.ssid,
        freq_mhz: row.freq.parse().ok()?,
        channel: row.ch.parse().ok()?,
        rssi: row.rssi.parse().ok()?,
        akm: row.akm.as_deref().and_then(read_hex).map(Akm),
        cipher: cipher.flatten().map(Cipher),
        cipher_unread: cipher == Some(None),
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
