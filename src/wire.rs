//! Frames, packets and messages.

use std::fmt;

use serde::Deserialize;

const PROTOCOL_MESSAGE: u8 = 3;
const PART_HEADER: u8 = 1;
const PART_BODY: u8 = 2;
const FORMAT_JSON: u8 = 1;
/// A batch of 15 access points inflates to under 4 KB. This only stops a hostile peer.
const MAX_INFLATED: usize = 1 << 20;

/// Why a frame could not be read. After any but [`Error::OutOfStep`] the [`Decoder`] can go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The frame ended early, or its parts were not a header then a body.
    Malformed(&'static str),
    /// Bytes went missing, so frames can no longer be found. The [`Decoder`] gives this once and
    /// then nothing: reconnect, and make a new one.
    OutOfStep,
    /// The packet was for a protocol other than messages.
    Protocol(u8),
    /// A compressed part did not inflate.
    Inflate,
    /// The header or body was not the JSON expected.
    Json(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "malformed frame: {what}"),
            Self::OutOfStep => f.write_str("bytes are missing from the connection"),
            Self::Protocol(id) => write!(f, "unexpected packet protocol {id}"),
            Self::Inflate => f.write_str("a compressed part did not inflate"),
            Self::Json(why) => write!(f, "unexpected JSON: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// A request the Wizard answers with a [`Message::Response`] of the same id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// The API and firmware versions.
    Version,
    /// The device's details.
    Device,
    /// Battery and signal.
    Stats,
    /// Start scanning. The Wizard then scans until [`Request::StopScan`], announcing each batch.
    /// Discard the first batch: it can hold what an earlier scan left, of any age.
    TriggerScan,
    /// Stop scanning.
    StopScan,
    /// Fetch the batch last announced.
    ScanResults,
}

impl Request {
    /// The whole frame for this request.
    ///
    /// `sequence` counts the host's packets on this connection from 0. `id` is echoed in the
    /// response. `address` is the one advertised in [`crate::ADDRESS_SERVICE_DATA`].
    #[must_use]
    pub fn encode(self, sequence: u16, id: u64, timestamp_ms: u64, address: [u8; 6]) -> Vec<u8> {
        let (method, tail) = match self {
            Self::Version | Self::Device => ("GET", ""),
            Self::Stats => ("GET", "/stats"),
            Self::TriggerScan => ("POST", "/wifi/trigger_scan"),
            Self::StopScan => ("POST", "/wifi/stop_scan"),
            Self::ScanResults => ("GET", "/wifi/get_scan_result"),
        };
        let path = if self == Self::Version {
            "/api/version".to_owned()
        } else {
            let hex: String = address.iter().map(|b| format!("{b:02x}")).collect();
            format!("/api/1.0/{hex}{tail}")
        };
        let header = format!(
            r#"{{"type":"httpRequest","id":"{}","timestamp":{timestamp_ms},"method":"{method}","path":"{path}","headers":{{}}}}"#,
            format_id(id),
        );
        let body = b"{}";
        // Under 300 bytes in all, so the lengths below cannot overflow.
        let length = 2 + 3 + 8 + header.len() + 8 + body.len();
        let mut frame = Vec::with_capacity(length);
        frame.extend_from_slice(&(length as u16).to_be_bytes());
        frame.extend_from_slice(&sequence.to_be_bytes());
        frame.push(PROTOCOL_MESSAGE);
        for (part, content) in [(PART_HEADER, header.as_bytes()), (PART_BODY, body)] {
            frame.extend_from_slice(&[part, FORMAT_JSON, 0, 0]);
            frame.extend_from_slice(&(content.len() as u32).to_be_bytes());
            frame.extend_from_slice(content);
        }
        frame
    }
}

fn format_id(id: u64) -> String {
    format!(
        "00000000-0000-0000-{:04x}-{:012x}",
        id >> 48,
        id & 0xffff_ffff_ffff
    )
}

fn parse_id(text: &str) -> Option<u64> {
    let digits = text.strip_prefix("00000000-0000-0000-")?.replace('-', "");
    u64::from_str_radix(&digits, 16).ok()
}

/// Something the Wizard sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// The answer to a [`Request`].
    Response {
        /// The request's id, or `None` for one this crate did not make.
        id: Option<u64>,
        /// An HTTP status code: 200 is success.
        status: u16,
        /// The body, inflated.
        body: Vec<u8>,
    },
    /// A batch of results is ready for [`Request::ScanResults`].
    ScanDone,
    /// Any other event.
    Event {
        /// Its name, a path.
        name: String,
        /// The body, inflated.
        body: Vec<u8>,
    },
}

#[derive(Deserialize)]
struct Header {
    r#type: String,
    #[serde(default)]
    id: String,
    #[serde(rename = "statusCode")]
    status: Option<u16>,
    #[serde(default)]
    name: String,
}

/// Rebuilds messages from notifications. Make a new one for each connection.
#[derive(Debug, Default)]
pub struct Decoder {
    buffer: Vec<u8>,
    /// The next packet's sequence number. The Wizard counts from 0 on each connection.
    sequence: u16,
    lost: bool,
}

impl Decoder {
    /// An empty decoder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one notification's bytes. Then call [`Self::next_message`] until it gives `None`.
    pub fn push(&mut self, notification: &[u8]) {
        if !self.lost {
            self.buffer.extend_from_slice(notification);
        }
    }

    /// The next whole message, or `None` until more bytes arrive.
    pub fn next_message(&mut self) -> Option<Result<Message, Error>> {
        loop {
            let length = usize::from(u16::from_be_bytes(*self.buffer.first_chunk()?));
            if length < 2 {
                // The app skips a length of 0. 1 cannot count its own two bytes.
                self.buffer.drain(..2);
                continue;
            }
            // Checked before waiting for the rest: after a gap the length is noise, and could ask
            // for bytes that never come.
            if let Some(&[_, _, a, b]) = self.buffer.first_chunk()
                && u16::from_be_bytes([a, b]) != self.sequence
            {
                self.lost = true;
                self.buffer.clear();
                return Some(Err(Error::OutOfStep));
            }
            if self.buffer.len() < length {
                return None;
            }
            self.sequence = self.sequence.wrapping_add(1);
            let frame: Vec<u8> = self.buffer.drain(..length).skip(2).collect();
            return Some(read_packet(&frame));
        }
    }
}

fn read_packet(packet: &[u8]) -> Result<Message, Error> {
    let [_, _, protocol, rest @ ..] = packet else {
        return Err(Error::Malformed("short packet"));
    };
    if *protocol != PROTOCOL_MESSAGE {
        return Err(Error::Protocol(*protocol));
    }
    let (header, rest) = read_part(rest, PART_HEADER)?;
    let (body, _) = read_part(rest, PART_BODY)?;
    let header: Header = serde_json::from_slice(&header).map_err(|e| Error::Json(e.to_string()))?;
    match header.r#type.as_str() {
        "httpResponse" => Ok(Message::Response {
            id: parse_id(&header.id),
            status: header
                .status
                .ok_or(Error::Malformed("response without a status"))?,
            body,
        }),
        "event" if header.name.ends_with("/scan_done") => Ok(Message::ScanDone),
        "event" => Ok(Message::Event {
            name: header.name,
            body,
        }),
        other => Err(Error::Json(format!("message type {other:?}"))),
    }
}

fn read_part(data: &[u8], want: u8) -> Result<(Vec<u8>, &[u8]), Error> {
    let [part, _format, compressed, _reserved, a, b, c, d, rest @ ..] = data else {
        return Err(Error::Malformed("short part"));
    };
    if *part != want {
        return Err(Error::Malformed("parts out of order"));
    }
    let length = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
    let (content, rest) = rest
        .split_at_checked(length)
        .ok_or(Error::Malformed("short content"))?;
    let content = if *compressed == 0 || content.is_empty() {
        content.to_vec()
    } else {
        miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(content, MAX_INFLATED)
            .map_err(|_| Error::Inflate)?
    };
    Ok((content, rest))
}
