//! One connection's requests and replies, and the rules of a scan.

use std::collections::{HashMap, VecDeque};
use std::fmt;

use crate::{AccessPoint, Decoder, Error, Message, Request, Stats, Version, parse_scan_results};

/// Runs one connection to a Wizard. It does no Bluetooth and reads no clock.
///
/// - Make a new one for each connection, reconnects included.
/// - Give it each notification with [`Self::notified`].
/// - After every call, write each frame [`Self::next_write`] gives, in the pieces
///   [`crate::write_pieces`] makes, and handle each event [`Self::next_event`] gives.
///
/// It fetches each batch the Wizard announces, one at a time, and leaves out the first after a start.
/// That one can hold what an earlier scan heard, of any age, and nothing in it says so.
///
/// Timeouts are the caller's. A scanning Wizard gives a batch about every second, even an empty one,
/// so reconnect when none has come for several.
///
/// Every `now_ms` is the time on one clock of the caller's, in Unix milliseconds.
pub struct Session {
    address: [u8; 6],
    decoder: Decoder,
    sequence: u16,
    next_id: u64,
    waiting: HashMap<u64, Request>,
    writes: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
    /// The start whose reply is awaited. The reply to an older one means nothing.
    starting: Option<u64>,
    /// The scan, from the reply that it started until it is stopped.
    scan: Option<Scan>,
    lost: bool,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The address is the Wizard's, and the writes hold it.
        f.debug_struct("Session")
            .field("decoder", &self.decoder)
            .field("starting", &self.starting)
            .field("scan", &self.scan)
            .field("lost", &self.lost)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct Scan {
    first_dropped: bool,
    /// The last announcement's time, and the time of the one before it.
    announced: Option<u64>,
    announced_before: Option<u64>,
    fetch: Option<Fetch>,
    /// A batch was announced while another was being fetched.
    another: bool,
}

#[derive(Debug)]
struct Fetch {
    id: u64,
    /// The announcement before the one that prompted this.
    after: Option<u64>,
}

/// What to ask for with [`Session::request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Query {
    /// Answered with [`Event::Version`].
    Version,
    /// Answered with [`Event::Device`].
    Device,
    /// Answered with [`Event::Stats`].
    Stats,
}

/// Something a [`Session`] learned.
///
/// Its `Debug` leaves out addresses, names and the device's details.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The Wizard started scanning.
    Started,
    /// A batch of access points, which may be empty.
    Batch(Batch),
    /// The Wizard stopped scanning.
    Stopped,
    /// The answer to [`Query::Version`].
    Version(Version),
    /// The answer to [`Query::Device`]: JSON, holding the Wizard's name and IDs.
    Device(Vec<u8>),
    /// The answer to [`Query::Stats`].
    Stats(Stats),
    /// The Wizard answered a request with a status other than 200.
    Refused {
        /// The request.
        request: Request,
        /// The HTTP status code.
        status: u16,
    },
    /// A message did not read and was left out. The session goes on.
    Unreadable(Error),
    /// Bytes went missing, so nothing more can be read: reconnect, and make a new [`Session`].
    /// The Wizard still hears this one, and scans on until [`Session::stop`].
    Lost,
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Started => f.write_str("Started"),
            Self::Batch(batch) => f.debug_tuple("Batch").field(batch).finish(),
            Self::Stopped => f.write_str("Stopped"),
            Self::Version(version) => f.debug_tuple("Version").field(version).finish(),
            Self::Device(_) => f.write_str("Device(..)"),
            Self::Stats(stats) => f.debug_tuple("Stats").field(stats).finish(),
            Self::Refused { request, status } => f
                .debug_struct("Refused")
                .field("request", request)
                .field("status", status)
                .finish(),
            Self::Unreadable(error) => f.debug_tuple("Unreadable").field(error).finish(),
            Self::Lost => f.write_str("Lost"),
        }
    }
}

/// What the Wizard heard in about a second, on the channels it covered in that time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Batch {
    /// The access points, in the Wizard's order.
    pub access_points: Vec<AccessPoint>,
    /// Entries that did not read, such as one with no address.
    pub skipped: usize,
    /// The earliest these can have been heard: when the batch before was announced.
    pub heard_from_ms: u64,
    /// The latest these can have been heard: when a batch was last announced.
    pub heard_to_ms: u64,
}

impl Session {
    /// A session on a new connection, to the Wizard that advertises `address` in
    /// [`crate::ADDRESS_SERVICE_DATA`].
    #[must_use]
    pub fn new(address: [u8; 6]) -> Self {
        Self {
            address,
            decoder: Decoder::new(),
            sequence: 0,
            next_id: 0,
            waiting: HashMap::new(),
            writes: VecDeque::new(),
            events: VecDeque::new(),
            starting: None,
            scan: None,
            lost: false,
        }
    }

    /// Start scanning, or start again. Does nothing once [`Event::Lost`].
    pub fn start(&mut self, now_ms: u64) {
        if !self.lost {
            self.scan = None;
            self.starting = Some(self.send(Request::TriggerScan, now_ms));
        }
    }

    /// Stop scanning. No batch comes after this. Call it before disconnecting, or the Wizard goes on
    /// scanning. It can be sent even once [`Event::Lost`], though its reply cannot be read then.
    pub fn stop(&mut self, now_ms: u64) {
        self.starting = None;
        self.scan = None;
        self.send(Request::StopScan, now_ms);
    }

    /// Ask the Wizard about itself. Does nothing once [`Event::Lost`].
    pub fn request(&mut self, query: Query, now_ms: u64) {
        if !self.lost {
            self.send(
                match query {
                    Query::Version => Request::Version,
                    Query::Device => Request::Device,
                    Query::Stats => Request::Stats,
                },
                now_ms,
            );
        }
    }

    /// Take one notification's bytes, as of `now_ms`.
    pub fn notified(&mut self, notification: &[u8], now_ms: u64) {
        self.decoder.push(notification);
        while let Some(message) = self.decoder.next_message() {
            match message {
                Ok(Message::ScanDone) => self.announced(now_ms),
                Ok(Message::Response {
                    id: Some(id),
                    status,
                    body,
                }) => self.answered(id, status, body, now_ms),
                Ok(_) => {}
                Err(Error::OutOfStep) => {
                    self.lost = true;
                    self.waiting.clear();
                    self.starting = None;
                    self.scan = None;
                    self.events.push_back(Event::Lost);
                }
                Err(error) => {
                    self.events.push_back(Event::Unreadable(error));
                    // It may have been the batch, and waiting on for that would end the scan.
                    self.fetched(now_ms);
                }
            }
        }
    }

    /// The next whole frame to write to [`crate::WRITE_CHARACTERISTIC`].
    pub fn next_write(&mut self) -> Option<Vec<u8>> {
        self.writes.pop_front()
    }

    /// The next thing learned.
    pub fn next_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    fn send(&mut self, request: Request, now_ms: u64) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.writes
            .push_back(request.encode(self.sequence, id, now_ms, self.address));
        self.sequence = self.sequence.wrapping_add(1);
        if !self.lost {
            self.waiting.insert(id, request);
        }
        id
    }

    /// A batch is ready. One announced before the scan started is an earlier scan's.
    fn announced(&mut self, now_ms: u64) {
        let Some(scan) = &mut self.scan else { return };
        scan.announced_before = scan.announced.replace(now_ms);
        if scan.fetch.is_some() {
            scan.another = true;
        } else {
            self.fetch(now_ms);
        }
    }

    fn fetch(&mut self, now_ms: u64) {
        let id = self.send(Request::ScanResults, now_ms);
        if let Some(scan) = &mut self.scan {
            scan.another = false;
            scan.fetch = Some(Fetch {
                id,
                after: scan.announced_before,
            });
        }
    }

    /// The fetch under way is over. Start the next, if a batch was announced meanwhile.
    fn fetched(&mut self, now_ms: u64) {
        if let Some(scan) = &mut self.scan
            && scan.fetch.take().is_some()
            && scan.another
        {
            self.fetch(now_ms);
        }
    }

    fn answered(&mut self, id: u64, status: u16, body: Vec<u8>, now_ms: u64) {
        let Some(request) = self.waiting.remove(&id) else {
            return;
        };
        // A reply about a scan since stopped or started again is of no use.
        let current = match request {
            Request::TriggerScan => self.starting == Some(id),
            Request::ScanResults => self.fetching() == Some(id),
            _ => true,
        };
        if !current {
            return;
        }
        let event = if status == 200 {
            match request {
                Request::TriggerScan => {
                    self.scan = Some(Scan::default());
                    Some(Event::Started)
                }
                Request::StopScan => Some(Event::Stopped),
                Request::ScanResults => self.batch(&body).map(Event::Batch),
                Request::Version => {
                    Some(Version::parse(&body).map_or_else(Event::Unreadable, Event::Version))
                }
                Request::Stats => {
                    Some(Stats::parse(&body).map_or_else(Event::Unreadable, Event::Stats))
                }
                Request::Device => Some(Event::Device(body)),
            }
        } else {
            Some(Event::Refused { request, status })
        };
        self.events.extend(event);
        match request {
            Request::TriggerScan => self.starting = None,
            Request::ScanResults => self.fetched(now_ms),
            _ => {}
        }
    }

    fn fetching(&self) -> Option<u64> {
        Some(self.scan.as_ref()?.fetch.as_ref()?.id)
    }

    /// The batch in `body`, or `None` for the first since the start.
    fn batch(&mut self, body: &[u8]) -> Option<Batch> {
        let scan = self.scan.as_mut()?;
        if !std::mem::replace(&mut scan.first_dropped, true) {
            return None;
        }
        let results = parse_scan_results(body);
        Some(Batch {
            access_points: results.access_points,
            skipped: results.skipped,
            heard_from_ms: scan.fetch.as_ref()?.after?,
            heard_to_ms: scan.announced?,
        })
    }
}
