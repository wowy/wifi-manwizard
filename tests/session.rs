//! Runs a `Session` over the scrubbed recordings, and over made-up replies for what they do not hold.

use wifi_manwizard::{
    AccessPoint, Batch, Decoder, Error, Event, Message, Query, Request, Session, parse_scan_results,
};

const ADDRESS: [u8; 6] = [2, 0, 0, 0, 0, 0];
/// When a replay starts. A request holds the time, so its length must be a real one's.
const START: u64 = 1_700_000_000_000;
const V1_4_0: &str = include_str!("data/scan-1.4.0.txt");
const V1_9_0: &str = include_str!("data/scan-1.9.0.txt");

/// The path of the request in a frame.
fn path(frame: &[u8]) -> String {
    let text = String::from_utf8_lossy(frame);
    let (_, rest) = text.split_once(r#""path":""#).unwrap();
    rest.split_once('"').unwrap().0.to_owned()
}

fn writes(session: &mut Session) -> Vec<String> {
    std::iter::from_fn(|| session.next_write())
        .map(|frame| path(&frame).rsplit('/').next().unwrap().to_owned())
        .collect()
}

fn events(session: &mut Session) -> Vec<Event> {
    std::iter::from_fn(|| session.next_event()).collect()
}

fn batches(events: Vec<Event>) -> Vec<Batch> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::Batch(batch) => Some(batch),
            _ => None,
        })
        .collect()
}

/// Replays a recording, in its order: each notification at the time of its line, and each request
/// when the recording made it. Checks that the session's requests are the recording's.
fn replay(recording: &str, queries: &[Query]) -> Vec<Event> {
    let mut session = Session::new(ADDRESS);
    for query in queries {
        session.request(*query, START);
    }
    session.start(START);
    let mut found = Vec::new();
    for (time, line) in recording.lines().enumerate() {
        let Some((way, hex)) = line.split_once(' ') else {
            continue;
        };
        if way != "tx" && way != "rx" {
            continue;
        }
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        if way == "tx" {
            let ours = session.next_write().expect("a request the recording made");
            assert_eq!(path(&ours), path(&bytes));
            assert_eq!(ours[..5], bytes[..5], "length, sequence and protocol");
        } else {
            session.notified(&bytes, START + time as u64);
        }
        found.extend(events(&mut session));
    }
    assert_eq!(session.next_write(), None);
    found
}

/// Every batch in a recording, read without a session.
fn all_batches(recording: &str) -> Vec<Vec<AccessPoint>> {
    let mut decoder = Decoder::new();
    let mut found = Vec::new();
    for hex in recording.lines().filter_map(|l| l.strip_prefix("rx ")) {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        decoder.push(&bytes);
        while let Some(message) = decoder.next_message() {
            if let Message::Response { body, .. } = message.unwrap()
                && body.starts_with(br#"{"scan_result""#)
            {
                found.push(parse_scan_results(&body).access_points);
            }
        }
    }
    found
}

#[test]
fn recordings_replay_without_their_first_batch() {
    for (recording, queries, firmware) in [
        (V1_4_0, &[Query::Version, Query::Device][..], "1.4.0"),
        (
            V1_9_0,
            &[Query::Version, Query::Device, Query::Stats],
            "1.9.0",
        ),
    ] {
        let found = replay(recording, queries);
        let Event::Version(version) = &found[0] else {
            panic!("{:?}", found[0])
        };
        assert_eq!(
            (version.api.as_str(), version.firmware.as_str()),
            ("1.0", firmware)
        );
        assert!(matches!(&found[1], Event::Device(body) if body.starts_with(b"{")));
        if let Event::Stats(stats) = &found[2] {
            assert!(stats.battery.is_some_and(|b| b <= 100));
            assert!(stats.is_low_battery.is_some() && stats.uptime_ms.is_some());
        }
        assert_eq!(found[queries.len()], Event::Started);
        let batches = batches(found);
        let mut expected = all_batches(recording);
        expected.remove(0);
        assert_eq!(expected.len(), 6);
        assert!(batches.iter().map(|b| &b.access_points).eq(expected.iter()));
        assert!(batches.iter().all(|b| b.skipped == 0));
        assert!(batches.iter().all(|b| b.heard_from_ms < b.heard_to_ms));
        assert!(batches.is_sorted_by(|a, b| a.heard_to_ms == b.heard_from_ms));
    }
}

/// A Wizard that says what a test tells it to.
#[derive(Default)]
struct Wizard {
    sequence: u16,
}

impl Wizard {
    fn frame(&mut self, header: &str, body: &[u8]) -> Vec<u8> {
        let mut packet = self.sequence.to_be_bytes().to_vec();
        self.sequence += 1;
        packet.push(3);
        for (part, content) in [(1, header.as_bytes()), (2, body)] {
            packet.extend([part, 1, 0, 0]);
            packet.extend((content.len() as u32).to_be_bytes());
            packet.extend(content);
        }
        let mut frame = (packet.len() as u16 + 2).to_be_bytes().to_vec();
        frame.extend(packet);
        frame
    }

    fn done(&mut self) -> Vec<u8> {
        self.frame(
            r#"{"type":"event","name":"/api/1.0/020000000001/wifi/scan_done"}"#,
            b"{}",
        )
    }

    fn reply(&mut self, id: u64, status: u16, body: &[u8]) -> Vec<u8> {
        let header = format!(
            r#"{{"type":"httpResponse","id":"00000000-0000-0000-0000-{id:012x}","statusCode":{status}}}"#
        );
        self.frame(&header, body)
    }

    /// A batch of one access point, told apart by its signal.
    fn batch(&mut self, id: u64, rssi: i16) -> Vec<u8> {
        let body = format!(
            r#"{{"scan_result":[{{"ssid":"secret","bssid":"02:00:00:00:00:99","freq":"2412","ch":"1","rssi":"{rssi}"}}]}}"#
        );
        self.reply(id, 200, body.as_bytes())
    }
}

/// A session whose scan has started and whose first batch, of id 1, has been dropped at time 20.
fn scanning() -> (Session, Wizard) {
    let (mut session, mut wizard) = (Session::new(ADDRESS), Wizard::default());
    session.start(0);
    session.notified(&wizard.reply(0, 200, b"{}"), 10);
    session.notified(&wizard.done(), 20);
    session.notified(&wizard.batch(1, -1), 21);
    assert_eq!(events(&mut session), [Event::Started]);
    assert_eq!(writes(&mut session), ["trigger_scan", "get_scan_result"]);
    (session, wizard)
}

/// Each batch's one signal, and when it was heard.
fn heard(session: &mut Session) -> Vec<(i16, u64, u64)> {
    batches(events(session))
        .iter()
        .map(|b| (b.access_points[0].rssi, b.heard_from_ms, b.heard_to_ms))
        .collect()
}

#[test]
fn a_batch_announced_during_a_fetch_is_fetched_next() {
    let (mut session, mut wizard) = scanning();
    session.notified(&wizard.done(), 30);
    assert_eq!(writes(&mut session), ["get_scan_result"]);
    session.notified(&wizard.done(), 40);
    session.notified(&wizard.done(), 50);
    assert!(writes(&mut session).is_empty(), "one fetch at a time");
    session.notified(&wizard.batch(2, -2), 51);
    assert_eq!(writes(&mut session), ["get_scan_result"]);
    session.notified(&wizard.batch(3, -3), 52);
    assert!(writes(&mut session).is_empty());
    // The Wizard may have answered the first with any of the three batches, and so the second with
    // any but the first of them.
    assert_eq!(heard(&mut session), [(-2, 20, 50), (-3, 30, 50)]);
}

#[test]
fn a_restart_drops_its_first_batch_too() {
    let (mut session, mut wizard) = scanning();
    session.start(31);
    session.notified(&wizard.done(), 33);
    assert_eq!(writes(&mut session), ["trigger_scan", "get_scan_result"]);
    session.notified(&wizard.reply(2, 200, b"{}"), 34);
    assert_eq!(events(&mut session), [Event::Started]);
    session.notified(&wizard.batch(3, -3), 35); // asked for before the new scan
    session.notified(&wizard.done(), 40);
    session.notified(&wizard.batch(4, -4), 41);
    assert!(events(&mut session).is_empty());
    session.notified(&wizard.done(), 50);
    session.notified(&wizard.batch(5, -5), 51);
    assert_eq!(heard(&mut session), [(-5, 40, 50)]);
}

#[test]
fn a_refused_restart_leaves_the_scan_running() {
    let (mut session, mut wizard) = scanning();
    session.notified(&wizard.done(), 30);
    session.start(31);
    session.notified(&wizard.batch(2, -2), 32);
    session.notified(&wizard.reply(3, 503, b""), 33);
    session.notified(&wizard.done(), 40);
    session.notified(&wizard.batch(4, -4), 41);
    assert_eq!(heard(&mut session), [(-2, 20, 30), (-4, 30, 40)]);
}

#[test]
fn a_batch_may_hold_what_a_failed_fetch_did_not_give() {
    let (mut session, mut wizard) = scanning();
    session.notified(&wizard.done(), 30);
    session.notified(&wizard.reply(2, 500, b""), 31);
    session.notified(&wizard.done(), 40);
    session.notified(&wizard.batch(3, -3), 41);
    assert_eq!(heard(&mut session), [(-3, 20, 40)]);
}

#[test]
fn an_unreadable_message_does_not_cost_the_batch_being_fetched() {
    for unreadable in ["not JSON", r#"{"type":"unknown"}"#] {
        let (mut session, mut wizard) = scanning();
        session.notified(&wizard.done(), 30);
        session.notified(&wizard.frame(unreadable, b""), 31);
        session.notified(&wizard.batch(2, -2), 32);
        // The next is asked for once, and only once, the last has been answered.
        session.notified(&wizard.done(), 40);
        assert_eq!(writes(&mut session), ["get_scan_result", "get_scan_result"]);
        session.notified(&wizard.batch(3, -3), 41);
        assert_eq!(heard(&mut session), [(-2, 20, 30), (-3, 30, 40)]);
    }
    // One for another protocol cannot have been the batch, so the fetch goes on as if it never came.
    let (mut session, mut wizard) = scanning();
    session.notified(&wizard.done(), 30);
    let mut other = wizard.frame("{}", b"");
    other[4] = 1;
    session.notified(&other, 31);
    session.notified(&wizard.done(), 40);
    assert_eq!(writes(&mut session), ["get_scan_result"]);
    session.notified(&wizard.batch(2, -2), 41);
    assert_eq!(writes(&mut session), ["get_scan_result"]);
    assert_eq!(heard(&mut session), [(-2, 20, 40)]);
}

#[test]
fn a_late_reply_and_the_fetch_after_it_both_count() {
    let (mut session, mut wizard) = scanning();
    session.notified(&wizard.done(), 30);
    session.notified(&wizard.frame("not JSON", b""), 31); // was it the batch?
    session.notified(&wizard.done(), 40); // so ask again
    session.notified(&wizard.batch(2, -2), 41); // it was not
    session.notified(&wizard.batch(3, -3), 42);
    assert_eq!(heard(&mut session), [(-2, 20, 40), (-3, 30, 40)]);
}

#[test]
fn starting_twice_is_one_scan() {
    let (mut session, mut wizard) = (Session::new(ADDRESS), Wizard::default());
    session.start(0);
    session.start(1);
    session.notified(&wizard.reply(0, 200, b"{}"), 2);
    assert!(events(&mut session).is_empty());
    session.notified(&wizard.reply(1, 200, b"{}"), 3);
    assert_eq!(events(&mut session), [Event::Started]);
}

#[test]
fn no_batch_comes_after_a_stop() {
    let (mut session, mut wizard) = scanning();
    session.notified(&wizard.done(), 30);
    session.stop(31);
    session.notified(&wizard.batch(2, -2), 32);
    session.notified(&wizard.done(), 33);
    session.notified(&wizard.reply(3, 200, b"{}"), 34);
    assert_eq!(writes(&mut session), ["get_scan_result", "stop_scan"]);
    assert_eq!(events(&mut session), [Event::Stopped]);
}

#[test]
fn a_refused_scan_says_so_and_fetches_nothing() {
    let (mut session, mut wizard) = (Session::new(ADDRESS), Wizard::default());
    session.start(0);
    session.notified(&wizard.reply(0, 503, b""), 1);
    session.notified(&wizard.done(), 2);
    let refused = Event::Refused {
        request: Request::TriggerScan,
        status: 503,
    };
    assert_eq!(events(&mut session), [refused]);
    assert_eq!(writes(&mut session), ["trigger_scan"]);
}

#[test]
fn a_failed_fetch_does_not_end_the_scan() {
    // The first batch after the start is still the one dropped, however many fetches fail first.
    let (mut session, mut wizard) = (Session::new(ADDRESS), Wizard::default());
    session.start(0);
    session.notified(&wizard.reply(0, 200, b"{}"), 10);
    session.notified(&wizard.done(), 20);
    session.notified(&wizard.reply(1, 500, b""), 21);
    session.notified(&wizard.done(), 30);
    let unreadable = wizard.frame("not JSON", b"");
    session.notified(&unreadable, 31);
    let refused = Event::Refused {
        request: Request::ScanResults,
        status: 500,
    };
    assert_eq!(
        events(&mut session),
        [
            Event::Started,
            refused,
            Event::Unreadable(Error::Json("header"))
        ]
    );
    session.notified(&wizard.done(), 40);
    session.notified(&wizard.batch(3, -3), 41);
    session.notified(&wizard.done(), 50);
    session.notified(&wizard.batch(4, -4), 51);
    assert_eq!(heard(&mut session), [(-4, 40, 50)]);
}

#[test]
fn a_stop_can_still_be_sent_once_data_is_lost() {
    let (mut session, mut wizard) = scanning();
    wizard.sequence += 1;
    session.notified(&wizard.done(), 30);
    session.notified(&wizard.done(), 31);
    assert_eq!(events(&mut session), [Event::Lost]);
    session.start(32);
    session.request(Query::Stats, 32);
    assert!(writes(&mut session).is_empty(), "no reply could be read");
    session.stop(33);
    let stop = session.next_write().unwrap();
    assert!(path(&stop).ends_with("/wifi/stop_scan"));
    assert_eq!(stop[2..4], [0, 2], "the host's own count goes on");
}

#[test]
fn a_reply_that_is_not_what_was_asked_for_is_unreadable() {
    let (mut session, mut wizard) = (Session::new(ADDRESS), Wizard::default());
    session.request(Query::Version, 0);
    session.request(Query::Stats, 0);
    session.request(Query::Stats, 0);
    session.notified(&wizard.reply(0, 200, b"{}"), 1);
    session.notified(&wizard.reply(1, 200, br#"{"battery":"full"}"#), 1);
    session.notified(&wizard.reply(2, 200, b"{}"), 1);
    session.notified(&wizard.reply(9, 200, b"{}"), 1); // never asked
    let found = events(&mut session);
    assert_eq!(found[0], Event::Unreadable(Error::Json("version")));
    assert_eq!(found[1], Event::Unreadable(Error::Json("stats")));
    assert!(matches!(&found[2], Event::Stats(s) if s.battery.is_none()));
    assert_eq!(found.len(), 3);
}

#[test]
fn debug_and_errors_hold_no_name_or_address() {
    let (mut session, mut wizard) = scanning();
    session.request(Query::Device, 22);
    session.notified(
        &wizard.reply(2, 200, br#"{"name":"secret","id":"020000000099"}"#),
        23,
    );
    session.notified(&wizard.done(), 30);
    let batch = wizard.batch(3, -3);
    let (start, end) = batch.split_at(batch.len() - 5);
    session.notified(start, 31);
    let mut text = format!("{session:?}"); // holding a request to write and part of a batch
    session.notified(end, 32);
    let bad = wizard.frame(r#"{"type":"secret 020000000099"}"#, b"");
    session.notified(&bad, 33);
    text += &format!("{session:?}");
    for event in events(&mut session) {
        text += &format!("{event:?}");
        if let Event::Unreadable(error) = event {
            text += &error.to_string();
        }
    }
    let mut decoder = Decoder::new();
    decoder.push(&Wizard::default().frame(
        r#"{"type":"event","name":"/api/1.0/020000000099/per_stats"}"#,
        b"secret",
    ));
    let event = decoder.next_message().unwrap().unwrap();
    text += &format!("{event:?}{decoder:?}");
    let mut decoder = Decoder::new();
    decoder
        .push(&Wizard::default().frame(r#"{"type":"event","name":"/api/1.0/020000000099"}"#, b""));
    text += &format!("{:?}", decoder.next_message());
    assert!(text.contains("Batch") && text.contains("Device") && text.contains("per_stats"));
    // As text, and as a list of the bytes of "secret" or of an address.
    for private in ["secret", "0200000000", "115, 101, 99", "2, 0, 0, 0", "153"] {
        assert!(!text.contains(private), "{private} in {text}");
    }
}
