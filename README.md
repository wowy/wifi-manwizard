# wifi-manwizard

[![wifi-manwizard on crates.io](https://img.shields.io/crates/v/wifi-manwizard.svg)](https://crates.io/crates/wifi-manwizard)
[![docs.rs](https://img.shields.io/docsrs/wifi-manwizard)](https://docs.rs/wifi-manwizard)

Use a Ubiquiti WiFiman Wizard (WM-W) as a Wi-Fi scanner in your own software.

The Wizard is a small battery-powered Wi-Fi scanner that Ubiquiti's WiFiman app reads over Bluetooth.
I found no public documentation of how it talks, so this repository has:

- [`docs/protocol.md`](docs/protocol.md): its Bluetooth protocol, with what is confirmed and what is a
  guess
- a Rust crate that encodes requests and decodes replies, and leaves Bluetooth to you
- Python tools that run a scan from a computer, and make recordings safe to share

It is useful where an app can't scan for Wi-Fi networks itself, such as on iOS.

**This is an unofficial project. It is not affiliated with, endorsed by or supported by Ubiquiti.**
UniFi and WiFiman are Ubiquiti's trademarks.

## Safety

- **Use this only with a Wizard you own.** A Wizard asks for no pairing or password, so a neighbor's
  answers too. Check that you have picked yours.
- **Change a setting only on purpose,** and note the old value first. Only one in the protocol document
  has been tried, priority channels, and it stays set until the Wizard is turned off and on.
- **Nothing here can update the firmware, reboot, reset or lock a Wizard,** and contributions that add
  any of those won't be accepted.
- **Never share a raw recording.** The files in `captures/` hold the names and addresses of the
  networks around you, and your Wizard's own address. [Scrub them first](#report-another-firmware-version).

## Status

- Tried on one Wizard, with firmware 1.4.0 and 1.9.0. Firmware 1.4.0 leaves hidden networks out.
- Its results agreed with an Android phone's own scan on name, frequency and security, for every
  access point both heard.
- It hears 2.4 and 5 GHz, and has no 6 GHz radio.
- WEP and OWE (Enhanced Open) networks are untested.
- The Python tool has run only on macOS. The crate compiles for iOS, but has not run there.

## Run a scan

1. Install [uv](https://docs.astral.sh/uv/).
2. Turn the Wizard on and close the WiFiman app. The Wizard takes one connection at a time.
3. List the Wizards in range. On macOS, allow Bluetooth for your terminal when asked.

   ```sh
   uv run tools/wizard_probe.py find
   ```

4. Scan. If more than one Wizard is in range, add `--address` with yours from the list.

   ```sh
   uv run tools/wizard_probe.py scan --rounds 7
   ```

Seven rounds take about 8 seconds and cover every channel. The results go to `captures/`, which git
ignores.

## Use the crate

```sh
cargo add wifi-manwizard
```

The full API is on [docs.rs](https://docs.rs/wifi-manwizard). Before 1.0, a minor version (0.2 to 0.3) may
break the API, and a patch release (0.2.0 to 0.2.1) won't.

Connect with any Bluetooth library, and look both characteristics up inside `SERVICE`: the Wizard has a
second service that repeats their UUIDs. Subscribe to `NOTIFY_CHARACTERISTIC`, make a `Session` with the
address from the advertisement's `ADDRESS_SERVICE_DATA`, and call `start`. Then pass each notification to
something like this:

```rust
use wifi_manwizard::{Event, Session, write_pieces};

/// Call this for each notification, and with no bytes after `start` or `stop`, to send what they ask.
/// Returns false when data was lost: reconnect and start again with a new `Session`.
fn notified(
    session: &mut Session,
    bytes: &[u8],
    now_ms: u64,
    mtu: u16,
    mut write: impl FnMut(&[u8]),
) -> bool {
    session.notified(bytes, now_ms);
    while let Some(frame) = session.next_write() {
        // To WRITE_CHARACTERISTIC, each with response, in order.
        write_pieces(&frame, mtu).for_each(&mut write);
    }
    while let Some(event) = session.next_event() {
        match event {
            Event::Batch(batch) => {
                for ap in batch.access_points {
                    println!("{} MHz {} dBm {:?}", ap.freq_mhz, ap.rssi, ap.security());
                }
            }
            Event::Lost => return false,
            other => println!("{other:?}"),
        }
    }
    true
}
```

- **The session handles the scan:** it fetches each batch, and drops the first after a start, which can be
  left over from an earlier scan, of any age.
- **Timeouts and reconnecting are yours.** A batch comes about every second, so reconnect when none has
  come for several.
- **Call `stop` when you are done,** or the Wizard goes on scanning.
- **A batch says when it was heard,** from `heard_from_ms` to `heard_to_ms`. If you are moving, place it by
  those and not by when it arrived.
- **`security()` tells WPA from WPA2 on firmware 1.9.0,** but a network that takes both may read as either.
- **`Debug` output leaves out network names and addresses,** so logging these types is safe. Public fields
  hold them.

To read a recording, or run the requests yourself, use `Decoder` and `Request` instead, as
[`examples/decode.rs`](examples/decode.rs) does.

## How the protocol was worked out

By reading the WiFiman Android app's code to learn the messages, then trying them on a real Wizard. The
document marks what came only from the app and what is a guess. No code from the app is in this
repository.

## Report another firmware version

Reports from other firmware versions are welcome. To add a recording:

1. Record a scan: `uv run tools/wizard_probe.py scan --rounds 7`
2. Scrub it. This replaces every name, address and ID:

   ```sh
   python3 tools/scrub_capture.py captures/DATE-wire.jsonl tests/data/scan-VERSION.txt --batches 7
   ```

3. Check it: `python3 tools/check_private.py`
4. Open a pull request with the scrubbed file only.

## License

[MIT](LICENSE)
