# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

## 0.2.1 - 2026-12-28

### Added

- The crate is on [crates.io](https://crates.io/crates/wifi-manwizard): `cargo add wifi-manwizard`.

### Changed

- In the protocol document: `akm` bits 6 and 11, fast transition for PSK and SAE, are confirmed on firmware
  1.9.0. They were guesses.

## 0.2.0 - 2026-12-28

### Added

- `Session` runs one connection: it numbers requests, matches replies, fetches each batch, drops the first
  after a start, and says when each batch was heard.
- `write_pieces` splits a frame for the connection's MTU.
- `AccessPoint::security` and `Security` sum up an access point's security. They tell WPA from WPA2 on
  firmware 1.9.0.
- `Akm::WPA_PSK`, the bit the Wizard sets for WPA-only networks.
- `Version` and `Stats` read those two replies.
- In the protocol document: how WPA-only networks are reported, that TKIP does not mean WPA, and that
  `uptime` is in milliseconds.

### Changed

- **Breaking:** the crate is now `wifi-manwizard`, imported as `wifi_manwizard`. It was `wifiman-wizard`.
- **Breaking:** `AccessPoint::cipher` holds a `Cipher`, and the `Akm` constants and `Akm::any` use `Akm`
  values. All were `u32`.
- **Breaking:** `Error::Json` holds a `&'static str`, which never quotes what was received.
- **Breaking:** `AccessPoint`, `ScanResults`, `Error`, `Message`, `Request` and `Width` are
  `#[non_exhaustive]`.
- `Debug` output leaves out network names, addresses and message bodies, so it is safe to log.
- In the protocol document: priority channels last until the Wizard is turned off and on, and
  `GET /settings` returns what firmware 1.9.0 was seen to send.

### Fixed

- A frame too short to hold a sequence number is always `Error::OutOfStep`. The result used to depend on how
  the notifications were split.
- `AccessPoint::is_open` gives `None`, and not `Some(true)`, for a network with no key management whose cipher
  did not read.

## 0.1.0 - 2026-12-27

### Added

- The protocol document, from firmware 1.4.0 and 1.9.0.
- The Rust crate, which encodes requests and decodes replies: `Request`, `Decoder` and
  `parse_scan_results`.
- `tools/wizard_probe.py`, which finds a Wizard and runs a scan from a computer.
- `tools/scrub_capture.py` and `tools/check_private.py`, which make a recording safe to share and check that
  nothing private is committed.
