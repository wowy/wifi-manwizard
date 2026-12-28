# wifi-manwizard

The Bluetooth protocol of Ubiquiti's WiFiman Wizard, a Rust crate that speaks it, and Python tools.
Unofficial. `docs/protocol.md` is the protocol and `README.md` is for users. This file is public too.

## Privacy

- **Never commit `captures/`**, or a real network name, MAC address, device ID, email address or home
  path, in any file, commit message or pull request. Never paste one into an issue either.
- A recording goes in `tests/data/` only through `tools/scrub_capture.py`. The scrubbed file is
  compressed, so reading it shows nothing: `tools/check_private.py` decodes and checks it.
- Run `python3 tools/check_private.py` before each commit and each push. It checks the files, what is
  staged and every commit on every branch, and compares them with the real values in `captures/` when that
  folder exists. `--show` prints what it found: never use that in CI, whose log is public.
- If something private was committed, a new commit does not remove it. Tell the user.

## Safety

- Work only with a Wizard the user owns. It needs no pairing, so the nearest may be a neighbor's. If
  more than one is in range, ask which, and pass `--address`.
- Scan requests are fine to send. Change a setting only when the user asks for that change, on the
  Wizard they picked, and note the old value first.
- **Never send, add code for, or write down the path or format of a request that uploads firmware,
  reboots, resets, blocks the reset button or changes Bluetooth settings.** Anyone in range of a Wizard
  could use it. `docs/protocol.md` names these and no more.
- `ALLOWED` in `tools/wizard_probe.py` and the `Request` enum are the only requests this repository
  sends. Adding one needs the user's agreement.

## Commands

```sh
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo fmt --check
python3 tools/check_private.py
python3 -m unittest discover tests
uv run tools/wizard_probe.py find                # needs Bluetooth and a Wizard that is on
uv run tools/wizard_probe.py scan --rounds 7
cargo run --example decode -- captures/DATE-wire.jsonl
```

## Layout

- `src/wire.rs`: frames, packets, messages and requests. `src/scan.rs`: a batch of results.
  `src/reply.rs`: the version and stats replies. `src/session.rs`: a connection's requests and the rules
  of a scan, built on the others.
- `tests/recording.rs` replays the scrubbed recordings in `tests/data/`, one per firmware version.
  `tests/session.rs` replays them through a `Session`, and tests what no recording holds.
- `tests/test_tools.py` tests the privacy check and the scrubber.
- The README's Rust example is compiled as a test, through `src/lib.rs`.
- The crate does no Bluetooth, no I/O and reads no clock, so it works on a phone. Keep it so.
- No `Debug` or error text may hold a network's name or address, or the Wizard's: apps log them.

## Adding a firmware version

1. Record, scrub and check it, as `README.md` says under "Report another firmware version".
2. Add a test to `tests/recording.rs` for what is new in it.
3. Update `docs/protocol.md`, and the README's status.

## Changelog

`CHANGELOG.md` follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/). It is for the people who
use the crate, the tools or the protocol document.

- Add an entry under `Unreleased` in the same pull request as the change. Skip what those people would not
  notice, such as tests, CI and refactoring.
- Use only its headings, in this order: Added, Changed, Deprecated, Removed, Fixed, Security. Leave out empty
  ones.
- Say what changed for the reader, not how. Start one that breaks the API with **Breaking:**.
- When `version` in `Cargo.toml` changes, move the entries to a heading such as `## 0.2.0 - 2026-12-28`, under
  an empty `Unreleased`. Before 1.0, a breaking change raises the minor version.
- Never edit the entries of an earlier version, except to correct them.

## Easy mistakes

- **The first batch after a scan starts can be left from an earlier scan.** Drop it, after a reconnect
  too. `Session` does.
- **After `Error::OutOfStep`, reconnect and make a new `Session` or `Decoder`.** Nothing later on that connection
  can be read.
- **Look characteristics up inside the service.** A second service repeats their UUIDs.
- The body of a scan result is not strict JSON: a comma follows the last entry.
- `akm` 0 alone does not mean open. Use `AccessPoint::is_open`.
- In `docs/protocol.md`, mark what is only from the app's code *(app)* and what is inferred *(guess)*.
  Unmarked means it was seen on a device. Describe the app's behavior, and never copy its code.

## Writing

American spellings everywhere: documents, comments, messages and commits.
