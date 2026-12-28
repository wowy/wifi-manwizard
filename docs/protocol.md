# WiFiman Wizard (WM-W) Bluetooth protocol

Unofficial, and not affiliated with Ubiquiti. Use it only with a Wizard you own.

Worked out from the WiFiman Android app 2.15.0 (`com.ubnt.usurvey`), then tried on one Wizard with
firmware 1.4.0 and then 1.9.0, the latest, on 2026-12-27. Each fact is **confirmed** on the device unless marked:

- *(app)*: read from the app's code, not seen on the device
- *(guess)*: inferred

## Finding it

- Advertised service: `e0373cc2-d3bc-4eac-9c6e-423d0fe5d738`. The app also ties
  `933e9255-f5be-43c6-84e3-3c64e7c68df1` to this model; its meaning is unknown *(app)*.
- Service data `0x252A`: a MAC, 6 bytes. Request paths need it, and iOS hides Bluetooth addresses, so
  an iOS client must read it here. On the Wizard tried, it is one less than the `id` the Wizard
  reports for itself.
- It can take over 5 seconds to be heard, so listen for up to 20.

## Connection

- Service `e0373cc2-d3bc-4eac-9c6e-423d0fe5d738`
  - `d587c47f-ac6e-4388-a31c-e6cd380ba043`: Wizard to host, by notification
  - `9280f26c-a56f-43ea-b769-d5d732e1ac67`: host to Wizard, write with response
  - `dc272a22-43f2-416b-8fa5-63a071542fac`: readable, not read here, purpose unknown
- **A second service, `db6930ca-0b3e-4af5-82d9-878279343e8e`, repeats the first two UUIDs.** Look
  the characteristics up inside the service above, never by UUID alone.
- No pairing and no encryption: anyone in range can connect and scan while nothing else is
  connected. The app has a key exchange, but for other Ubiquiti devices.
- macOS negotiates an MTU of 512. The app asks for 517, or 515 on Android 13 *(app)*.

## Framing

All integers are big-endian.

1. **Frame:** `u16 length` (counting itself), then the packet. A frame is split over as many writes
   or notifications as it needs, each at most `min(MTU - 3, 512)` bytes. A length of 0 is skipped *(app)*.
2. **Packet:** `u16 sequence` (from 0, one count per direction), `u8 protocol`, then the payload.
   Protocol 3 is a message. 0 is authentication, 1 management, 2 AllJoyn *(app)*.
3. **Message:** a header part, then a body part. Each part is:
   - `u8 part`: 1 header, 2 body
   - `u8 format`: 1 JSON, 2 text *(app)*, 3 binary. Scan results say 3, though they are JSON.
   - `u8 compressed`: 0 no, 1 zlib. Scan results are compressed.
   - `u8 reserved`: 0
   - `u32 length`, then that many bytes

## Requests

The header is JSON, and the body is `{}` when there is nothing to send:

```json
{"type":"httpRequest","id":"00000000-0000-0000-0000-000000000000","timestamp":1798425600000,
 "method":"GET","path":"/api/version","headers":{}}
```

- A reply has `"type":"httpResponse"`, the same `id`, and a `statusCode`.
- An event has `"type":"event"` and a `name`, which is a path.
- `<mac>` below is the advertised MAC in lowercase hex with no separators. The Wizard names its
  events with its own `id` instead, so match an event by the end of its name.

Used here:

- `GET /api/version`: `apiVersion` (the app accepts only `1.0`) and `fwv`, the firmware version
- `GET /api/1.0/<mac>`: device details
- `GET /api/1.0/<mac>/stats`: `battery` (percent), `chargingState`, `powerSource`, `isLowBattery`,
  `signalDbm` (of the Bluetooth link *(guess)*), `uptime` (milliseconds)
- `POST /api/1.0/<mac>/wifi/trigger_scan`
- `POST /api/1.0/<mac>/wifi/stop_scan`: the app sends this only to newer firmware, from about 1.1.3 *(app)*
- `GET /api/1.0/<mac>/wifi/get_scan_result`

### Settings

Paths follow `/api/1.0/<mac>`. Note the old value before changing one.

- `GET /settings`: on firmware 1.9.0 this gives `name`, `isLedEnabled`, `intervals` (holding `intStats`),
  `homekitEnabled`, `uwsType` (the region, such as `eu` *(guess)*), `ch` (`release`, probably the kind of
  firmware *(guess)*), and whether the reset button is blocked. The app also reads an `autoSleepTime` in
  milliseconds, which 1.9.0 did not send. No request to change it was found.
- `POST /wifi/priority` with `{"channel":[1,6,11]}`: channels to scan more often (below)
- `POST /settings/name` with `{"name":"..."}`: the Wizard's name *(app)*

The rest are *(app)*. It holds these but was not seen to use them, so whether each is a GET or a POST is unknown:

- `/settings/led` with `{"ledEnabled":true}`: the light
- `/settings/intervals` with `{"intStats":10}`: seconds between status reports, which arrive as an event
  ending `/per_stats`
- `/locate`: probably flashes the light, to find the Wizard

### Priority channels

Tried on firmware 1.9.0 with one channel, 11, set during a scan. A batch comes about every second:

- Before, channel 11 was in 2 of 12 batches. After, it was in all 12.
- The other channels were still scanned, and a sweep took about as long: 6 to 7 seconds.
- **It stays set until the Wizard is turned off and on.** An empty list is answered with 200 and changes
  nothing, though the app appears to clear it that way. Stopping the scan and reconnecting do not clear it
  either.
- It is not in `GET /settings`, so a client cannot tell that one is set. It should affect every app that
  scans with the Wizard *(guess)*.

Not tried: several channels at once, and whether a second list replaces the first or adds to it.

### Risky requests

The app can also upload firmware, reboot or reset the Wizard, block its physical reset button and change
its Bluetooth settings. **These could break a Wizard or lock you out of it, and a Wizard takes requests
from anyone in range**, so their paths and formats are left out on purpose.

## A scan

1. `POST trigger_scan`, once. The Wizard then scans until `stop_scan`.
2. About every second it sends the event `.../scan_done`, with the body `{"scan_done":"1"}`.
3. `GET get_scan_result` after each event. It holds only that second's channels, so batches of 0 to
   15 access points are normal.
4. `POST stop_scan`.

**Discard the first batch.** On 1.9.0 one came 0.9 seconds after the trigger with 41 access points on
11 channels, far more than a second's scanning covers. The WiFiman app had been scanning half a
minute before, so these were most likely left from it.

A sweep of every channel takes about 5.5 seconds. Fetching a batch takes about 0.1 seconds, so a
sighting is about a second old at most when it arrives *(guess, from the batch timing)*. No field
gives its age.

## Scan results

`{"scan_result":[...]}`, one entry per access point and per line. Every value is a string.
**Firmware 1.4.0 and 1.9.0 put a comma after the last entry, which a strict JSON parser rejects.**

- `ssid`, empty for a hidden network. **Firmware 1.4.0 leaves hidden networks out.**
- `bssid` (lowercase, with colons)
- `freq` (MHz) and `ch`: the primary channel. `ch_s0`, `ch_s1`: center channels
- `rssi` in dBm
- `bw`, `sbw`: current and supported width. 0 is 20 MHz, 1 is 40, 2 is 80, 3 is 160, 4 is 80+80 *(app)*
- `akm`: security, as a hex bit mask (below)
- `ch_util`, `sta_cnt`, `std`, `sdr`, `mcs`, `nss`, `tpc`, `rtt`: not checked
- `cipher`, from 1.9.0: a hex bit mask. Bit 4 is CCMP and bit 2 TKIP, both checked against a phone;
  0 is none
- `cap`, `ubnt_flags`: in the app's code, never sent by either firmware

### Security bits

`akm` uses `wpa_supplicant`'s `WPA_KEY_MGMT_*` bits, except for bit 26.

- Checked against an Android phone's own scan: bit 0 is 802.1X, bit 1 PSK, bit 10 SAE. `0x0402` is WPA2/WPA3
  mixed. Bit 9 is WPS, and 0 is open. The open and WPS checks rest on one network each.
- Checked on 1.9.0 against networks set up for it: bit 26 is WPA-only PSK, bit 8 is PSK with SHA-256, and
  WPA2-only PSK is bit 1. Bit 6 is fast-transition PSK and bit 11 fast-transition SAE, each beside the
  plain one: `0x0042` and `0x0c00`.
- *(guess)* 5: fast-transition 802.1X. 7: 802.1X with SHA-256. 16, 17 and 24: Suite B. 22: OWE.
- No WEP or OWE network was in range to check. *(guess)* WEP shows as `akm` 0 with a `cipher` other
  than 0, so check both before calling a network open. On 1.4.0, which sends no `cipher`, it would
  look open.
- **TKIP does not mean WPA.** A WPA2-only network with TKIP gives bit 1 and the TKIP cipher.
- Not known: what a network that takes both WPA and WPA2 gives, what WPA with 802.1X gives, and whether
  1.4.0 uses bit 26.
- Not known: what a network with SAE-EXT-KEY gives. That is a WPA3 mode from Wi-Fi 7, and `wpa_supplicant`
  uses bit 26 for it.
- Not known: whether a batch that is announced but never fetched is lost or comes with the next one.

## How it compares with a phone

A 24-second scan on each firmware, each compared with one scan by an Android phone nearby:

- 1.4.0: 48 access points were in both, and name, frequency and security agreed on all of them. The
  phone heard 27 hidden networks and the Wizard reported none.
- 1.9.0: 22 were in both, and all agreed, including the cipher and which were hidden. The phone's scan
  was short this time, with 25 networks on these bands against the Wizard's 86.
- 1.9.0 reported 26 hidden networks.
- No 6 GHz: the Wizard has no such radio.

## Not known

- How a name holding a quote, a backslash or bytes that are not UTF-8 is sent.
- Whether firmware 1.5.0 and 1.8.0, which came between, behave the same.

## Hardware

The radio is a MediaTek MT7931AN, marked "RF Chip" in the internal photos of the FCC filing
(FCC ID SWX-WMW, Cerpass report 22050245, page 6).
