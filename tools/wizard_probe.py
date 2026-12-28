# /// script
# requires-python = ">=3.11"
# dependencies = ["bleak>=0.22"]
# ///
"""Talk to a WiFiman Wizard (WM-W) over Bluetooth.

    uv run tools/wizard_probe.py find            # list the Wizards in range
    uv run tools/wizard_probe.py map             # list services; reads nothing else
    uv run tools/wizard_probe.py scan --rounds 3 # run Wi-Fi scans and print a summary

Raw traffic goes to captures/, which git ignores. Only the requests in ALLOWED can be sent:
nothing here can change a setting, or update, reboot or reset a Wizard. Use it only on one you own.
"""

import argparse
import asyncio
import json
import re
import struct
import sys
import time
import uuid
import zlib
from pathlib import Path

from bleak import BleakClient, BleakScanner
from bleak.exc import BleakError

SERVICE = "e0373cc2-d3bc-4eac-9c6e-423d0fe5d738"
SERVICE_ALT = "933e9255-f5be-43c6-84e3-3c64e7c68df1"
CHAR_READ = "d587c47f-ac6e-4388-a31c-e6cd380ba043"  # device -> host
CHAR_WRITE = "9280f26c-a56f-43ea-b769-d5d732e1ac67"  # host -> device
SVC_DATA_MAC = "0000252a-0000-1000-8000-00805f9b34fb"

ALLOWED = [
    ("GET", r"/api/version"),
    ("GET", r"/api/1\.0/[0-9a-f]{12}"),
    ("GET", r"/api/1\.0/[0-9a-f]{12}/stats"),
    ("POST", r"/api/1\.0/[0-9a-f]{12}/wifi/trigger_scan"),
    ("POST", r"/api/1\.0/[0-9a-f]{12}/wifi/stop_scan"),
    ("GET", r"/api/1\.0/[0-9a-f]{12}/wifi/get_scan_result"),
]
PROTO_BINARY_MESSAGE = 3
SETTLE = 6  # a Wizard can take over 5 seconds to be heard
CAPTURES = Path(__file__).resolve().parent.parent / "captures"


def fragment(kind: int, fmt: int, content: bytes) -> bytes:
    return struct.pack(">BBBBI", kind, fmt, 0, 0, len(content)) + content


def parse_message(data: bytes) -> tuple[dict, bytes]:
    parts, pos = [], 0
    for want in (1, 2):
        kind, _fmt, compressed, _reserved, size = struct.unpack_from(">BBBBI", data, pos)
        if kind != want:
            raise ValueError(f"part type {kind}, expected {want}")
        pos += 8
        content = data[pos : pos + size]
        if len(content) != size:
            raise ValueError("short message")
        parts.append(zlib.decompress(content) if compressed and content else content)
        pos += size
    return json.loads(parts[0]), parts[1]


def parse_results(body: bytes) -> tuple[list[dict], int]:
    """The entries, and how many did not read.

    The Wizard ends the list with a comma, which JSON does not allow. It writes one entry a
    line, so when a name breaks the quoting the rest can still be read line by line.
    """
    text = re.sub(r",\s*\]\s*\}\s*$", "]}", body.decode("utf-8", errors="surrogateescape"))
    try:
        return json.loads(text, strict=False).get("scan_result") or [], 0
    except ValueError:
        pass
    rows, bad = [], 0
    for line in text.split("\n"):
        line = line.strip().removeprefix('{"scan_result":[').removesuffix("]}").rstrip(", \r")
        if not line:
            continue
        try:
            rows.append(json.loads(line, strict=False))
        except ValueError:
            bad += 1
    return rows, bad


def address(adv) -> str | None:
    """The address a Wizard advertises, which its request paths need."""
    raw = adv.service_data.get(SVC_DATA_MAC, b"")
    return raw.hex() if len(raw) == 6 else None


async def find(seconds: float, wanted: str | None = None) -> list:
    """Every Wizard heard, as (device, advertisement), strongest first.

    Listens for up to `seconds`, and stops early at the `wanted` address. Without one, it goes on for
    SETTLE seconds after the first, since another may be in range.
    """
    found, ready = {}, asyncio.Event()

    def heard(dev, adv):
        uuids = {u.lower() for u in adv.service_uuids}
        if uuids & {SERVICE, SERVICE_ALT} or "wizard" in (adv.local_name or "").lower():
            old = found.get(dev.address)
            if old:  # scan responses can arrive separately
                adv.service_data.update({k: v for k, v in old[1].service_data.items() if k not in adv.service_data})
            found[dev.address] = (dev, adv)
            if address(adv) and wanted in (None, address(adv)):
                ready.set()

    scanner = BleakScanner(heard)
    try:
        await asyncio.wait_for(scanner.start(), 60)  # macOS may be asking for permission
    except asyncio.TimeoutError:
        sys.exit("Bluetooth did not start. If macOS asked to allow it, answer that and run this again.")
    try:
        await asyncio.wait_for(ready.wait(), seconds)
        if not wanted:
            await asyncio.sleep(SETTLE)
    except asyncio.TimeoutError:
        pass
    finally:
        await scanner.stop()
    return sorted(found.values(), key=lambda f: -f[1].rssi)


def pick(hits: list, wanted: str | None):
    """The one Wizard to use. Never a guess: the nearest may be a neighbor's."""
    if wanted:
        hits = [h for h in hits if address(h[1]) == wanted]
    if not hits:
        sys.exit("No such Wizard heard. Is it on, nearby, and disconnected from the WiFiman app?")
    if len(hits) > 1:
        show(hits)
        sys.exit("More than one Wizard is in range. Add --address with yours.")
    return hits[0]


def show(hits: list):
    for _, adv in hits:
        print(f"{address(adv) or 'no address heard'}  {adv.rssi} dBm  {adv.local_name or 'no name'}")


class Link:
    def __init__(self, client: BleakClient, log):
        self.client, self.log = client, log
        # Another service repeats these characteristic UUIDs, so look them up inside ours.
        service = client.services.get_service(SERVICE)
        self.read_char = service.get_characteristic(CHAR_READ)
        self.write_char = service.get_characteristic(CHAR_WRITE)
        self.rx, self.seq, self.next_id = bytearray(), 0, 0
        self.rx_seq, self.lost = 0, False
        self.waiting: dict[str, asyncio.Future] = {}
        self.events: asyncio.Queue = asyncio.Queue()

    def record(self, way: str, data: bytes):
        self.log.write(json.dumps({"t": time.time(), "dir": way, "hex": data.hex()}) + "\n")

    def on_notify(self, _char, data: bytearray):
        self.record("rx", bytes(data))
        if self.lost:
            return
        self.rx += data
        while len(self.rx) >= 2:
            size = struct.unpack_from(">H", self.rx)[0]
            if size < 2:
                del self.rx[:2]
                continue
            if len(self.rx) >= 4 and struct.unpack_from(">H", self.rx, 2)[0] != self.rx_seq:
                self.fail()
                return
            if len(self.rx) < max(size, 2):
                return
            self.rx_seq = (self.rx_seq + 1) & 0xFFFF
            frame = bytes(self.rx[2:size])
            del self.rx[:size]
            try:
                _seq, proto = struct.unpack_from(">HB", frame)
                if proto != PROTO_BINARY_MESSAGE:
                    print(f"  (skipped protocol {proto}, {len(frame)} bytes)")
                    continue
                header, body = parse_message(frame[3:])
            except (ValueError, struct.error, zlib.error) as e:
                print(f"  (undecodable frame, {len(frame)} bytes: {e})")
                continue
            waiter = self.waiting.pop(header.get("id"), None)
            if waiter and not waiter.done():
                waiter.set_result((header, body))
            else:
                self.events.put_nowait((header, body))

    def fail(self):
        """Bytes went missing, so no later frame can be trusted. Wake everyone waiting."""
        self.lost = True
        for waiter in self.waiting.values():
            if not waiter.done():
                waiter.set_exception(BleakError("bytes are missing from the connection"))
        self.waiting.clear()
        self.events.put_nowait(None)

    async def request(self, method: str, path: str, timeout: float = 20, reply: bool = True):
        if not any(method == m and re.fullmatch(p, path) for m, p in ALLOWED):
            raise PermissionError(f"{method} {path} is not on the allowed list")
        if self.lost and reply:
            raise BleakError("bytes are missing from the connection")
        rid = str(uuid.UUID(int=self.next_id))
        self.next_id += 1
        header = {"type": "httpRequest", "id": rid, "timestamp": int(time.time() * 1000),
                  "method": method, "path": path, "headers": {}}
        message = fragment(1, 1, json.dumps(header, separators=(",", ":")).encode()) + fragment(2, 1, b"{}")
        packet = struct.pack(">HB", self.seq & 0xFFFF, PROTO_BINARY_MESSAGE) + message
        self.seq += 1
        frame = struct.pack(">H", len(packet) + 2) + packet
        waiter = self.waiting[rid] = asyncio.get_running_loop().create_future()
        step = min(self.client.mtu_size - 3, 512)
        for i in range(0, len(frame), step):
            self.record("tx", frame[i : i + step])
            await self.client.write_gatt_char(self.write_char, frame[i : i + step], response=True)
        if not reply:
            self.waiting.pop(rid, None)
            return None
        return await asyncio.wait_for(waiter, timeout)


def summarize(results: list[dict]):
    print(f"  {len(results)} access points")
    print("  fields:", sorted({k for r in results for k in r}))
    for key in ("ch", "freq", "bw", "sbw", "akm", "cipher", "std", "rtt"):
        counts = {}
        for r in results:
            counts[str(r.get(key))] = counts.get(str(r.get(key)), 0) + 1
        print(f"  {key}: {dict(sorted(counts.items()))}")
    levels = [int(r["rssi"]) for r in results if str(r.get("rssi", "")).lstrip("-").isdigit()]
    if levels:
        print(f"  rssi: {min(levels)} to {max(levels)} dBm")
    print(f"  hidden names: {sum(not r.get('ssid') for r in results)}")


async def scan(link: Link, mac: str, rounds: int, all_rounds: list):
    """Append each batch to all_rounds, so a failure keeps the earlier ones."""
    base = f"/api/1.0/{mac}"
    header, body = await link.request("GET", "/api/version")
    print("version:", header.get("statusCode"), body.decode(errors="replace"))
    header, body = await link.request("GET", base)
    device = json.loads(body or b"{}")
    print("device:", header.get("statusCode"), {k: v for k, v in device.items() if k not in ("id", "name", "proId")})
    header, body = await link.request("GET", base + "/stats")
    print("stats:", header.get("statusCode"), body.decode(errors="replace"))
    started = time.monotonic()
    try:
        # Inside the try, so a lost reply still sends stop_scan.
        header, _ = await link.request("POST", base + "/wifi/trigger_scan")
        print("trigger_scan:", header.get("statusCode"))
        if header.get("statusCode") != 200:
            sys.exit("The Wizard refused to scan.")
        leftovers = True
        while len(all_rounds) < rounds:
            event = await asyncio.wait_for(link.events.get(), 25)
            if event is None:
                raise BleakError("bytes are missing from the connection")
            header, body = event
            name = str(header.get("name", ""))
            heard = time.monotonic() - started
            if not name.endswith("/scan_done"):
                print(f"event +{heard:.1f}s: {name.rsplit('/', 1)[-1]} ({len(body)} bytes)")
                continue
            header, body = await link.request("GET", base + "/wifi/get_scan_result")
            if header.get("statusCode") != 200:
                print(f"get_scan_result: {header.get('statusCode')}")
                continue
            results, bad = parse_results(body)
            if bad:
                print(f"  ({bad} entries did not read)")
            if leftovers:  # the first batch can hold what an earlier scan left, of any age
                leftovers = False
                print(f"first batch dropped: {len(results)} access points that may be old")
                continue
            all_rounds.append({"at": time.time(), "results": results})
            channels = sorted({int(r["ch"]) for r in results if str(r.get("ch")).isdigit()})
            print(f"scan {len(all_rounds)}: done +{heard:.2f}s, fetched +{time.monotonic() - started:.2f}s, "
                  f"{len(results)} access points, {len(body)} bytes, channels {channels}")
    finally:
        try:
            if link.lost:  # replies can no longer be read, but the Wizard still hears us
                await link.request("POST", base + "/wifi/stop_scan", reply=False)
                print("stop_scan: sent, reply not readable")
            else:
                header, _ = await link.request("POST", base + "/wifi/stop_scan", timeout=5)
                print("stop_scan:", header.get("statusCode"))
        except Exception as e:
            print("stop_scan failed:", type(e).__name__, e)
    latest = {r.get("bssid"): r for one in all_rounds for r in one["results"]}
    summarize(list(latest.values()))


async def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["find", "map", "scan"])
    ap.add_argument("--seconds", type=float, default=20, help="how long to listen for the Wizard")
    ap.add_argument("--address", help="which Wizard to use, from the list find gives")
    ap.add_argument("--rounds", type=int, default=2, help="how many scans to collect")
    args = ap.parse_args()
    wanted = None if args.address is None else re.sub("[:-]", "", args.address).lower()
    if wanted is not None and not re.fullmatch("[0-9a-f]{12}", wanted):
        sys.exit("--address takes 12 hex digits, as find prints them.")

    if sys.platform == "darwin":
        from CoreBluetooth import CBManager  # installed with bleak

        status = CBManager.authorization()
        if status == 0:
            print("macOS will ask to allow Bluetooth for this terminal. Allow it to go on.")
        elif status in (1, 2):  # restricted or denied: bleak would wait forever
            sys.exit("macOS has not allowed this terminal to use Bluetooth. Allow it in System Settings > "
                     "Privacy & Security > Bluetooth, then restart the terminal.")
    for attempt in range(1, 4):
        hits = await find(args.seconds, wanted)
        if args.command == "find" and hits:
            return show(hits)
        hit = pick(hits, wanted)
        wanted = address(hit[1])  # a retry must not move to another
        try:
            return await run(args, *hit)
        except (TimeoutError, BleakError) as e:
            print(f"attempt {attempt} failed: {type(e).__name__} {e}")
    sys.exit("Could not hold a connection. Move the Wizard closer?")


async def run(args, dev, adv):
    mac = address(adv)
    print(f"found {adv.local_name!r} at {adv.rssi} dBm, services {adv.service_uuids}")
    print("service data:", {k[4:8]: f"{len(v)} bytes" for k, v in adv.service_data.items()})

    CAPTURES.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    async with BleakClient(dev, timeout=10) as client:
        print("connected, MTU", client.mtu_size)
        if args.command == "map":
            for service in client.services:
                print(service.uuid, service.description)
                for char in service.characteristics:
                    print("   ", char.uuid, ",".join(char.properties), char.description)
            return
        if not mac:
            sys.exit("Its advertisement carried no MAC, which every request path needs.")
        with open(CAPTURES / f"{stamp}-wire.jsonl", "w") as log:
            link = Link(client, log)
            rounds = []
            try:
                await client.start_notify(link.read_char, link.on_notify)
                await scan(link, mac, args.rounds, rounds)
            finally:
                if rounds:
                    (CAPTURES / f"{stamp}-scans.json").write_text(json.dumps(rounds, indent=1))
                    print("saved to", CAPTURES / f"{stamp}-*")


if __name__ == "__main__":
    asyncio.run(main())
