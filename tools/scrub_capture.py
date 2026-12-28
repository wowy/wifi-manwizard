"""Turn a raw recording into a test fixture that names no real network or device.

    python3 tools/scrub_capture.py captures/X-wire.jsonl tests/data/scan.txt --batches 7

Names, addresses and ids are replaced. Connected-device counts, channel use, the part number and the
uptime are blanked. Then every message is compressed and framed again. Channel, signal and security
values stay. Each output line is "tx" or "rx" and one write's bytes in hex.
"""
import argparse
import json
import re
import struct
import sys
import zlib
from pathlib import Path

from check_private import decode, unscrubbed


class Scrubber:
    def __init__(self):
        self.names, self.addresses = {}, {}

    def name(self, m):
        return m[1] + (self.names.setdefault(m[2], f"net-{len(self.names) + 1}") if m[2] else "") + m[3]

    def address(self, m):
        n = self.addresses.setdefault(m[0].lower(), len(self.addresses) + 1)
        return f"02:00:00:00:{n >> 8:02x}:{n & 255:02x}"

    def scrub(self, text):
        # Up to the next field and not the next quote: a name may hold a quote the Wizard left bare.
        text, found = re.subn(r'("ssid":")(.*?)(","bssid":")', self.name, text, flags=re.S)
        if not found == text.count('"ssid"') == text.count('"bssid"'):
            sys.exit("An access point is not laid out as expected, so its name might survive. Nothing written.")
        text = re.sub(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", self.address, text)
        text = re.sub(r'(/api/1\.0/|"id":")[0-9a-f]{12}(?=[/"])', r"\g<1>020000000000", text)
        text = re.sub(r'("annoid":")[^"]*', r"\g<1>00000000-0000-0000-0000-000000000000", text)
        text = re.sub(r'("proId":")[^"]*', r"\g<1>0-0-0", text)
        text = re.sub(r'("(?:sta_cnt|ch_util)":")[^"]*', r"\g<1>0", text)
        text = re.sub(r'("bomId":")[^"]*', r"\g<1>", text)
        text = re.sub(r'("uptime":)\d+', r"\g<1>0", text)
        # The device's own name, always the last field. An event's name is a path, and stays.
        text = re.sub(r'("name":")(?!/api/).*(?="\})', r"\g<1>Wizard", text, flags=re.S)
        text = re.sub(r'("id":")(?!00000000-|020000000000)[^"]*', r"\g<1>event", text)
        return re.sub(r'("timestamp":)\d+', r"\g<1>1700000000000", text)

    def message(self, message):
        """The scrubbed message, and whether it held scan results."""
        rebuilt, batch = b"", False
        while message:
            part, fmt, packed, zero, n = struct.unpack(">BBBBI", message[:8])
            body, message = message[8 : 8 + n], message[8 + n :]
            text = (zlib.decompress(body) if packed and body else body).decode("utf-8", "surrogateescape")
            body = self.scrub(text).encode("utf-8", "surrogateescape")
            batch |= part == 2 and b"scan_result" in body
            body = zlib.compress(body) if packed else body
            rebuilt += struct.pack(">BBBBI", part, fmt, packed, zero, len(body)) + body
        return rebuilt, batch


def convert(lines, limit):
    """Scrub a recording's lines. Returns the fixture's lines, the batch count and the scrubber."""
    scrubber, buffers, out, batches = Scrubber(), {"tx": b"", "rx": b""}, [], 0
    for line in lines:
        record = json.loads(line)
        way = record["dir"]
        data = buffers[way] + bytes.fromhex(record["hex"])
        while len(data) >= 2 and batches < limit:
            size = struct.unpack(">H", data[:2])[0]
            if size < 2:
                data = data[2:]
                continue
            if len(data) < size:
                break
            frame, data = data[:size], data[size:]
            if len(frame) < 5 or frame[4] != 3:
                sys.exit("The recording holds a packet that is not a message. Nothing written.")
            message, batch = scrubber.message(frame[5:])
            batches += batch
            frame = struct.pack(">H", len(message) + 5) + frame[2:5] + message
            out += [f"{way} {frame[i:i + 509].hex()}" for i in range(0, len(frame), 509)]
        buffers[way] = data
        if batches >= limit:
            break
    # Another firmware could lay a field out so that a pattern above misses it.
    left = unscrubbed(decode((way, bytes.fromhex(data)) for way, data in map(str.split, out))[0])
    if left:
        sys.exit(f"These did not scrub: {', '.join(sorted({kind for kind, _ in left}))}. Nothing written.")
    return out, batches, scrubber


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("source")
    ap.add_argument("target")
    ap.add_argument("--batches", type=int, default=7)
    args = ap.parse_args()
    with open(args.source) as source:
        out, batches, done = convert(source, args.batches)
    # Written only now, so a failure leaves the old fixture alone.
    Path(args.target).write_text("\n".join(out) + "\n")
    print(f"{batches} batches, {len(done.names)} names and {len(done.addresses)} addresses replaced")
