"""Tests for the tools that keep private data out: `python3 -m unittest discover tests`.

The private-looking values here are made up, and put together at run time so that the check does not find
them in this file.
"""
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import check_private  # noqa: E402
import scrub_capture  # noqa: E402

BARE = "a1b2c3" + "d4e5f6"
PAIRS = [BARE[i : i + 2] for i in range(0, 12, 2)]
AP = '"freq":"2412","ch":"1","rssi":"-50","ch_util":"%s","sta_cnt":"%s"'


def kinds(text, real=()):
    return {kind for kind, _ in check_private.check(text, set(real))}


def frame(sequence, header, body):
    parts = b"".join(struct.pack(">BBBBI", n, 1, 0, 0, len(p)) + p for n, p in ((1, header.encode()), (2, body.encode())))
    return struct.pack(">HHB", len(parts) + 5, sequence, 3) + parts


def fixture(body, header='{"type":"httpResponse","id":"00000000-0000-0000-0000-000000000001"}'):
    found = check_private.check_file("tests/data/x.txt", f"rx {frame(0, header, body).hex()}\n".encode(), set())
    return {kind for kind, _ in found}


def scan(name, address="02:00:00:00:00:01"):
    return '{"scan_result":[{"ssid":"%s","bssid":"%s",%s},\n]}' % (name, address, AP % (0, 0))


class Check(unittest.TestCase):
    def test_every_form_of_address(self):
        for form in (":".join(PAIRS), "-".join(PAIRS), ".".join(BARE[i : i + 4] for i in (0, 4, 8)), BARE, BARE.upper()):
            self.assertEqual(kinds(f"heard {form}  -50 dBm"), {"MAC address"}, form)

    def test_made_up_and_unrelated_values_pass(self):
        for text in ("02:00:00:00:00:01", "020000000000", "d587c47f-ac6e-4388-a31c-e6cd380ba043", "f" * 64):
            self.assertEqual(kinds(text), set(), text)

    def test_other_private_data(self):
        self.assertEqual(kinds("me" + "@example.org"), {"email address"})
        self.assertEqual(kinds("/Users" + "/someone/x"), {"home folder"})
        self.assertEqual(kinds("ghp_" + "a" * 36), {"access token"})
        self.assertEqual(kinds("pass" + 'word = "hunter22"'), {"password"})
        self.assertEqual(kinds("at Jane Home", ["Jane Home"]), {"real name or address"})

    def test_a_scrubbed_recording_passes(self):
        self.assertEqual(fixture(scan("net-1")), set())
        self.assertEqual(fixture(scan("")), set())

    def test_names_that_look_scrubbed_at_first(self):
        for name in (",Jane", "}Jane", "net-1, Jane"):
            self.assertIn("unscrubbed ssid", fixture(scan(name)), name)
        self.assertTrue(fixture(scan('"Jane')))

    def test_device_fields(self):
        body = json.dumps({"id": BARE, "name": "Jane's Wizard", "proId": "9-8-7"})
        self.assertLessEqual({"unscrubbed id", "unscrubbed name", "unscrubbed proId"}, fixture(body))

    def test_a_cut_recording_keeps_what_came_before(self):
        whole = frame(0, "{}", scan("Jane"))
        texts, bad = check_private.decode([("rx", b"\0\0" + whole + whole[:30])])
        self.assertIn("Jane", texts[1])
        self.assertEqual(bad, 30)


class Scrub(unittest.TestCase):
    def convert(self, body):
        header = '{"type":"httpResponse","id":"00000000-0000-0000-0000-000000000001"}'
        lines = [frame(0, header, body), frame(1, header, scan("Jane", ":".join(PAIRS)))]
        return scrub_capture.convert([json.dumps({"dir": "rx", "hex": x.hex()}) for x in lines], 1)

    def test_scrubs(self):
        out, batches, _ = self.convert('{"id":"%s","name":"Jane"}' % BARE)
        self.assertEqual(batches, 1)
        self.assertEqual(check_private.check_file("tests/data/x.txt", "\n".join(out).encode(), {"Jane", BARE}), set())

    def test_refuses_a_name_it_missed(self):
        for body in ('{"id":"%s", "name": "Jane"}' % BARE, '{"name":"Jane" }', '{"name":"Jane","x":1}'):
            with self.assertRaises(SystemExit, msg=body):
                self.convert(body)


if __name__ == "__main__":
    unittest.main()
