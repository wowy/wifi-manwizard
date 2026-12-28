"""Look for private data in this repository: its files, what is staged, and every commit on every branch.

    python3 tools/check_private.py          # says where
    python3 tools/check_private.py --show   # also says what: not for CI, whose log is public

Test recordings are decoded first. When captures/ exists, the real names and addresses in it are looked
for too. Exits with 1 if it finds anything. It knows only common kinds of keys and passwords. The name
and email address of a commit's author are not checked: Git publishes those by design.
"""
import json
import re
import struct
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
H = "[0-9A-Fa-f]"
# Colons, dashes, dots or bare. The bare form skips the end of a UUID.
MAC = re.compile(rf"(?<![\w:-])(?:(?:{H}{{2}}:){{5}}{H}{{2}}|(?:{H}{{2}}-){{5}}{H}{{2}}|(?:{H}{{4}}\.){{2}}{H}{{4}}|{H}{{12}})(?![\w:-])")
FAKE_MAC = "02000000"
KINDS = {
    "email address": r"[\w.+-]+@(?!users\.noreply\.github\.com)[\w-]+\.[\w.-]*[a-z]",
    "home folder": r"(?:/Users/|/home/|C:\\Users\\)\w+",
    "private key": r"BEGIN [A-Z ]*PRIVATE KEY",
    "access token": r"\b(?:gh[pousr]_\w{30,}|github_pat_\w{30,}|sk-[\w-]{30,}|xox[abprs]-[\w-]{10,}|AKIA[0-9A-Z]{16})",
    "password": r"(?i)\b(?:password|passwd|secret|api_?key|token)\b[\"']?\s*[:=]\s*[\"'][^\"']{6,}",
}
ALLOWED_EMAILS = {"noreply@anthropic.com", "noreply@github.com"}
TRAILER = re.compile(r"(?im)^(?:co-authored|signed-off|reviewed|acked|tested|reported)-by:.*$")
# What tools/scrub_capture.py leaves in each field.
SCRUBBED = {
    "ssid": r"(?:net-\d+)?",
    "bssid": r"02:00:00:00:[0-9a-f]{2}:[0-9a-f]{2}",
    "id": r"00000000-0000-0000-[0-9a-f]{4}-[0-9a-f]{12}|020000000000|event",
    "name": r"Wizard|/api/1\.0/020000000000/[\w/]+|02:00:00:00:00:01",
    "proId": r"0-0-0|65535-16777215-255",  # the second means unset
    "annoid": r"[0-]+",
    "bomId": r"",
    "sta_cnt": r"0",
    "ch_util": r"0",
    "uptime": r"0",
}
DEFAULT_NAMES = {"Wizard", "WiFiman Wizard"}


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True).stdout


def decode(lines):
    """The text of each message part in (direction, bytes) pairs, and how many bytes did not read."""
    buffers, texts, bad = {"tx": b"", "rx": b""}, [], 0
    for way, data in lines:
        buffers[way] += data
    for data in buffers.values():
        while len(data) >= 2:
            size = struct.unpack(">H", data[:2])[0]
            if size < 2:
                data = data[2:]
                continue
            if size > len(data):
                break
            message, data = data[5:size], data[size:]
            while message:
                try:
                    _, _, packed, _, n = struct.unpack_from(">BBBBI", message)
                    part = message[8 : 8 + n]
                    if len(part) != n:
                        raise ValueError
                    texts.append((zlib.decompress(part) if packed and part else part).decode("utf-8", "replace"))
                except (ValueError, struct.error, zlib.error):
                    bad += len(message)
                    break
                message = message[8 + n :]
        bad += len(data)
    return texts, bad


def unscrubbed(texts):
    """(kind, value) for each field in a decoded recording that the scrubber would not have left."""
    problems = set()

    def look(pairs):
        for field, value in pairs:
            if field in SCRUBBED and not re.fullmatch(SCRUBBED[field], str(value)):
                problems.add((f"unscrubbed {field}", str(value)))
        return dict(pairs)

    for text in filter(None, texts):
        try:  # the Wizard puts a comma after the last scan result
            json.loads(re.sub(r",\s*\]\s*\}\s*$", "]}", text), object_pairs_hook=look)
        except ValueError:
            problems.add(("recording with a part that is not JSON", text[:80]))
    return problems


def real_values():
    """The names and addresses in captures/."""
    found = set()
    for path in (ROOT / "captures").glob("*-scans.json"):
        for one in json.loads(path.read_text()):
            for ap in one["results"]:
                found |= {ap.get("ssid", ""), ap.get("bssid", "").lower()}
    for path in (ROOT / "captures").glob("*-wire.jsonl"):
        lines, cut = [], 0
        for line in path.read_text().splitlines():
            try:
                record = json.loads(line)
                lines.append((record["dir"], bytes.fromhex(record["hex"])))
            except (ValueError, KeyError):
                cut += 1
        texts, bad = decode(lines)
        if bad or cut:
            print(f"warning: captures/{path.name} read only in part ({bad} bytes and {cut} lines did not)")
        text = "\n".join(texts)
        found |= set(re.findall(r'"ssid"\s*:\s*"(.*?)"\s*,\s*"bssid"', text))
        found |= {n for n in re.findall(r'"name"\s*:\s*"(.*?)"\s*[,}]', text) if not n.startswith("/api/")}
        found |= {m.lower() for m in MAC.findall(text)}
        found |= {m.lower() for m in re.findall(rf"/api/1\.0/({H}{{12}})", text)}
    found |= {v.replace(":", "") for v in found if MAC.fullmatch(v)}
    # A shorter one is too likely to be part of an ordinary word.
    return {v for v in found - DEFAULT_NAMES if len(v) >= 4 and not v.startswith(("02:00:00:00:", FAKE_MAC))}


def check(text, real):
    lower = text.lower()
    problems = {("real name or address", v) for v in real if v in text or v in lower}
    problems |= {("MAC address", m) for m in MAC.findall(text) if not re.sub("[:.-]", "", m).startswith(FAKE_MAC)}
    for kind, pattern in KINDS.items():
        problems |= {(kind, m[0]) for m in re.finditer(pattern, text) if m[0] not in ALLOWED_EMAILS}
    return problems


def check_file(path, data, real):
    text = data.decode("utf-8", "replace")
    problems = check(text, real)
    if path.startswith("captures/"):
        problems.add(("raw recording", path))
    if path.startswith("tests/data/"):
        try:
            texts, bad = decode((way, bytes.fromhex(h)) for way, h in map(str.split, text.splitlines()))
        except (ValueError, KeyError) as e:
            return problems | {("recording that does not read", str(e))}
        if bad:
            problems.add(("recording that does not read", f"{bad} bytes"))
        problems |= check("\n".join(texts), real) | unscrubbed(texts)
    return problems


def main():
    real, found, seen = real_values(), set(), set()

    def add(where, problems):
        found.update((where, kind, value) for kind, value in problems)

    def add_blob(where, blob, path):
        if (blob, path) not in seen:
            seen.add((blob, path))
            add(where, check_file(path, git("cat-file", "blob", blob), real))

    def entries(*args):
        for entry in filter(None, git(*args).decode().split("\0")):
            about, path = entry.split("\t", 1)
            yield about.split(), path

    files = [f for f in git("ls-files", "-z", "--cached", "--others", "--exclude-standard").decode().split("\0") if f]
    for path in files:
        if (ROOT / path).is_file():
            add(path, check_file(path, (ROOT / path).read_bytes(), real))
    for about, path in entries("ls-files", "-sz"):
        add_blob(f"staged {path}", about[1], path)
    commits = git("rev-list", "HEAD", "--branches", "--tags", "--remotes").decode().split()
    for commit in commits:
        message = git("show", "-s", "--format=%B", commit).decode("utf-8", "replace")
        add(f"message of {commit[:7]}", check(TRAILER.sub("", message), real))
        for about, path in entries("ls-tree", "-rz", commit):
            add_blob(f"{commit[:7]}:{path}", about[2], path)
    show = "--show" in sys.argv[1:]
    for line in sorted({f"{where}: {kind}" + (f": {value}" if show else "") for where, kind, value in found}):
        print(line)
    print(f"{len(files)} files and {len(commits)} commits checked against {len(real)} real values: "
          f"{len(found)} problems")
    if found and not show:
        print("Run it with --show on your own computer to see each one.")
    sys.exit(bool(found))


if __name__ == "__main__":
    main()
