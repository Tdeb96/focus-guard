#!/usr/bin/env python3
"""Send the Mac's browser history (Safari, Chrome, Arc, Brave, Edge) to focus-guard.

Only the domain and time of each visit leave the Mac, not full URLs or page titles.
Standard library only, so the Mac's built-in python3 runs it:

    FOCUS_UPLOAD_KEY=... python3 upload_history.py            # last 365 days the first time, then since last run
    python3 upload_history.py --days 30                      # re-send a fixed window

Safari's history needs Full Disk Access for the app that runs this (Terminal, or the launchd job):
System Settings → Privacy & Security → Full Disk Access.
"""
import argparse
import glob
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit

SERVER = os.environ.get("FOCUS_SERVER", "http://100.107.143.11:8787")
DEVICE = os.environ.get("FOCUS_DEVICE", "macbook")
STATE = os.path.expanduser("~/.focus-guard-upload")
HOME = os.path.expanduser("~")
SAFARI_EPOCH = 978307200          # 2001-01-01, Core Data time
CHROME_EPOCH = 11644473600        # 1601-01-01, in seconds; Chrome stores microseconds

CHROMIUM = {
    "chrome": "Library/Application Support/Google/Chrome/*/History",
    "arc": "Library/Application Support/Arc/User Data/*/History",
    "brave": "Library/Application Support/BraveSoftware/Brave-Browser/*/History",
    "edge": "Library/Application Support/Microsoft Edge/*/History",
}


def domain(url):
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return host[4:] if host.startswith("www.") else host


def read_copy(path, query, args):
    """Browsers keep their history DB locked; read a copy (with its WAL so recent visits are included)."""
    with tempfile.TemporaryDirectory() as tmp:
        dst = os.path.join(tmp, "h.db")
        shutil.copy2(path, dst)
        for ext in ("-wal", "-shm"):
            if os.path.exists(path + ext):
                shutil.copy2(path + ext, dst + ext)
        con = sqlite3.connect(dst)
        try:
            return con.execute(query, args).fetchall()
        finally:
            con.close()


def safari(since):
    path = os.path.join(HOME, "Library/Safari/History.db")
    if not os.path.exists(path):
        return []
    rows = read_copy(path, """SELECT v.visit_time, i.url FROM history_visits v
                              JOIN history_items i ON i.id = v.history_item WHERE v.visit_time > ?""",
                     (since - SAFARI_EPOCH,))
    return [{"ts": int(t + SAFARI_EPOCH), "domain": domain(u)} for t, u in rows]


def chromium(pattern, since):
    out = []
    for path in glob.glob(os.path.join(HOME, pattern)):
        rows = read_copy(path, """SELECT v.visit_time, u.url, v.visit_duration FROM visits v
                                  JOIN urls u ON u.id = v.url WHERE v.visit_time > ?""",
                         ((since + CHROME_EPOCH) * 1_000_000,))
        out += [{"ts": int(t / 1_000_000 - CHROME_EPOCH), "domain": domain(u),
                 "duration": int(d / 1_000_000) or None} for t, u, d in rows]
    return out


def post(browser, visits, key):
    for i in range(0, len(visits), 5000):
        body = json.dumps({"device": DEVICE, "browser": browser, "visits": visits[i:i + 5000]}).encode()
        req = urllib.request.Request(f"{SERVER}/api/browser-history", data=body, method="POST",
                                     headers={"content-type": "application/json", "x-upload-key": key})
        with urllib.request.urlopen(req, timeout=60) as r:
            json.load(r)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, help="send this many days back (default: since the last run, or 365)")
    a = ap.parse_args()
    key = os.environ.get("FOCUS_UPLOAD_KEY")
    if not key:
        sys.exit("Set FOCUS_UPLOAD_KEY (the UPLOAD_KEY from the server's .env)")
    now = time.time()
    if a.days:
        since = now - a.days * 86400
    elif os.path.exists(STATE):
        since = float(open(STATE).read().strip()) - 3600  # overlap; the server ignores duplicates
    else:
        since = now - 365 * 86400

    sources = {"safari": lambda: safari(since)}
    for name, pattern in CHROMIUM.items():
        sources[name] = lambda p=pattern: chromium(p, since)
    total = 0
    for name, fn in sources.items():
        try:
            visits = [v for v in fn() if v["domain"]]
        except PermissionError:
            print(f"{name}: no access (grant Full Disk Access)", file=sys.stderr)
            continue
        except (sqlite3.Error, OSError) as e:
            print(f"{name}: skipped ({e})", file=sys.stderr)
            continue
        if visits:
            post(name, visits, key)
            total += len(visits)
            print(f"{name}: {len(visits)} visits")
    with open(STATE, "w") as f:
        f.write(str(now))
    print(f"sent {total} visits")


if __name__ == "__main__":
    main()
