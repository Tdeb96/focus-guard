"""Where the time goes: DNS activity per minute (both devices) and browser history (Mac, retroactive)."""
from __future__ import annotations

import logging
import re
from collections import defaultdict
from datetime import date, datetime, timedelta

from .adguard import parse_time
from .db import kv_get, kv_set

log = logging.getLogger("focus_guard")
MAX_GAP = 300  # a browser visit counts until the next one, but at most 5 minutes
_service_cache: dict[str, str] = {}


def service_domains(guard) -> dict[str, str]:
    """domain -> label. AdGuard's own service lists for the blocked services, plus the extra domains."""
    if not _service_cache and guard.adguard:
        try:
            services = guard.adguard.service_rules()
        except Exception as e:  # AdGuard down: report with what we have, retry next time
            log.warning("service list unavailable: %r", e)
            services = {}
        for sid, rules in services.items():
            for rule in rules:
                m = re.fullmatch(r"\|\|([a-z0-9.\-]+)\^", rule)
                if m:
                    _service_cache[m.group(1)] = sid
    out = dict(_service_cache)
    out.update(guard.cfg.track_extra)
    for d in guard.cfg.domains:
        out.setdefault(d, d)
    return out


def classify(domain: str, mapping: dict[str, str]) -> str | None:
    domain = domain.lower().rstrip(".")
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        hit = mapping.get(".".join(parts[i:]))
        if hit:
            return hit
    return None


def is_focus_block(entry: dict) -> bool:
    """Blocked by focus-guard (a blocked service or my own domain rules), not by an ad list.
    An app whose trackers the ad list blocks is still being used, so that counts as usage."""
    reason = str(entry.get("reason", ""))
    if reason == "FilteredBlockedService":
        return True
    if reason == "FilteredBlackList":
        return any(r.get("filter_list_id") == 0 and "$client=" in r.get("text", "")
                   for r in entry.get("rules") or [])
    return False


def ingest_dns(guard) -> int:
    """Copy new query-log entries for my devices into dns_minutes (AdGuard only keeps 90 days)."""
    if not guard.adguard:
        return 0
    con, cfg = guard.con, guard.cfg
    mapping = service_domains(guard)
    since = float(kv_get(con, "dns_ingested_until", "0"))
    newest, rows = since, []
    for e in guard.adguard.querylog(since):
        t = parse_time(e["time"])
        newest = max(newest, t)
        device = cfg.device_by_ip(e.get("client", ""))
        if not device:
            continue
        svc = classify(e.get("question", {}).get("name", ""), mapping)
        if not svc:
            continue
        blocked = 1 if is_focus_block(e) else 0
        rows.append((device, int(t // 60 * 60), svc, blocked))
    before = con.total_changes
    con.executemany("INSERT OR IGNORE INTO dns_minutes VALUES (?,?,?,?)", rows)
    inserted = con.total_changes - before
    kv_set(con, "dns_ingested_until", str(newest))
    return inserted


def ingest_browser(guard, device: str, browser: str, visits: list[dict]) -> int:
    """visits: [{ts, domain, duration?}] from the Mac uploader."""
    rows = [(device, browser, int(v["ts"]), v["domain"].lower(), v.get("duration")) for v in visits if v.get("domain")]
    before = guard.con.total_changes
    guard.con.executemany("INSERT OR IGNORE INTO browser_visits VALUES (?,?,?,?,?)", rows)
    return guard.con.total_changes - before


def _days(guard, start: date, end: date):
    d = start
    while d <= end:
        yield d
        d += timedelta(days=1)


def report(guard, days: int = 7, now: float | None = None) -> dict:
    """Per day: minutes per service per device (DNS), blocked attempts, and browser time per site."""
    import time as _t
    now = now or _t.time()
    tz, con = guard.cfg.tz, guard.con
    end = guard.local(now).date()
    start = end - timedelta(days=days - 1)
    t0 = datetime.combine(start, datetime.min.time(), tz).timestamp()
    mapping = service_domains(guard)

    out = {d.isoformat(): {"dns": defaultdict(lambda: defaultdict(int)), "attempts": defaultdict(int),
                           "browser": defaultdict(float), "unlocked_minutes": 0}
           for d in _days(guard, start, end)}

    for r in con.execute("SELECT * FROM dns_minutes WHERE minute>=?", (t0,)):
        day = datetime.fromtimestamp(r["minute"], tz).date().isoformat()
        if day not in out:
            continue
        if r["blocked"]:
            out[day]["attempts"][r["service"]] += 1
        else:
            out[day]["dns"][r["device"]][r["service"]] += 1

    visits = con.execute("SELECT * FROM browser_visits WHERE ts>=? ORDER BY device, ts", (t0 - MAX_GAP,)).fetchall()
    for i, v in enumerate(visits):
        nxt = visits[i + 1] if i + 1 < len(visits) and visits[i + 1]["device"] == v["device"] else None
        secs = v["duration"] if v["duration"] else (min(nxt["ts"] - v["ts"], MAX_GAP) if nxt else 60)
        secs = min(secs, 1800)
        day = datetime.fromtimestamp(v["ts"], tz).date().isoformat()
        if day in out:
            out[day]["browser"][classify(v["domain"], mapping) or v["domain"]] += secs / 60

    for r in con.execute("SELECT * FROM sessions WHERE end_ts>=?", (t0,)):
        day = datetime.fromtimestamp(r["start_ts"], tz).date().isoformat()
        if day in out:
            out[day]["unlocked_minutes"] += max(0, min(r["end_ts"], now) - r["start_ts"]) // 60

    # plain dicts, browser sites sorted and rounded
    result = {}
    for day, d in out.items():
        result[day] = {
            "dns_minutes": {dev: dict(sorted(s.items(), key=lambda x: -x[1])) for dev, s in d["dns"].items()},
            "blocked_attempts": dict(sorted(d["attempts"].items(), key=lambda x: -x[1])),
            "browser_minutes": {k: round(v) for k, v in sorted(d["browser"].items(), key=lambda x: -x[1])[:15]
                                if round(v) > 0},
            "unlocked_minutes": int(d["unlocked_minutes"]),
        }
    return result


def summary_text(rep: dict) -> str:
    lines = []
    for day, d in sorted(rep.items(), reverse=True):
        parts = []
        for dev, svcs in d["dns_minutes"].items():
            parts.append(f"{dev}: " + ", ".join(f"{s} ~{m}m" for s, m in list(svcs.items())[:5]))
        if d["browser_minutes"]:
            parts.append("browser: " + ", ".join(f"{s} {m}m" for s, m in list(d["browser_minutes"].items())[:6]))
        if d["blocked_attempts"]:
            parts.append("blocked attempts: " + ", ".join(f"{s}×{n}" for s, n in d["blocked_attempts"].items()))
        parts.append(f"unlocked {d['unlocked_minutes']}m")
        lines.append(f"{day} — " + " | ".join(parts))
    return "\n".join(lines)
