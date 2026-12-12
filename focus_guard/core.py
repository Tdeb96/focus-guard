"""Tokens, unlock sessions and enforcement. Everything takes `now` (epoch seconds) for testability."""
from __future__ import annotations

import glob
import json
import logging
import os
import sqlite3
import subprocess
import threading
import time
from functools import wraps
from datetime import datetime, time as dtime, timedelta

from .adguard import CLIENT_PREFIX, AdGuard
from .config import Config
from .notify import notify

log = logging.getLogger("focus_guard")


class Refused(Exception):
    """An unlock or claim that the rules don't allow. The message is shown to the user."""


def locked(fn):
    @wraps(fn)
    def inner(self, *a, **kw):
        with self.lock:
            return fn(self, *a, **kw)
    return inner


class Guard:
    def __init__(self, cfg: Config, con: sqlite3.Connection, adguard: AdGuard | None = None):
        self.cfg, self.con, self.adguard = cfg, con, adguard
        self.lock = threading.RLock()

    # --- time helpers ------------------------------------------------------
    def local(self, now: float) -> datetime:
        return datetime.fromtimestamp(now, self.cfg.tz)

    def day(self, now: float) -> str:
        return self.local(now).date().isoformat()

    def day_start(self, now: float) -> float:
        d = self.local(now)
        return d.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()

    @staticmethod
    def _in_range(t: dtime, start: dtime, end: dtime) -> bool:
        return start <= t < end if start <= end else (t >= start or t < end)

    def in_quiet_hours(self, now: float) -> bool:
        if not (self.cfg.quiet_start and self.cfg.quiet_end):
            return False
        return self._in_range(self.local(now).time(), self.cfg.quiet_start, self.cfg.quiet_end)

    def free_window(self, now: float):
        d = self.local(now)
        for w in self.cfg.free_windows:
            if d.weekday() in w.days and self._in_range(d.time(), w.start, w.end):
                return w
        return None

    # --- tokens -------------------------------------------------------------
    def balance(self, now: float) -> dict:
        day = self.day(now)
        spent_free = -self.con.execute(
            "SELECT COALESCE(SUM(delta),0) FROM ledger WHERE pool='free' AND day=?", (day,)).fetchone()[0]
        earned = self.con.execute("SELECT COALESCE(SUM(delta),0) FROM ledger WHERE pool='earned'").fetchone()[0]
        return {"free": max(0, self.cfg.daily_tokens - spent_free), "earned": earned,
                "total": max(0, self.cfg.daily_tokens - spent_free) + earned}

    def _add(self, now: float, pool: str, delta: int, kind: str, ref: str | None = None, note: str | None = None):
        self.con.execute("INSERT INTO ledger(ts, day, pool, delta, kind, ref, note) VALUES (?,?,?,?,?,?,?)",
                         (int(now), self.day(now), pool, delta, kind, ref, note))

    @locked
    def earn(self, now: float, n: int, kind: str, ref: str | None, note: str) -> int:
        """Add earned tokens, respecting the bank cap. Returns how many were actually added."""
        room = self.cfg.bank_cap - self.balance(now)["earned"]
        n = max(0, min(n, room))
        if n:
            self._add(now, "earned", n, kind, ref, note)
            notify(self.cfg, f"🪙 +{n} token{'s' if n > 1 else ''}: {note}")
        return n

    def earned_today(self, now: float, kind: str, ref: str | None = None) -> int:
        q = "SELECT COALESCE(SUM(delta),0) FROM ledger WHERE pool='earned' AND delta>0 AND day=? AND kind=?"
        args: list = [self.day(now), kind]
        if ref is not None:
            q += " AND ref=?"
            args.append(ref)
        return self.con.execute(q, args).fetchone()[0]

    @locked
    def claim_quest(self, now: float, quest_id: str, proof: str) -> int:
        q = self.cfg.quests.get(quest_id)
        if not q:
            raise Refused(f"Unknown quest '{quest_id}'. Known: {', '.join(self.cfg.quests)}")
        if not proof.strip():
            raise Refused("A quest needs proof.")
        if q.repeatable == "daily" and self.earned_today(now, "quest", quest_id):
            raise Refused(f"'{q.name}' was already claimed today.")
        if q.repeatable == "once" and self.con.execute(
                "SELECT 1 FROM ledger WHERE kind='quest' AND ref=?", (quest_id,)).fetchone():
            raise Refused(f"'{q.name}' can only be claimed once.")
        got = self.earn(now, q.tokens, "quest", quest_id, f"{q.name} — {proof.strip()}")
        if not got:
            raise Refused(f"The token bank is full ({self.cfg.bank_cap}). Spend some first.")
        return got

    @locked
    def grant_adhoc(self, now: float, n: int, reason: str) -> int:
        left = self.cfg.adhoc_daily_cap - self.earned_today(now, "adhoc")
        if left <= 0:
            raise Refused(f"Already granted the maximum of {self.cfg.adhoc_daily_cap} ad-hoc tokens today.")
        if not reason.strip():
            raise Refused("Say what was done.")
        got = self.earn(now, min(n, left), "adhoc", None, reason.strip())
        if not got:
            raise Refused(f"The token bank is full ({self.cfg.bank_cap}).")
        return got

    # --- sessions -------------------------------------------------------------
    def active_sessions(self, now: float) -> dict[str, sqlite3.Row]:
        rows = self.con.execute(
            "SELECT * FROM sessions WHERE start_ts<=? AND end_ts>? AND closed=0 ORDER BY end_ts", (now, now))
        return {r["device"]: r for r in rows}

    @property
    def sites(self) -> list[str]:
        """Everything that can be unlocked: the blocked services (AdGuard ids) and the extra domains."""
        return list(self.cfg.services) + [d for d in self.cfg.domains if d not in self.cfg.services]

    @locked
    def unlock(self, now: float, reason: str, devices: list[str] | None = None, via: str = "cli",
               sites: list[str] | None = None) -> dict:
        """Spend a token: open the chosen sites (never everything by default) on the chosen devices."""
        if not reason or len(reason.strip()) < 3:
            raise Refused("Give a reason for unlocking.")
        sites = [x for x in dict.fromkeys(sites or [])]
        if not sites:
            raise Refused("Pick the sites you'll use. Only those open; the rest stays blocked.")
        unknown_sites = [x for x in sites if x not in self.sites]
        if unknown_sites:
            raise Refused(f"Not on the block list: {', '.join(unknown_sites)}. Sites: {', '.join(self.sites)}")
        if self.in_quiet_hours(now):
            raise Refused(f"Quiet hours ({self.cfg.quiet_start:%H:%M}–{self.cfg.quiet_end:%H:%M}): no unlocking now.")
        targets = devices or list(self.cfg.active_devices)
        unknown = [d for d in targets if d not in self.cfg.active_devices]
        if unknown:
            raise Refused(f"Unknown or not set up: {', '.join(unknown)}. Devices: {', '.join(self.cfg.active_devices)}")
        bal = self.balance(now)
        if bal["total"] <= 0:
            raise Refused("No tokens left. Earn one with a quest.")
        pool = "free" if bal["free"] > 0 else "earned"
        active = self.active_sessions(now)
        length = self.cfg.token_minutes * 60
        ends = {}
        for d in targets:
            start = active[d]["end_ts"] if d in active else now  # extends a running session
            opened = sites
            if d in active:   # extending: the running session gains the new sites now, the extension has both
                opened = list(dict.fromkeys(self._session_sites(active[d]) + sites))
                self.con.execute("UPDATE sessions SET sites=? WHERE id=?", (json.dumps(opened), active[d]["id"]))
            end = int(start + length)
            if self.in_quiet_hours(end - 1) and not self.in_quiet_hours(now):
                end = int(self._quiet_start_ts(now))  # cut off at the start of quiet hours
            cur = self.con.execute(
                "INSERT INTO sessions(device, start_ts, end_ts, reason, via, sites) VALUES (?,?,?,?,?,?)",
                (d, int(start), end, reason.strip(), via, json.dumps(opened)))
            ends[d] = end
            sid = cur.lastrowid
        self._add(now, pool, -1, "spend", str(sid), f"{','.join(targets)}: {reason.strip()}")
        until = max(ends.values())
        notify(self.cfg, f"🔓 Unlocked {', '.join(sites)} on {', '.join(targets)} until {self.local(until):%H:%M} — {reason.strip()}")
        self.sync(now)
        return {"devices": targets, "sites": sites, "until": self.local(until).strftime("%H:%M"), "pool": pool,
                "balance": self.balance(now)}

    def _quiet_start_ts(self, now: float) -> float:
        d = self.local(now)
        qs = d.replace(hour=self.cfg.quiet_start.hour, minute=self.cfg.quiet_start.minute, second=0, microsecond=0)
        if qs <= d:
            qs += timedelta(days=1)
        return qs.timestamp()

    @locked
    def lock_now(self, now: float, devices: list[str] | None = None) -> list[str]:
        targets = devices or list(self.cfg.devices)
        locked = []
        for d, row in self.active_sessions(now).items():
            if d in targets:
                self.con.execute("UPDATE sessions SET end_ts=?, closed=1 WHERE id=?", (int(now), row["id"]))
                locked.append(d)
        # Sessions queued after the current one (from extending) go too.
        self.con.execute(f"UPDATE sessions SET closed=1 WHERE start_ts>? AND device IN ({','.join('?' * len(targets))})",
                         (now, *targets))
        self.sync(now)
        return locked

    # --- the browser add-on ------------------------------------------------------
    _domains_cache: tuple[float, list[str]] = (0.0, [])

    def blocked_domains(self, now: float) -> list[str]:
        """Every domain behind the blocked services, plus the extra domains (for the add-on to match locally)."""
        ts, doms = self._domains_cache
        if now - ts > 3600 or not doms:
            found = set(self.cfg.domains)
            if self.adguard:
                try:
                    rules = self.adguard.service_rules()
                    for svc in self.cfg.services:
                        for r in rules.get(svc, []):
                            r = r.strip()
                            if r.startswith("||") and r.endswith("^") and "$" not in r and "*" not in r:
                                found.add(r[2:-1])
                except Exception:  # noqa: BLE001 — keep the last list
                    if doms:
                        return doms
            doms = sorted(found)
            self._domains_cache = (now, doms)
        return doms

    def addon_state(self, device: str, now: float) -> dict:
        """What the add-on needs: is it open, until when, and which domains to block. Nothing else."""
        open_until = None
        fw = self.free_window(now)
        if fw is not None:   # a free window: open until it ends
            d = self.local(now)
            end = d.replace(hour=fw.end.hour, minute=fw.end.minute, second=0, microsecond=0)
            if end <= d:
                end += timedelta(days=1)
            open_until = int(end.timestamp())
        row = self.active_sessions(now).get(device)
        if row and set(self._session_sites(row)) >= set(self.sites):   # the add-on only knows all-or-nothing
            open_until = max(open_until or 0, int(row["end_ts"]))
        bal = self.balance(now)
        return {"device": device, "now": int(now), "open_until": open_until, "quiet_hours": self.in_quiet_hours(now),
                "tokens": bal["total"], "token_minutes": self.cfg.token_minutes, "domains": self.blocked_domains(now)}

    # --- enforcement ------------------------------------------------------------
    def _session_sites(self, row) -> list[str]:
        try:
            v = row["sites"]
        except (IndexError, KeyError):
            v = None
        return json.loads(v) if v else list(self.sites)   # older sessions (before site picking): everything

    def open_sites(self, now: float) -> dict[str, list[str]]:
        """device -> the sites open right now (all of them in a free window)."""
        if self.free_window(now) is not None:
            return {d: list(self.sites) for d in self.cfg.active_devices}
        active = self.active_sessions(now)
        return {d: (self._session_sites(active[d]) if d in active else []) for d in self.cfg.active_devices}

    def desired_state(self, now: float) -> dict[str, bool]:
        """device -> True if anything is blocked on it right now (fully unlocked only when every site is open)."""
        open_ = self.open_sites(now)
        return {d: set(self.sites) - set(open_[d]) != set() for d in self.cfg.active_devices}

    def managed_rules(self, state: dict[str, bool], open_: dict[str, list[str]] | None = None) -> list[str]:
        open_ = open_ or {}
        rules = [f"@@||{dom}^" for dom in self.cfg.adblock_allow]
        for d, blocked in state.items():
            if self.cfg.devices.get(d) == "addon":
                continue
            # Always, even while unlocked. NXDOMAIN (not 0.0.0.0) is what makes Apple devices
            # switch iCloud Private Relay off for this network instead of routing DNS around us.
            rules += [f"||{dom}^$client='{CLIENT_PREFIX}{d}',dnsrewrite=NXDOMAIN" for dom in self.cfg.always_nxdomain]
            if blocked:
                rules += [f"||{dom}^$client='{CLIENT_PREFIX}{d}'" for dom in self.cfg.domains if dom not in open_.get(d, [])]
        return rules

    def configure_filtering(self) -> None:
        """Ad block lists and exempt devices; run at start-up."""
        if not self.adguard:
            return
        for name in self.adguard.ensure_filter_lists(self.cfg.adblock_lists):
            log.info("block list enabled: %s", name)
        for name, ip in self.cfg.exempt.items():
            if self.adguard.ensure_exempt_client(name, ip):
                log.info("exempt from filtering: %s", name)

    def sync(self, now: float) -> dict[str, bool]:
        state = self.desired_state(now)
        open_ = self.open_sites(now)
        if not self.adguard:
            return state
        for d, blocked in state.items():
            if self.cfg.devices[d] == "addon":
                continue   # blocks in the browser itself (add-on), not through AdGuard
            still = [x for x in self.cfg.services if x not in open_[d]]
            if self.adguard.ensure_client(d, self.cfg.devices[d], still):
                log.info("%s: %s", d, f"open: {', '.join(open_[d])}" if open_[d] else "blocked")
        self.adguard.set_managed_rules(self.managed_rules(state, open_))
        return state

    @locked
    def tick(self, now: float) -> None:
        """Run every ~20 s: warnings, session ends, git tokens, then push the state to AdGuard."""
        for d, row in self.active_sessions(now).items():
            left = row["end_ts"] - now
            if left <= 300 and not row["warned"]:
                self.con.execute("UPDATE sessions SET warned=1 WHERE id=?", (row["id"],))
                notify(self.cfg, f"⏳ {d}: 5 minutes left")
        ended = self.con.execute("SELECT * FROM sessions WHERE end_ts<=? AND closed=0", (now,)).fetchall()
        for row in ended:
            self.con.execute("UPDATE sessions SET closed=1 WHERE id=?", (row["id"],))
        if ended and not self.active_sessions(now):
            notify(self.cfg, "🔒 Locked again")
        self.check_git(now)
        self.sync(now)

    # --- earning from git -------------------------------------------------------
    def check_git(self, now: float) -> int:
        if not self.cfg.git_enabled or self.earned_today(now, "git"):
            return 0
        since = datetime.fromtimestamp(self.day_start(now), self.cfg.tz).isoformat()
        for pattern in self.cfg.git_repos:
            for repo in sorted(glob.glob(os.path.expanduser(pattern))):
                if not os.path.isdir(os.path.join(repo, ".git")):
                    continue
                try:
                    email = subprocess.run(["git", "-C", repo, "config", "user.email"],
                                           capture_output=True, text=True, timeout=10).stdout.strip()
                    if not email:
                        continue
                    out = subprocess.run(["git", "-C", repo, "log", "--all", f"--since={since}",
                                          f"--author={email}", "--format=%h"],
                                         capture_output=True, text=True, timeout=10).stdout.split()
                except (subprocess.SubprocessError, OSError):
                    continue
                if out:
                    name = os.path.basename(repo.rstrip("/"))
                    return self.earn(now, self.cfg.git_tokens, "git", name, f"committed to {name} today")
        return 0


def run_loop(guard: Guard, interval: float = 20, stop=None) -> None:
    from . import usage
    last_ingest = 0.0
    while not (stop and stop.is_set()):
        now = time.time()
        try:
            guard.tick(now)
            if now - last_ingest > 120:
                usage.ingest_dns(guard)
                last_ingest = now
        except Exception as e:  # keep enforcing even if one round fails (e.g. AdGuard restarting)
            log.warning("tick failed: %r", e)
        if stop:
            stop.wait(interval)
        else:
            time.sleep(interval)
