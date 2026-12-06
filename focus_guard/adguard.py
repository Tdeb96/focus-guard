"""AdGuard Home HTTP API (v0.107): first-run setup, per-device clients, rules, query log."""
from __future__ import annotations

import time
from datetime import datetime

import httpx

CLIENT_PREFIX = "focus-"
RULES_BEGIN = "! focus-guard: begin (managed automatically, edits here are overwritten)"
RULES_END = "! focus-guard: end"


class AdGuard:
    def __init__(self, url: str, user: str, password: str, transport: httpx.BaseTransport | None = None):
        self.http = httpx.Client(base_url=url, auth=(user, password), timeout=15, transport=transport)

    def _get(self, path: str, **params):
        r = self.http.get(f"/control/{path}", params=params or None)
        r.raise_for_status()
        return r.json() if r.content else None

    def _post(self, path: str, body: dict | None = None, method: str = "POST"):
        r = self.http.request(method, f"/control/{path}", json=body)
        r.raise_for_status()
        return r

    # --- health -----------------------------------------------------------
    def status(self) -> dict:
        return self._get("status")

    # --- per-device clients -----------------------------------------------
    def clients(self) -> dict[str, dict]:
        return {c["name"]: c for c in (self._get("clients").get("clients") or [])}

    def ensure_client(self, device: str, ip: str, blocked_services: list[str]) -> bool:
        """Create or update the persistent client for one device. Returns True if anything changed."""
        name = CLIENT_PREFIX + device
        existing = self.clients().get(name)
        if existing is None:
            self._post("clients/add", {
                "name": name,
                "ids": [ip],
                "use_global_settings": True,
                "filtering_enabled": True,
                "parental_enabled": False,
                "safebrowsing_enabled": False,
                "safesearch": {"enabled": False},
                "use_global_blocked_services": False,
                "blocked_services": blocked_services,
                "blocked_services_schedule": {"time_zone": "Local"},
                "upstreams": [],
                "tags": [],
                "ignore_querylog": False,
                "ignore_statistics": False,
            })
            return True
        want_ids = [ip]
        if (sorted(existing.get("blocked_services") or []) == sorted(blocked_services)
                and existing.get("ids") == want_ids
                and existing.get("use_global_blocked_services") is False):
            return False
        data = {k: v for k, v in existing.items() if k not in ("whois_info", "disallowed", "disallowed_rule")}
        data.update(ids=want_ids, use_global_blocked_services=False, blocked_services=blocked_services,
                    blocked_services_schedule={"time_zone": "Local"})
        self._post("clients/update", {"name": name, "data": data})
        return True

    # --- custom domain rules (global user rules scoped with $client) -------
    def set_managed_rules(self, rules: list[str]) -> bool:
        """Replace only the block of user rules between our markers; the rest is left alone."""
        current = self._get("filtering/status").get("user_rules") or []
        if RULES_BEGIN in current and RULES_END in current:
            i, j = current.index(RULES_BEGIN), current.index(RULES_END)
            before, managed, after = current[:i], current[i + 1:j], current[j + 1:]
        else:
            before, managed, after = current, [], []
        if managed == rules:
            return False
        self._post("filtering/set_rules", {"rules": before + [RULES_BEGIN, *rules, RULES_END] + after})
        return True

    # --- one-time settings -------------------------------------------------
    def configure_defaults(self) -> None:
        # Short TTLs so a lock takes effect within a minute instead of whenever the cache expires.
        self._post("dns_config", {"cache_ttl_max": 60, "blocked_response_ttl": 10})
        # Keep 90 days of query log: that's the raw material for the usage overview.
        self._post("querylog/config/update", {
            "enabled": True, "interval": 90 * 24 * 3600 * 1000, "anonymize_client_ip": False, "ignored": [],
        }, method="PUT")

    def ensure_filter_lists(self, lists: list[dict]) -> list[str]:
        """Add or enable the given block lists. Lists not mentioned are left as they are."""
        have = {f["url"]: f for f in self._get("filtering/status").get("filters") or []}
        changed = []
        for lst in lists:
            f = have.get(lst["url"])
            if f is None:
                self._post("filtering/add_url", {"name": lst["name"], "url": lst["url"], "whitelist": False})
                changed.append(lst["name"])
            elif not f["enabled"]:
                self._post("filtering/set_url", {"url": lst["url"], "whitelist": False,
                                                 "data": {"name": f["name"], "url": lst["url"], "enabled": True}})
                changed.append(lst["name"])
        return changed

    def ensure_exempt_client(self, name: str, ip: str) -> bool:
        """A tailnet device that isn't mine: no filtering, no blocked services."""
        body = {
            "name": name, "ids": [ip], "use_global_settings": False, "filtering_enabled": False,
            "parental_enabled": False, "safebrowsing_enabled": False, "safesearch": {"enabled": False},
            "use_global_blocked_services": False, "blocked_services": [],
            "blocked_services_schedule": {"time_zone": "Local"}, "upstreams": [], "tags": [],
            "ignore_querylog": False, "ignore_statistics": False,
        }
        existing = self.clients().get(name)
        if existing is None:
            self._post("clients/add", body)
            return True
        if (existing.get("ids") == [ip] and existing.get("filtering_enabled") is False
                and existing.get("use_global_settings") is False):
            return False
        self._post("clients/update", {"name": name, "data": {**existing, **body}})
        return True

    def service_rules(self) -> dict[str, list[str]]:
        """Blocked-service id -> its rules (e.g. '||youtube.com^')."""
        return {s["id"]: s.get("rules") or [] for s in self._get("blocked_services/all")["blocked_services"]}

    # --- query log ---------------------------------------------------------
    def querylog(self, since_ts: float, max_pages: int = 200, page: int = 1000):
        """Yield query-log entries newer than since_ts, newest first."""
        older_than = ""
        for _ in range(max_pages):
            params = {"limit": page}
            if older_than:
                params["older_than"] = older_than
            data = self._get("querylog", **params)
            rows = data.get("data") or []
            for row in rows:
                if parse_time(row["time"]) <= since_ts:
                    return
                yield row
            older_than = data.get("oldest") or ""
            if not rows or not older_than:
                return


def parse_time(s: str) -> float:
    # AdGuard returns RFC3339 with nanoseconds, e.g. 2026-12-06T14:55:01.123456789+01:00
    if "." in s:
        head, rest = s.split(".", 1)
        frac = "".join(ch for ch in rest if ch.isdigit())
        tz = rest[len(frac):]
        s = f"{head}.{frac[:6]}{tz}"
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def install(install_url: str, ip: str, user: str, password: str,
            transport: httpx.BaseTransport | None = None, web_port: int = 3080) -> bool:
    """Run the first-start wizard via its API. Returns False if AdGuard is already set up."""
    http = httpx.Client(base_url=install_url, timeout=15, transport=transport)
    try:
        r = http.get("/control/install/get_addresses")
    except httpx.HTTPError:
        return False
    if r.status_code != 200:
        return False
    r = http.post("/control/install/configure", json={
        # Not 3000: the wizard itself listens there, and AdGuard refuses a port that is in use.
        "web": {"ip": ip, "port": web_port},
        "dns": {"ip": ip, "port": 53},
        "username": user,
        "password": password,
    })
    r.raise_for_status()
    time.sleep(2)
    return True
