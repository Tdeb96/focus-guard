import json
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import httpx
import pytest

from focus_guard import config, db, usage
from focus_guard.adguard import RULES_BEGIN, RULES_END, AdGuard, install, parse_time
from focus_guard.core import Guard, Refused

TZ = ZoneInfo("Europe/Oslo")
ROOT = Path(__file__).resolve().parent.parent


def ts(s: str) -> float:
    return datetime.fromisoformat(s).replace(tzinfo=TZ).timestamp()


class FakeAdGuard:
    """The slice of AdGuard Home's API that focus-guard uses."""

    def __init__(self):
        self.clients = {}
        self.user_rules = ["||ads.example^"]
        self.filters = {"https://f1": {"url": "https://f1", "name": "AdGuard DNS filter", "enabled": False}}
        self.querylog = []
        self.dns_config = {}
        self.installed = False
        self.calls = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        path, method = req.url.path, req.method
        body = json.loads(req.content) if req.content else None
        self.calls.append((method, path))
        if path == "/control/install/get_addresses":
            return httpx.Response(404 if self.installed else 200, json={})
        if path == "/control/install/configure":
            self.installed = True
            self.install_body = body
            return httpx.Response(200)
        if path == "/control/status":
            return httpx.Response(200, json={"running": True, "version": "v0.107.80"})
        if path == "/control/clients" and method == "GET":
            return httpx.Response(200, json={"clients": list(self.clients.values()), "auto_clients": []})
        if path == "/control/clients/add":
            self.clients[body["name"]] = body
            return httpx.Response(200)
        if path == "/control/clients/update":
            assert body["name"] in self.clients
            self.clients[body["data"]["name"]] = body["data"]
            return httpx.Response(200)
        if path == "/control/filtering/status":
            return httpx.Response(200, json={"enabled": True, "user_rules": self.user_rules,
                                             "filters": list(self.filters.values())})
        if path == "/control/filtering/add_url":
            self.filters[body["url"]] = {"url": body["url"], "name": body["name"], "enabled": True}
            return httpx.Response(200)
        if path == "/control/filtering/set_url":
            self.filters[body["url"]].update(body["data"])
            return httpx.Response(200)
        if path == "/control/filtering/set_rules":
            self.user_rules = body["rules"]
            return httpx.Response(200)
        if path == "/control/dns_config":
            self.dns_config.update(body)
            return httpx.Response(200)
        if path == "/control/querylog/config/update":
            assert method == "PUT"
            self.querylog_config = body
            return httpx.Response(200)
        if path == "/control/blocked_services/all":
            return httpx.Response(200, json={"blocked_services": [
                {"id": "youtube", "name": "YouTube", "rules": ["||youtube.com^", "||googlevideo.com^"]},
                {"id": "reddit", "name": "Reddit", "rules": ["||reddit.com^", "||redd.it^"]},
            ]})
        if path == "/control/querylog":
            limit = int(req.url.params.get("limit", 100))
            older = req.url.params.get("older_than")
            rows = sorted(self.querylog, key=lambda r: -parse_time(r["time"]))
            if older:
                rows = [r for r in rows if parse_time(r["time"]) < parse_time(older)]
            page = rows[:limit]
            return httpx.Response(200, json={"data": page, "oldest": page[-1]["time"] if page else ""})
        return httpx.Response(404)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("FOCUS_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("ADGUARD_PASSWORD", "pw")
    monkeypatch.setenv("UPLOAD_KEY", "k")
    monkeypatch.setenv("MCP_SECRET", "s3cret")
    for v in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
        monkeypatch.setenv(v, "")
    cfg = config.load(env=tmp_path / "none.env")
    cfg.devices = {"macbook": "100.71.146.49", "iphone": "100.80.0.2"}
    cfg.git_enabled = False
    fake = FakeAdGuard()
    ag = AdGuard("http://ag", "admin", "pw", transport=httpx.MockTransport(fake.handler))
    usage._service_cache.clear()
    return Guard(cfg, db.connect(cfg.db_path), ag), fake


NOON = ts("2026-12-07T12:00")


def test_blocked_by_default_and_unlock_flow(env):
    g, fake = env
    g.sync(NOON)
    assert fake.clients["focus-macbook"]["blocked_services"] == g.cfg.services
    assert fake.clients["focus-macbook"]["ids"] == ["100.71.146.49"]
    # custom domains are scoped to my devices, and other user rules survive
    assert fake.user_rules[0] == "||ads.example^"
    assert "||nu.nl^$client='focus-macbook'" in fake.user_rules
    assert fake.user_rules.index(RULES_BEGIN) < fake.user_rules.index(RULES_END)

    res = g.unlock(NOON, "watch one video, then taxes", via="test", sites=g.sites)
    assert res["until"] == "12:30" and res["pool"] == "free"
    assert fake.clients["focus-macbook"]["blocked_services"] == []
    assert fake.clients["focus-iphone"]["blocked_services"] == []
    assert not any("nu.nl" in r for r in fake.user_rules)
    # Private Relay stays blocked while unlocked
    assert "||mask.icloud.com^$client='focus-macbook',dnsrewrite=NXDOMAIN" in fake.user_rules
    assert g.balance(NOON)["free"] == 2

    g.tick(NOON + 31 * 60)
    assert fake.clients["focus-macbook"]["blocked_services"] == g.cfg.services
    assert "||nu.nl^$client='focus-iphone'" in fake.user_rules


def test_one_device_and_extension(env):
    g, fake = env
    g.unlock(NOON, "youtube on phone", ["iphone"], sites=g.sites)
    assert fake.clients["focus-iphone"]["blocked_services"] == []
    assert fake.clients["focus-macbook"]["blocked_services"] == g.cfg.services
    res = g.unlock(NOON + 600, "another one", ["iphone"], sites=g.sites)
    assert res["until"] == "13:00"  # extends the running session
    assert g.balance(NOON)["free"] == 1


def test_tokens_run_out_and_reset_next_day(env):
    g, _ = env
    for i in range(3):
        g.unlock(NOON + i * 3600, "reason here", sites=g.sites)
    with pytest.raises(Refused, match="No tokens"):
        g.unlock(NOON + 4 * 3600, "reason here", sites=g.sites)
    assert g.balance(NOON + 24 * 3600)["free"] == 3


def test_quiet_hours(env):
    g, _ = env
    with pytest.raises(Refused, match="Quiet hours"):
        g.unlock(ts("2026-12-07T23:45"), "late scrolling", sites=g.sites)
    # a session started just before quiet hours is cut off when they begin
    res = g.unlock(ts("2026-12-07T23:15"), "one episode", sites=g.sites)
    assert res["until"] == "23:30"


def test_earning(env):
    g, _ = env
    assert g.claim_quest(NOON, "workout", "5 km run on Strava") == 1
    with pytest.raises(Refused, match="already claimed"):
        g.claim_quest(NOON, "workout", "again")
    assert g.claim_quest(NOON + 86400, "workout", "gym") == 1
    assert g.balance(NOON)["earned"] == 2
    # free tokens are spent before earned ones
    for i in range(4):
        g.unlock(NOON + i * 3600, "reason here", sites=g.sites)
    assert g.balance(NOON)["earned"] == 1
    # ad-hoc grants are capped per day
    g.grant_adhoc(NOON, 2, "filed the tax return")
    g.grant_adhoc(NOON, 5, "booked dentist")
    with pytest.raises(Refused, match="maximum"):
        g.grant_adhoc(NOON, 1, "more")
    # the bank is capped
    assert g.balance(NOON)["earned"] == 4
    g.claim_quest(NOON, "admin", "paid bills")
    g.claim_quest(NOON, "read", "30 min")
    with pytest.raises(Refused, match="bank is full"):
        g.claim_quest(NOON, "chores", "cleaned")


def test_free_window(env):
    from focus_guard.config import Window, _hm
    g, fake = env
    g.cfg.free_windows = [Window([6], _hm("19:00"), _hm("21:00"))]  # Sundays
    assert g.desired_state(ts("2026-12-06T20:00")) == {"macbook": False, "iphone": False}
    assert g.desired_state(ts("2026-12-06T21:00")) == {"macbook": True, "iphone": True}


def test_dns_usage_and_browser_report(env):
    g, fake = env
    def q(t, client, name, reason="NotFilteredNotFound"):
        fake.querylog.append({"time": t, "client": client, "question": {"name": name}, "reason": reason})
    q("2026-12-07T10:00:05.123456789+01:00", "100.71.146.49", "www.youtube.com")
    q("2026-12-07T10:00:40+01:00", "100.71.146.49", "rr1.googlevideo.com")
    q("2026-12-07T10:01:10+01:00", "100.71.146.49", "i.ytimg.com")          # not in the service list
    q("2026-12-07T10:02:00+01:00", "100.80.0.2", "old.reddit.com", "FilteredBlockedService")
    q("2026-12-07T10:03:00+01:00", "100.99.9.9", "youtube.com")            # someone else: ignored
    fake.querylog.append({"time": "2026-12-07T10:04:00+01:00", "client": "100.71.146.49",
                          "question": {"name": "nu.nl"}, "reason": "FilteredBlackList",
                          "rules": [{"text": "||nu.nl^$client='focus-macbook'", "filter_list_id": 0}]})
    # an app's tracker blocked by an ad list: still counts as using the app
    fake.querylog.append({"time": "2026-12-07T10:04:30+01:00", "client": "100.80.0.2",
                          "question": {"name": "app-analytics.reddit.com"}, "reason": "FilteredBlackList",
                          "rules": [{"text": "||app-analytics.reddit.com^", "filter_list_id": 1}]})
    assert usage.ingest_dns(g) == 4
    fake.querylog.append({"time": "2026-12-07T10:05:00+01:00", "client": "100.71.146.49",
                          "question": {"name": "youtube.com"}, "reason": ""})
    assert usage.ingest_dns(g) == 1  # only the new entry

    usage.ingest_browser(g, "macbook", "safari", [
        {"ts": ts("2026-12-07T09:00"), "domain": "youtube.com"},
        {"ts": ts("2026-12-07T09:03"), "domain": "github.com"},
        {"ts": ts("2026-12-07T09:30"), "domain": "youtube.com"},
    ])
    rep = usage.report(g, days=2, now=NOON)["2026-12-07"]
    assert rep["dns_minutes"]["macbook"] == {"youtube": 2}
    assert rep["dns_minutes"]["iphone"] == {"reddit": 1}
    assert rep["blocked_attempts"] == {"reddit": 1, "nu.nl": 1}
    assert rep["browser_minutes"] == {"youtube": 4, "github.com": 5}
    assert "youtube ~2m" in usage.summary_text({"2026-12-07": rep})


def test_install_and_defaults(env):
    g, fake = env
    t = httpx.MockTransport(fake.handler)
    assert install("http://ag", "100.107.143.11", "admin", "pw", transport=t) is True
    assert fake.install_body["dns"] == {"ip": "100.107.143.11", "port": 53}
    assert install("http://ag", "100.107.143.11", "admin", "pw", transport=t) is False
    g.adguard.configure_defaults()
    assert fake.dns_config["cache_ttl_max"] == 60
    assert fake.querylog_config["interval"] == 90 * 86400 * 1000


def test_web_and_mcp(env):
    from fastapi.testclient import TestClient
    from focus_guard.web import create_app
    g, fake = env
    app = create_app(g, run_background=False)
    with TestClient(app) as c:
        assert "Focus Guard" in c.get("/").text
        assert c.get("/api/status").json()["balance"]["free"] == 3
        assert c.post("/api/unlock", json={"reason": "x"}).status_code == 409
        # funnel requests only reach MCP behind the secret
        assert c.get("/api/status", headers={"Tailscale-Funnel-Request": "?1"}).status_code == 404
        assert c.get("/s/wrong/mcp", headers={"Tailscale-Funnel-Request": "?1"}).status_code == 404
        assert c.get("/s/s3cret/api/status").status_code == 404
        r = c.post("/api/browser-history", json={"device": "macbook", "browser": "safari",
                                                 "visits": [{"ts": 1, "domain": "a.com"}]})
        assert r.status_code == 401
        r = c.post("/api/browser-history", headers={"x-upload-key": "k"},
                   json={"device": "macbook", "browser": "safari", "visits": [{"ts": 1, "domain": "a.com"}]})
        assert r.json() == {"inserted": 1}
        assert c.get("/mac/install.sh").status_code == 200
        assert c.get("/mac/..%2F.env").status_code == 404

        hdr = {"accept": "application/json, text/event-stream", "content-type": "application/json",
               "Tailscale-Funnel-Request": "?1"}
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
        r = c.post("/s/s3cret/mcp", json=init, headers=hdr)
        assert r.status_code == 200, r.text
        assert "gatekeeper" in r.json()["result"]["instructions"]
        r = c.post("/s/s3cret/mcp", headers=hdr, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in r.json()["result"]["tools"]}
        assert {"status", "unlock", "claim_quest", "grant_tokens", "usage_report", "lock_now"} <= names
        r = c.post("/mcp", headers={k: v for k, v in hdr.items() if k != "Tailscale-Funnel-Request"},
                   json={"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                         "params": {"name": "unlock", "arguments": {"reason": "one video before dinner", "sites": ["youtube"]}}})
        assert r.status_code == 200, r.text
        assert "youtube" not in fake.clients["focus-macbook"]["blocked_services"]
        assert "reddit" in fake.clients["focus-macbook"]["blocked_services"]     # only the chosen site opened
        assert 'name="site" value="youtube"' in c.get("/").text                 # the page asks which sites


def test_adblock_and_exempt(env):
    g, fake = env
    g.cfg.adblock_lists = [{"name": "AdGuard DNS filter", "url": "https://f1"}, {"name": "HaGeZi", "url": "https://h"}]
    g.cfg.exempt = {"homeserver": "100.107.143.11"}
    g.cfg.adblock_allow = ["fine.example"]
    g.configure_filtering()
    assert all(f["enabled"] for f in fake.filters.values()) and len(fake.filters) == 2
    assert fake.clients["homeserver"]["filtering_enabled"] is False
    calls = len(fake.calls)
    g.configure_filtering()  # nothing changes the second time
    assert not [c for c in fake.calls[calls:] if c[0] == "POST"]
    g.sync(NOON)
    assert "@@||fine.example^" in fake.user_rules


def test_addon_device_blocks_in_the_browser_not_adguard(env):
    g, fake = env
    g.cfg.devices["worklaptop"] = "addon"
    g.cfg.addon_keys = {"worklaptop": "k" * 32}
    g.sync(NOON)
    assert "focus-worklaptop" not in fake.clients                      # never pushed to AdGuard
    assert not any("worklaptop" in r for r in fake.user_rules)
    st = g.addon_state("worklaptop", NOON)
    assert st["open_until"] is None and "nu.nl" in st["domains"]        # locked; the extra domains are in the list
    assert set(st) == {"device", "now", "open_until", "quiet_hours", "tokens", "token_minutes", "domains"}   # nothing else leaves
    g.unlock(NOON, "lunch break video", devices=["worklaptop"], via="test", sites=g.sites)
    assert g.addon_state("worklaptop", NOON + 60)["open_until"] == int(NOON + 30 * 60)
    assert g.addon_state("worklaptop", NOON + 31 * 60)["open_until"] is None


def test_addon_state_endpoint_needs_the_key(env):
    from fastapi.testclient import TestClient
    from focus_guard.web import create_app
    g, _ = env
    g.cfg.devices["worklaptop"] = "addon"
    g.cfg.addon_keys = {"worklaptop": "a" * 32}
    c = TestClient(create_app(g, run_background=False))
    assert c.get("/a/" + "b" * 32 + "/state").status_code == 404
    assert c.get("/a/" + "a" * 32 + "/state", headers={"Tailscale-Funnel-Request": "?1"}).json()["device"] == "worklaptop"
    assert c.get("/api/status", headers={"Tailscale-Funnel-Request": "?1"}).status_code == 404   # the rest stays off the internet



def test_unlock_opens_only_the_chosen_sites(env):
    g, fake = env
    with pytest.raises(Refused):
        g.unlock(NOON, "something", ["macbook"])                     # no sites picked: refused
    with pytest.raises(Refused):
        g.unlock(NOON, "something", ["macbook"], sites=["myspace"])  # not on the block list
    g.unlock(NOON, "one tutorial video", ["macbook"], sites=["youtube"])
    blocked = fake.clients["focus-macbook"]["blocked_services"]
    assert "youtube" not in blocked and "reddit" in blocked             # only YouTube opened
    assert "||nu.nl^$client='focus-macbook'" in fake.user_rules       # extra domains stay blocked
    assert fake.clients["focus-iphone"]["blocked_services"] == g.cfg.services   # other device untouched
    assert g.open_sites(NOON + 60)["macbook"] == ["youtube"]
    g.unlock(NOON + 300, "check the news", ["macbook"], sites=["nu.nl"])  # extending adds the site now
    assert set(g.open_sites(NOON + 360)["macbook"]) == {"youtube", "nu.nl"}
    assert not any("nu.nl" in r and "macbook" in r for r in fake.user_rules)
    assert g.desired_state(NOON + 360)["macbook"] is True              # still partly blocked
