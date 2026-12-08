"""Load config.toml and .env."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import time
from pathlib import Path
from zoneinfo import ZoneInfo

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


def _hm(s: str) -> time:
    h, m = s.split(":")
    return time(int(h), int(m))


@dataclass
class Window:
    days: list[int]  # 0 = Monday
    start: time
    end: time


@dataclass
class Quest:
    id: str
    name: str
    tokens: int
    proof: str
    repeatable: str = "daily"  # "daily" | "always" | "once"


@dataclass
class Config:
    tz: ZoneInfo
    host: str
    port: int
    web_unlock: bool
    adguard_url: str
    adguard_install_url: str
    adguard_dns_ip: str
    adguard_user: str
    adguard_password: str
    daily_tokens: int
    token_minutes: int
    bank_cap: int
    adhoc_daily_cap: int
    quiet_start: time | None
    quiet_end: time | None
    devices: dict[str, str]  # name -> Tailscale IP ("" = not set up yet)
    services: list[str]
    domains: list[str]
    always_nxdomain: list[str]
    adblock_lists: list[dict]
    adblock_allow: list[str]
    exempt: dict[str, str]
    track_extra: dict[str, str]
    free_windows: list[Window]
    git_enabled: bool
    git_tokens: int
    git_repos: list[str]
    quests: dict[str, Quest]
    db_path: Path
    mcp_secret: str
    telegram_token: str
    telegram_chat: str
    upload_key: str
    addon_keys: dict[str, str] = field(default_factory=dict)   # add-on device -> its secret key (.env ADDON_KEY_<NAME>)
    raw: dict = field(default_factory=dict)

    def device_by_ip(self, ip: str) -> str | None:
        for name, dip in self.devices.items():
            if dip and dip != "addon" and dip == ip:
                return name
        return None

    @property
    def active_devices(self) -> dict[str, str]:
        return {n: ip for n, ip in self.devices.items() if ip}


def load(path: Path | None = None, env: Path | None = None) -> Config:
    load_dotenv(env or ROOT / ".env")
    raw = tomllib.loads((path or ROOT / "config.toml").read_text())
    srv, ag, tok, blk = raw["server"], raw["adguard"], raw["tokens"], raw.get("block", {})
    quiet = raw.get("quiet_hours") or {}
    git = raw.get("earn", {}).get("git", {})
    return Config(
        tz=ZoneInfo(raw.get("timezone", "Europe/Oslo")),
        host=srv["host"],
        port=int(srv["port"]),
        web_unlock=bool(srv.get("web_unlock", True)),
        adguard_url=ag["url"].rstrip("/"),
        adguard_install_url=ag.get("install_url", "http://127.0.0.1:3000").rstrip("/"),
        adguard_dns_ip=ag.get("dns_ip", srv["host"]),
        adguard_user=os.getenv("ADGUARD_USER", "admin"),
        adguard_password=os.getenv("ADGUARD_PASSWORD", ""),
        daily_tokens=int(tok["daily"]),
        token_minutes=int(tok["minutes"]),
        bank_cap=int(tok.get("bank_cap", 6)),
        adhoc_daily_cap=int(tok.get("adhoc_daily_cap", 3)),
        quiet_start=_hm(quiet["start"]) if quiet.get("start") else None,
        quiet_end=_hm(quiet["end"]) if quiet.get("end") else None,
        # a device with `addon = true` is a browser with the Focus Guard add-on (no IP: it blocks locally)
        devices={n: ("addon" if d.get("addon") else d.get("ip", "")) for n, d in raw.get("devices", {}).items()},
        addon_keys={n: os.getenv(f"ADDON_KEY_{n.upper()}", "") for n, d in raw.get("devices", {}).items() if d.get("addon")},
        services=list(blk.get("services", [])),
        domains=list(blk.get("domains", [])),
        always_nxdomain=list(blk.get("always_nxdomain", [])),
        adblock_lists=list(raw.get("adblock", {}).get("lists", [])),
        adblock_allow=list(raw.get("adblock", {}).get("allow", [])),
        exempt=dict(raw.get("adblock", {}).get("exempt", {})),
        track_extra=dict(raw.get("track", {}).get("extra", {})),
        free_windows=[
            Window([DAYS.index(d) for d in w["days"]], _hm(w["start"]), _hm(w["end"]))
            for w in raw.get("free_windows", [])
        ],
        git_enabled=bool(git.get("enabled", False)),
        git_tokens=int(git.get("tokens", 1)),
        git_repos=list(git.get("repos", [])),
        quests={q["id"]: Quest(**q) for q in raw.get("quests", [])},
        db_path=Path(os.getenv("FOCUS_DB", ROOT / "data" / "focus.db")),
        mcp_secret=os.getenv("MCP_SECRET", ""),
        telegram_token=os.getenv("TELEGRAM_BOT_TOKEN", ""),
        telegram_chat=os.getenv("TELEGRAM_CHAT_ID", ""),
        upload_key=os.getenv("UPLOAD_KEY", ""),
        raw=raw,
    )
