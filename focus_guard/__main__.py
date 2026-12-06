"""CLI: python -m focus_guard <command>"""
from __future__ import annotations

import argparse
import json
import logging
import time

import httpx

from . import config, db, usage
from .adguard import AdGuard, install
from .core import Guard, Refused

log = logging.getLogger("focus_guard")


def make_guard() -> Guard:
    cfg = config.load()
    ag = AdGuard(cfg.adguard_url, cfg.adguard_user, cfg.adguard_password) if cfg.adguard_password else None
    return Guard(cfg, db.connect(cfg.db_path), ag)


def bootstrap(guard: Guard, wait: float = 0) -> str:
    """First start: run AdGuard's setup wizard via its API, then apply our settings. Safe to repeat."""
    cfg = guard.cfg
    deadline = time.time() + wait
    while True:
        port = httpx.URL(cfg.adguard_url).port or 80
        if install(cfg.adguard_install_url, cfg.adguard_dns_ip, cfg.adguard_user, cfg.adguard_password, web_port=port):
            log.info("AdGuard Home: setup wizard completed")
            time.sleep(3)
        try:
            guard.adguard.status()
            break
        except Exception as e:
            if time.time() >= deadline:
                return f"AdGuard Home not reachable at {cfg.adguard_url}: {e}"
            time.sleep(15)
    guard.adguard.configure_defaults()
    guard.configure_filtering()
    guard.sync(time.time())
    return "AdGuard Home configured and devices synced"


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # httpx logs full URLs at INFO, which would put the Telegram bot token in the journal.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    p = argparse.ArgumentParser(prog="focus_guard")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="web page, API, MCP and the enforcement loop")
    sub.add_parser("bootstrap", help="set up AdGuard Home and sync once")
    sub.add_parser("status")
    u = sub.add_parser("unlock"); u.add_argument("reason"); u.add_argument("--device", action="append")
    sub.add_parser("lock")
    r = sub.add_parser("report"); r.add_argument("--days", type=int, default=7)
    q = sub.add_parser("quest"); q.add_argument("quest_id"); q.add_argument("proof")
    g = sub.add_parser("grant"); g.add_argument("reason"); g.add_argument("--tokens", type=int, default=1)
    a = p.parse_args()

    guard = make_guard()
    now = time.time()
    try:
        if a.cmd == "serve":
            import uvicorn
            from .web import create_app
            boot = (lambda: log.info(bootstrap(guard, wait=24 * 3600))) if guard.adguard else None
            uvicorn.run(create_app(guard, bootstrap=boot), host=guard.cfg.host, port=guard.cfg.port, log_level="warning")
        elif a.cmd == "bootstrap":
            print(bootstrap(guard))
        elif a.cmd == "status":
            print(json.dumps({"balance": guard.balance(now),
                              "blocked": guard.desired_state(now),
                              "unlocked_until": {d: guard.local(r["end_ts"]).strftime("%H:%M")
                                                 for d, r in guard.active_sessions(now).items()}}, indent=2))
        elif a.cmd == "unlock":
            print(json.dumps(guard.unlock(now, a.reason, a.device, via="cli"), indent=2))
        elif a.cmd == "lock":
            print("locked:", guard.lock_now(now))
        elif a.cmd == "report":
            print(usage.summary_text(usage.report(guard, a.days)))
        elif a.cmd == "quest":
            print("granted:", guard.claim_quest(now, a.quest_id, a.proof))
        elif a.cmd == "grant":
            print("granted:", guard.grant_adhoc(now, a.tokens, a.reason))
    except Refused as e:
        raise SystemExit(f"Refused: {e}")


if __name__ == "__main__":
    main()
