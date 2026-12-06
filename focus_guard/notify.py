"""Telegram notifications (same bot as the finance app). Silently skipped when not configured."""
from __future__ import annotations

import logging

import httpx

log = logging.getLogger("focus_guard")


def notify(cfg, text: str) -> None:
    if not (cfg.telegram_token and cfg.telegram_chat):
        return
    try:
        httpx.post(f"https://api.telegram.org/bot{cfg.telegram_token}/sendMessage",
                   json={"chat_id": cfg.telegram_chat, "text": text}, timeout=10)
    except httpx.HTTPError:
        log.warning("telegram failed: %s", text)
