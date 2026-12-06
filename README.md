# focus-guard

Screen-time control for my own devices (MacBook Air + iPhone), enforced from the home server
over Tailscale. Nobody else in the house is affected: their DNS never touches this.

- **Blocked by default** on my devices: the services and domains in `config.toml`.
- **Tokens:** 3 a day, 30 minutes each. Spending one unblocks (all or one device), then it re-locks.
  Unlocking while unlocked extends. No unlocking during quiet hours (23:30–06:00).
- **Earning tokens:** quests (workout, deep work, admin, chores, reading), checked by Claude;
  ad-hoc grants for other postponed tasks (max 3/day); 1 token on a day with a git commit.
  Earned tokens carry over, up to 6.
- **Unlock by talking to Claude:** Claude Code on this server has the `focus-guard` MCP tools and
  instructions to act as the gatekeeper. From the phone: Claude app → Code → the home server session.
- **Time overview:** DNS activity per device per service, blocked attempts, and the Mac's browser
  history going back up to a year. Web page at http://100.107.143.11:8787 (tailnet only).
- **Ad and tracker blocking** on my devices, always on: AdGuard DNS filter + HaGeZi Multi NORMAL.
  Fix a false positive with `[adblock] allow` in `config.toml`. The server itself is exempt.
- **Telegram:** unlocked / 5 minutes left / locked again / token earned (same bot as the finance app).

```
MacBook / iPhone ──(Tailscale, DNS override)──> AdGuard Home (Docker, 100.107.143.11:53)
                                                   ▲ per-device clients + $client rules
                     focus-guard service ──────────┘   (user service, 100.107.143.11:8787)
                       ▲ web page / API     ▲ MCP (/mcp)          ▲ browser history
                       Mac + iPhone         Claude Code           Mac launchd job
```

## Running

The service runs as a user unit: `systemctl --user status focus-guard`.
On start it waits for AdGuard Home; on AdGuard's first start it completes the setup wizard through
the API (credentials in `.env`), sets short DNS TTLs and 90 days of query log, then keeps the
per-device clients in sync every 20 seconds.

CLI (`uv run python -m focus_guard …`): `status`, `unlock "<reason>" [--device iphone]`, `lock`,
`report --days 7`, `quest <id> "<proof>"`, `grant "<reason>"`, `bootstrap`, `serve`.

Tests: `uv run pytest` (against an in-memory fake of AdGuard's API).

## Setup steps that need me

1. **Start AdGuard Home** (Docker is root-only here):
   `cd ~/projects/focus-guard/adguard && sudo docker compose up -d`
   The service configures it within ~15 s; nothing to click.
2. **Tailscale admin console → DNS:** add nameserver `100.107.143.11`, turn on **Override local DNS**.
3. **iPhone:** install Tailscale, sign in, turn on **VPN On Demand**. Then set its Tailscale IP
   under `[devices.iphone]` in `config.toml` and restart the service.
4. **Mac:** turn off "Secure DNS" in Chrome/Firefox. iCloud Private Relay needs no action: the
   server answers `mask.icloud.com` with NXDOMAIN for my devices, which makes them turn it off.
5. **Mac browser history:** `curl -s http://100.107.143.11:8787/mac/install.sh | bash -s -- <UPLOAD_KEY>`
   (`UPLOAD_KEY` is in `.env`). For Safari, give `/usr/bin/python3` Full Disk Access.

Optional:
- **Claude app without Claude Code** (claude.ai custom connector): needs the MCP endpoint on the
  internet: `tailscale funnel --bg --https=8443 http://100.107.143.11:8787` (port 8443, **not** 443,
  which would make the finance app public). Connector URL:
  `https://homeserverthijs.tailee828e.ts.net:8443/s/<MCP_SECRET>/mcp`. Funnel requests can only
  reach MCP, and only behind the secret path.
- **Strava** connector authorized, so Claude can verify the workout quest.

## Known limits

- Re-blocking isn't instant: open connections (a playing video) continue; new loads are blocked
  within a minute or two.
- Turning Tailscale off bypasses it. On iOS, VPN On Demand makes it reconnect automatically.
- DNS minutes are an estimate (apps also make background lookups). Browser time counts each visit
  until the next one, up to 5 minutes (Chrome records actual durations).
- iPhone Screen Time can't be exported, so the iPhone overview is DNS-only.
