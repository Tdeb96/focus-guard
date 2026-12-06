# focus-guard

Screen-time control for my own devices (MacBook Air + iPhone), enforced from the home server
over Tailscale. Nobody else in the house is affected: their DNS never touches this.

## How it works

```
MacBook / iPhone ──(Tailscale, DNS override)──> AdGuard Home on homeserverthijs (100.107.143.11:53)
                                                   ▲
                                 token service ────┘ flips per-device blocked services via AdGuard's API
                                   ▲        ▲
                     web page / Claude (MCP)   earn rules (Strava, git commits, ...)
```

- **Always blocked by default** on my devices (YouTube, Reddit, Instagram, ...).
- **Tokens:** 3 × 30 min per day. Spending one unblocks my device for 30 min, then it re-locks.
- **Earning tokens** by doing things I'm putting off.
- **Time overview** from AdGuard's query log, ActivityWatch on the Mac, and browser history (retroactive).

## Phases

| Phase | What | Status |
|---|---|---|
| 1 | AdGuard Home + Tailscale DNS + per-device blocklist | compose file ready, needs sudo + admin console |
| 2 | Token service (Python + SQLite) driving AdGuard's API, with a small web page | todo |
| 3 | Time dashboard: AdGuard log + ActivityWatch + Mac browser history (retroactive) | todo |
| 4 | MCP interface so Claude is the gatekeeper; earning via Strava etc. | todo |

## Phase 1 setup

1. **Start AdGuard Home** (needs sudo: Docker on this server is root-only):
   ```
   cd ~/projects/focus-guard/adguard && sudo docker compose up -d
   ```
2. **Run the setup wizard** at http://100.107.143.11:3000 from the Mac.
   Bind *both* the admin interface and DNS to **tailscale0 / 100.107.143.11**, not "All interfaces".
3. **iPhone onto the tailnet:** install Tailscale, sign in with the same account, and in its
   settings turn on **VPN On Demand** so it stays connected.
4. **Tailscale admin console → DNS:** add `100.107.143.11` as a global nameserver and turn on
   **Override local DNS**.
5. **Turn off iCloud Private Relay** on both devices (and "Limit IP Address Tracking"):
   it sends Safari's DNS around the filter. Also turn off "Secure DNS" in Chrome/Firefox on the Mac.
6. **In AdGuard Home → Settings → Client settings:** add the MacBook (`100.71.146.49`) and the
   iPhone (its Tailscale IP) as clients, with their own blocked services.

## Known limits

- Re-blocking isn't instant: open connections (a playing video) continue; new loads are blocked
  within a minute or two.
- Turning Tailscale off bypasses it. On iOS, VPN On Demand makes it reconnect automatically.
- iPhone app usage can't be exported from Screen Time; for the iPhone the overview is DNS-based only.
