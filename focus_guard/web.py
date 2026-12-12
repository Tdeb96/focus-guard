"""Web page + JSON API + MCP endpoint, plus the background enforcement loop."""
from __future__ import annotations

import contextlib
import html
import logging
import threading
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel

from . import usage
from .config import ROOT
from .core import Guard, Refused, run_loop
from .mcp_server import build as build_mcp

log = logging.getLogger("focus_guard")


class UnlockBody(BaseModel):
    reason: str
    devices: list[str] | None = None
    sites: list[str] = []          # which sites to open; required (an unlock never opens everything by default)


class BrowserUpload(BaseModel):
    device: str
    browser: str
    visits: list[dict]


def create_app(guard: Guard, run_background: bool = True, bootstrap=None) -> FastAPI:
    cfg = guard.cfg
    public = cfg.raw.get("server", {}).get("public_host", "")
    hosts = [f"{cfg.host}:*", "127.0.0.1:*", "localhost:*", "testserver"]
    if public:
        hosts += [public, f"{public}:*"]
    mcp = build_mcp(guard, hosts)
    mcp_app = mcp.streamable_http_app()
    stop = threading.Event()

    @contextlib.asynccontextmanager
    async def lifespan(app):
        if run_background:
            if bootstrap:
                threading.Thread(target=bootstrap, daemon=True).start()
            t = threading.Thread(target=run_loop, args=(guard,), kwargs={"stop": stop}, daemon=True)
            t.start()
        async with mcp.session_manager.run():
            yield
        stop.set()

    app = FastAPI(title="focus-guard", lifespan=lifespan, docs_url=None, redoc_url=None)

    @app.middleware("http")
    async def funnel_gate(request: Request, call_next):
        """Requests from the internet (Tailscale Funnel) may only reach MCP, behind the secret path."""
        prefix = f"/s/{cfg.mcp_secret}" if cfg.mcp_secret else None
        path = request.scope["path"]
        from_funnel = "tailscale-funnel-request" in request.headers
        if prefix and path.startswith(prefix + "/"):
            request.scope["path"] = path[len(prefix):]
            if not request.scope["path"].startswith("/mcp"):
                return JSONResponse({"detail": "not found"}, 404)
        elif path.startswith("/a/") and path.endswith("/state") and request.method == "GET":
            pass   # the add-on's state, behind its secret key (checked in the route)
        elif from_funnel:
            return JSONResponse({"detail": "not found"}, 404)
        return await call_next(request)

    @app.get("/a/{key}/state")
    def addon_state(key: str):
        """For the Firefox add-on: read-only, one device, only with its secret key."""
        import hmac
        device = next((d for d, k in cfg.addon_keys.items() if k and len(k) >= 24 and hmac.compare_digest(k, key)), None)
        if not device:
            return JSONResponse({"detail": "not found"}, 404)
        from . import db as _db
        _db.kv_set(guard.con, f"addon_seen:{device}", str(int(time.time())))   # when it last checked in — nothing else
        return JSONResponse(guard.addon_state(device, time.time()), headers={"Cache-Control": "no-store", "Access-Control-Allow-Origin": "*"})

    @app.get("/api/status")
    def api_status():
        now = time.time()
        return {
            "balance": guard.balance(now),
            "unlocked_until": {d: r["end_ts"] for d, r in guard.active_sessions(now).items()},
            "blocked": guard.desired_state(now),
            "open_sites": guard.open_sites(now),
            "sites": guard.sites,
            "quiet_hours": guard.in_quiet_hours(now),
            "addon_seen": {d: int(guard.con.execute("SELECT v FROM kv WHERE k=?", (f"addon_seen:{d}",)).fetchone()[0])
                           for d in cfg.addon_keys
                           if guard.con.execute("SELECT 1 FROM kv WHERE k=?", (f"addon_seen:{d}",)).fetchone()},
        }

    @app.post("/api/unlock")
    def api_unlock(body: UnlockBody):
        if not cfg.web_unlock:
            raise HTTPException(403, "Unlocking from the web is off. Ask Claude.")
        try:
            return guard.unlock(time.time(), body.reason, body.devices, via="web", sites=body.sites)
        except Refused as e:
            raise HTTPException(409, str(e))

    @app.post("/api/lock")
    def api_lock():
        return {"locked": guard.lock_now(time.time())}

    @app.get("/api/report")
    def api_report(days: int = 7):
        return usage.report(guard, days=max(1, min(days, 365)))

    @app.post("/api/browser-history")
    def api_browser(body: BrowserUpload, request: Request):
        if not cfg.upload_key or request.headers.get("x-upload-key") != cfg.upload_key:
            raise HTTPException(401, "bad upload key")
        if body.device not in cfg.devices:
            raise HTTPException(400, f"unknown device {body.device}")
        return {"inserted": usage.ingest_browser(guard, body.device, body.browser, body.visits)}

    @app.get("/mac/{name}")
    def mac_file(name: str):
        if name not in ("install.sh", "upload_history.py", "nl.focusguard.upload.plist"):
            raise HTTPException(404)
        return FileResponse(ROOT / "mac" / name, media_type="text/plain")

    @app.get("/", response_class=HTMLResponse)
    def page():
        return render_page(guard, time.time())

    app.router.routes.extend(mcp_app.routes)
    return app


MISSION_CONTROL = "https://homeserverthijs.tailee828e.ts.net/"
DEVICE_NAMES = {"macbook": "MacBook", "iphone": "iPhone"}
LOCK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>'
UNLOCK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>'
e = html.escape


def _pretty(name: str) -> str:
    return " ".join(w.capitalize() for w in str(name).replace("_", " ").split())


def _bar_rows(items: dict, unit: str = " min", limit: int = 8, tone: str = "") -> str:
    items = list(items.items())[:limit]
    if not items:
        return '<p class="muted">Nothing yet.</p>'
    top = max(v for _, v in items) or 1
    return "".join(
        f'<div class="row"><span class="lbl">{e(str(k))}</span>'
        f'<span class="bar {tone}"><i style="width:{max(3, 100 * v / top):.0f}%"></i></span><span class="val">{v}{unit}</span></div>'
        for k, v in items)


def render_page(guard: Guard, now: float) -> str:
    cfg = guard.cfg
    bal = guard.balance(now)
    active = guard.active_sessions(now)
    rep = usage.report(guard, days=14, now=now)
    today = rep[guard.day(now)]
    dev_today = {}
    for dev, svcs in today["dns_minutes"].items():
        for s, m in svcs.items():
            dev_today[f"{_pretty(s)} · {DEVICE_NAMES.get(dev, dev)}"] = m
    dev_today = dict(sorted(dev_today.items(), key=lambda x: -x[1]))
    attempts = {_pretty(k): v for k, v in sorted(today["blocked_attempts"].items(), key=lambda x: -x[1])}
    screen_today = sum(dev_today.values())

    # 14-day pill bars
    totals = {day: sum(sum(s.values()) for s in d["dns_minutes"].values()) for day, d in rep.items()}
    top = max(totals.values()) or 1
    days_html = ""
    for day, tot in totals.items():
        label = guard.local(time.mktime(time.strptime(day, "%Y-%m-%d")) + 43200).strftime("%a")
        num = day[-2:].lstrip("0")
        cls = " today" if day == guard.day(now) else ""
        days_html += (f'<div class="pillcol{cls}" title="{day}: about {tot} min"><div class="track"><div class="fill" '
                      f'style="height:{max(4, 100 * tot / top):.0f}%"><span>{tot}</span></div></div>'
                      f'<div class="dl">{label}<b>{num}</b></div></div>')

    quiet = guard.in_quiet_hours(now)
    if active:
        state, state_cls = "Unlocked", "open"
        sub = " · ".join(f"{DEVICE_NAMES.get(d, d)} until {guard.local(r['end_ts']):%H:%M} "
                         f"({max(0, round((r['end_ts'] - now) / 60))} min left)" for d, r in active.items())
    elif guard.free_window(now):
        state, state_cls, sub = "Open", "open", "Free window: everything is open without tokens"
    else:
        state, state_cls = "Locked", "locked"
        sub = f"Quiet hours until {cfg.quiet_end:%H:%M}" if quiet else "Distracting sites are blocked"

    tokens = ('<span class="tok free"></span>' * bal["free"] + '<span class="tok earned"></span>' * bal["earned"]
              + '<span class="tok"></span>' * max(0, cfg.daily_tokens - bal["free"]))
    if not cfg.web_unlock:
        why_not = "Unlocking from the web is off. Ask Claude."
    elif quiet:
        why_not = f"Quiet hours ({cfg.quiet_start:%H:%M}–{cfg.quiet_end:%H:%M}): no unlocking now."
    elif bal["total"] <= 0:
        why_not = "No tokens left. Earn one with a quest (ask Claude)."
    else:
        why_not = ""
    devices = "".join(f'<label class="dev"><input type="checkbox" name="dev" value="{e(d)}" checked>{e(DEVICE_NAMES.get(d, d))}</label>'
                      for d in cfg.active_devices)
    lock_btn = f'<button class="btn danger" id="lock" type="button">{LOCK}Lock now</button>' if active else ""
    already = set().union(*[set(guard._session_sites(r)) for r in active.values()]) if active else set()
    site_boxes = "".join(f'<label class="site{" on" if x in already else ""}"><input type="checkbox" name="site" value="{e(x)}">{e(_pretty(x))}</label>'
                         for x in guard.sites)
    if why_not:
        actions = f'<div class="actions">{lock_btn}</div><p class="note">{e(why_not)}</p>'
    else:
        actions = f"""<form id="u" class="unlock">
  <input name="reason" required minlength="10" maxlength="300" autocomplete="off"
    placeholder="What will you use {cfg.token_minutes} minutes for, and what are you putting off?">
  <div class="sites-h">Which sites? <span class="muted">Only these open; the rest stays blocked.</span></div>
  <div class="sites">{site_boxes}</div>
  <div class="devs">{devices}</div>
  <div class="actions"><button class="btn primary" type="submit">{UNLOCK}{'Extend' if active else 'Unlock'} · spend 1 token</button>{lock_btn}</div>
  <p class="note" id="msg"></p></form>"""

    chips = lambda xs, cls="": "".join(f'<span class="chip {cls}">{e(x)}</span>' for x in xs) or '<span class="muted">none</span>'  # noqa: E731
    quests = "".join(
        f'<div class="quest"><div><b>{e(q.name)}</b><span class="muted">{e(q.proof)}</span></div>'
        f'<span class="badge">+{q.tokens}</span></div>' for q in cfg.quests.values())
    windows = "".join(f'<span class="chip">{e(", ".join(["Mon","Tue","Wed","Thu","Fri","Sat","Sun"][d] for d in w.days))} '
                      f'{w.start:%H:%M}–{w.end:%H:%M}</span>' for w in cfg.free_windows)

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#05080f"><meta name="color-scheme" content="dark">
<title>Focus Guard</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>{PAGE_CSS}</style></head><body>
<div class="aurora" id="aurora" aria-hidden="true"><div class="blob a"></div><div class="blob b"></div><div class="blob c"></div>
<div class="blob d"></div><div class="blob e"></div><div class="ribbon r1"></div><div class="ribbon r2"></div><div class="glow" id="glow"></div></div>
<div class="grain" aria-hidden="true"></div>
<main class="window">
  <div class="top"><h1>Focus Guard</h1><a class="back" href="{MISSION_CONTROL}">← Mission Control</a></div>

  <section class="card hero">
    <div class="state">
      <span class="lock-ico {state_cls}">{UNLOCK if active else LOCK}</span>
      <div><div class="big {state_cls}">{e(state)}</div><div class="sub">{e(sub)}</div></div>
    </div>
    <div class="tokens">{tokens}<span class="t">{bal['total']} token{'s' if bal['total'] != 1 else ''} left · {bal['free']} of {cfg.daily_tokens} daily, {bal['earned']} earned (bank max {cfg.bank_cap}) · {cfg.token_minutes} min each</span></div>
    {actions}
  </section>

  <div class="grid">
    <section class="card">
      <div class="head"><h3>Today</h3><span class="aside">{screen_today} min on tracked sites · unlocked {today['unlocked_minutes']} min</span></div>
      {_bar_rows(dev_today)}
      <h4>Mac browser</h4>{_bar_rows(today['browser_minutes'])}
    </section>
    <section class="card">
      <div class="head"><h3>Blocked attempts today</h3><span class="aside">{sum(attempts.values())} tries</span></div>
      {_bar_rows(attempts, unit="", tone="red")}
    </section>
  </div>

  <section class="card">
    <div class="head"><h3>Last 14 days</h3><span class="aside">minutes on distracting sites</span></div>
    <div class="pills">{days_html}</div>
  </section>

  <div class="grid">
    <section class="card">
      <div class="head"><h3>Blocked</h3><span class="aside">{len(cfg.services) + len(cfg.domains)} sites · unless unlocked</span></div>
      <h4>Services</h4><div class="chips">{chips([_pretty(x) for x in cfg.services])}</div>
      <h4>Domains</h4><div class="chips">{chips(cfg.domains)}</div>
      <h4>Always blocked</h4><div class="chips">{chips(cfg.always_nxdomain, 'dim')}</div>
      <p class="muted">Keeps iCloud Private Relay off, so Safari can't route around the filter.</p>
    </section>
    <section class="card">
      <div class="head"><h3>Rules</h3></div>
      <div class="kv"><span>Quiet hours</span><b>{f"{cfg.quiet_start:%H:%M}–{cfg.quiet_end:%H:%M}" if cfg.quiet_start else "none"}</b></div>
      <div class="kv"><span>Daily tokens</span><b>{cfg.daily_tokens} × {cfg.token_minutes} min</b></div>
      <div class="kv"><span>Bank</span><b>up to {cfg.bank_cap} earned</b></div>
      <div class="kv"><span>Devices</span><b>{e(", ".join(DEVICE_NAMES.get(d, d) for d in cfg.active_devices))}</b></div>
      <div class="kv"><span>Commit token</span><b>{"+%d on days you commit" % cfg.git_tokens if cfg.git_enabled else "off"}</b></div>
      <h4>Free windows</h4><div class="chips">{windows or '<span class="muted">none</span>'}</div>
      <h4>Ad &amp; tracker lists (always on)</h4><div class="chips">{chips([l.get('name', '?') for l in cfg.adblock_lists], 'dim')}</div>
      <h4>Allowed through</h4><div class="chips">{chips(cfg.adblock_allow, 'dim')}</div>
    </section>
  </div>

  <section class="card">
    <div class="head"><h3>Quests</h3><span class="aside">claim by telling Claude</span></div>
    <div class="quests">{quests or '<p class="muted">No quests set.</p>'}</div>
  </section>
  <p class="foot">Edit the lists in config.toml on the home server · refreshes every minute</p>
</main>
<script>{PAGE_JS}</script></body></html>"""


PAGE_CSS = """
:root { --bg:#05080f; --glass:rgba(255,255,255,.045); --glass-2:rgba(255,255,255,.1); --stroke:rgba(255,255,255,.12);
  --text:#f3f6fb; --muted:rgba(232,238,250,.64); --faint:rgba(232,238,250,.42); --ok:#4ade80; --warn:#facc15; --fail:#fb7185;
  --font:"Manrope",-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; color-scheme:dark; }
* { box-sizing:border-box; }
body { margin:0; min-height:100vh; background:var(--bg); color:var(--text); font:14.5px/1.45 var(--font); font-feature-settings:"tnum" 1;
  text-shadow:0 1px 2px rgba(0,0,0,.25); padding:max(20px,env(safe-area-inset-top)) 14px 40px; overflow-x:hidden; }
a { color:inherit; } button, input { font:inherit; color:inherit; }
.aurora { position:fixed; inset:0; z-index:-2; overflow:hidden; pointer-events:none; background:radial-gradient(ellipse at 50% 120%,#0b1730 0%,var(--bg) 62%); }
.blob { position:absolute; border-radius:50%; filter:blur(80px); opacity:.6; will-change:transform; animation:drift-a 28s ease-in-out infinite alternate; }
.blob.a { width:58vmax; height:44vmax; left:-14vmax; top:-18vmax; background:#0e7490; }
.blob.b { width:52vmax; height:42vmax; right:-16vmax; top:-10vmax; background:#4338ca; animation-name:drift-b; animation-duration:34s; animation-delay:-8s; }
.blob.c { width:48vmax; height:38vmax; left:16vmax; bottom:-24vmax; background:#0f766e; opacity:.5; animation-name:drift-c; animation-duration:40s; animation-delay:-20s; }
.blob.d { width:30vmax; height:26vmax; right:6vmax; bottom:2vmax; background:#7c3aed; opacity:.35; animation-name:drift-b; animation-duration:26s; animation-delay:-4s; }
.blob.e { width:26vmax; height:22vmax; left:30vmax; top:18vmax; background:#0284c7; opacity:.32; animation-name:drift-c; animation-duration:22s; animation-delay:-11s; }
@keyframes drift-a { 0% { transform:translate(0,0) scale(1); } 50% { transform:translate(9vmax,6vmax) scale(1.12); } 100% { transform:translate(-5vmax,10vmax) scale(.94); } }
@keyframes drift-b { 0% { transform:translate(0,0) scale(1.05); } 50% { transform:translate(-10vmax,7vmax) scale(.92); } 100% { transform:translate(4vmax,-6vmax) scale(1.1); } }
@keyframes drift-c { 0% { transform:translate(0,0) rotate(0) scale(1); } 50% { transform:translate(7vmax,-8vmax) rotate(25deg) scale(1.15); } 100% { transform:translate(-8vmax,-2vmax) rotate(-15deg) scale(.95); } }
.ribbon { position:absolute; left:-30vw; width:160vw; height:22vh; border-radius:50%; filter:blur(40px); opacity:.22; mix-blend-mode:screen;
  background:linear-gradient(90deg,transparent,#22d3ee 25%,#a78bfa 50%,#34d399 75%,transparent); animation:sweep 24s ease-in-out infinite alternate, hue 30s linear infinite; }
.ribbon.r1 { top:12vh; transform:rotate(-9deg); } .ribbon.r2 { top:58vh; height:16vh; opacity:.14; animation-duration:32s,44s; animation-delay:-10s,-20s; transform:rotate(7deg); }
@keyframes sweep { 0% { translate:-12vw 0; } 100% { translate:12vw -6vh; } }
@keyframes hue { to { filter:blur(40px) hue-rotate(360deg); } }
.bokeh { position:absolute; bottom:-40px; border-radius:50%; background:radial-gradient(circle,rgba(255,255,255,.55),rgba(255,255,255,0) 70%); animation:rise linear infinite; }
@keyframes rise { 0% { transform:translate(0,0); opacity:0; } 10%,90% { opacity:var(--o,.5); } 100% { transform:translate(var(--dx,40px),-112vh); opacity:0; } }
.glow { position:absolute; width:46vmax; height:46vmax; left:0; top:0; border-radius:50%; opacity:0; transition:opacity .8s; background:radial-gradient(circle,rgba(56,189,248,.16),rgba(56,189,248,0) 60%); }
.glow.on { opacity:1; }
.grain { position:fixed; inset:0; z-index:-1; pointer-events:none; opacity:.06; mix-blend-mode:overlay;
  background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='160' height='160'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.9' numOctaves='2' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E"); }
.window { max-width:980px; margin:0 auto; border-radius:28px; padding:26px 26px 22px; background:rgba(12,18,32,.2); border:1px solid var(--stroke);
  backdrop-filter:blur(14px) saturate(160%); -webkit-backdrop-filter:blur(14px) saturate(160%); box-shadow:0 40px 90px rgba(0,0,0,.45), inset 0 1px 0 rgba(255,255,255,.12); }
.top { display:flex; align-items:center; gap:12px; margin-bottom:20px; }
.top h1 { margin:0 auto 0 0; font-size:28px; font-weight:800; letter-spacing:-.02em; }
.back { text-decoration:none; font-size:13px; font-weight:700; padding:7px 14px; border-radius:999px; border:1px solid var(--stroke); background:var(--glass); }
.back:hover { background:var(--glass-2); }
.card { background:var(--glass); border:1px solid var(--stroke); border-radius:18px; padding:16px 18px; margin-bottom:14px; min-width:0; box-shadow:inset 0 1px 0 rgba(255,255,255,.06); }
.grid { display:grid; grid-template-columns:1fr 1fr; gap:14px; } .grid .card { margin-bottom:0; } .grid { margin-bottom:14px; }
.head { display:flex; align-items:baseline; justify-content:space-between; gap:10px; margin-bottom:12px; }
h3 { margin:0; font-size:15.5px; font-weight:700; } h4 { margin:14px 0 8px; font-size:12px; font-weight:700; color:var(--muted); text-transform:uppercase; letter-spacing:.08em; }
.aside { font-size:12.5px; color:var(--muted); text-align:right; } .muted { color:var(--muted); font-size:12.5px; margin:8px 0 0; }
.hero { padding:20px 22px; }
.state { display:flex; align-items:center; gap:14px; }
.lock-ico { width:54px; height:54px; border-radius:50%; display:grid; place-items:center; flex:none; border:1px solid var(--stroke); background:rgba(74,222,128,.12); color:var(--ok); }
.lock-ico.open { background:rgba(250,204,21,.14); color:var(--warn); } .lock-ico svg { width:24px; height:24px; }
.big { font-size:28px; font-weight:800; letter-spacing:-.02em; line-height:1.1; } .big.locked { color:var(--ok); } .big.open { color:var(--warn); }
.sub { color:var(--muted); font-size:13.5px; }
.tokens { display:flex; align-items:center; gap:6px; flex-wrap:wrap; margin:16px 0 4px; }
.tok { width:18px; height:18px; border-radius:50%; border:1.5px solid var(--stroke); } .tok.free { background:rgba(255,255,255,.88); border-color:transparent; } .tok.earned { background:var(--warn); border-color:transparent; }
.tokens .t { font-size:13px; color:var(--muted); margin-left:6px; }
.unlock { display:flex; flex-direction:column; gap:10px; margin-top:14px; }
.sites-h { font-size:12.5px; font-weight:700; color:var(--text); } .sites-h .muted { font-weight:500; }
.sites { display:flex; flex-wrap:wrap; gap:6px; }
.site { display:inline-flex; align-items:center; gap:6px; padding:7px 12px; border-radius:999px; border:1px solid var(--stroke); background:rgba(255,255,255,.04); font-size:13px; cursor:pointer; user-select:none; }
.site input { display:none; } .site:has(input:checked) { background:rgba(255,255,255,.92); color:#0b1220; border-color:transparent; }
.site.on { border-color:rgba(74,222,128,.55); } .site.on::after { content:"open"; font-size:10.5px; font-weight:800; color:var(--ok); }
.unlock input[name=reason] { width:100%; padding:11px 14px; border-radius:12px; border:1px solid var(--stroke); background:rgba(0,0,0,.25); outline:none; }
.unlock input[name=reason]:focus { border-color:rgba(255,255,255,.4); } input::placeholder { color:var(--faint); }
.devs, .actions, .chips { display:flex; gap:8px; flex-wrap:wrap; } .actions { margin-top:2px; }
.dev { display:inline-flex; align-items:center; gap:7px; font-size:13px; font-weight:600; padding:6px 12px; border-radius:999px; border:1px solid var(--stroke); cursor:pointer; }
.dev input { accent-color:#fff; margin:0; } .dev:has(input:checked) { background:var(--glass-2); }
.btn { display:inline-flex; align-items:center; gap:8px; cursor:pointer; font-size:13.5px; font-weight:700; padding:9px 16px; border-radius:999px; border:1px solid var(--stroke); background:var(--glass); }
.btn svg { width:15px; height:15px; } .btn:disabled { opacity:.45; cursor:not-allowed; }
.btn.primary { background:rgba(255,255,255,.92); color:#0b1220; border-color:transparent; text-shadow:none; }
.btn.danger { background:rgba(251,113,133,.16); border-color:rgba(251,113,133,.5); color:#ffd1d9; }
.note { font-size:12.5px; color:var(--muted); margin:10px 0 0; } .note.err { color:#ffb3c1; }
.row { display:grid; grid-template-columns:minmax(100px,40%) 1fr 56px; gap:10px; align-items:center; margin:6px 0; font-size:13px; }
.lbl { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:var(--muted); }
.bar { height:7px; background:rgba(255,255,255,.08); border-radius:4px; overflow:hidden; }
.bar i { display:block; height:100%; border-radius:4px; background:linear-gradient(90deg,rgba(255,255,255,.35),rgba(255,255,255,.75)); }
.bar.red i { background:linear-gradient(90deg,rgba(251,113,133,.5),rgba(251,113,133,.95)); }
.val { text-align:right; font-weight:700; }
.pills { display:flex; gap:6px; height:170px; }
.pillcol { flex:1; min-width:0; display:flex; flex-direction:column; align-items:center; gap:6px; }
.track { position:relative; flex:1; width:100%; max-width:34px; border-radius:999px; background:rgba(255,255,255,.05); border:1px solid var(--stroke); overflow:hidden; }
.fill { position:absolute; left:0; right:0; bottom:0; border-radius:999px; background:linear-gradient(180deg,rgba(255,255,255,.34),rgba(255,255,255,.12)); }
.pillcol.today .fill { background:linear-gradient(180deg,rgba(250,204,21,.8),rgba(250,204,21,.25)); }
.fill span { position:absolute; top:6px; left:0; right:0; text-align:center; font-size:9.5px; font-weight:700; }
.dl { font-size:10.5px; color:var(--muted); text-align:center; line-height:1.2; } .dl b { display:block; color:var(--text); font-size:12px; }
.chip { font-size:12px; font-weight:600; padding:4px 10px; border-radius:999px; background:var(--glass); border:1px solid var(--stroke); }
.chip.dim { color:var(--muted); }
.kv { display:flex; justify-content:space-between; gap:12px; padding:7px 0; border-top:1px solid var(--stroke); font-size:13.5px; }
.kv:first-of-type { border-top:0; } .kv span { color:var(--muted); } .kv b { text-align:right; }
.quests { display:grid; grid-template-columns:1fr 1fr; gap:10px; }
.quest { display:flex; gap:12px; align-items:flex-start; justify-content:space-between; padding:12px 14px; border-radius:14px; background:var(--glass); border:1px solid var(--stroke); }
.quest b { display:block; } .quest .muted { display:block; margin:2px 0 0; }
.badge { font-size:12px; font-weight:800; padding:3px 10px; border-radius:999px; background:rgba(250,204,21,.92); color:#2a2100; text-shadow:none; white-space:nowrap; }
.foot { text-align:center; font-size:12px; color:var(--faint); margin:8px 0 0; }
@media (max-width:720px) {
  body { padding:max(10px,env(safe-area-inset-top)) 8px 30px; }
  .window { padding:18px 14px; border-radius:24px; } .top h1 { font-size:23px; }
  .grid, .quests { grid-template-columns:1fr; } .pills { gap:3px; } .fill span { display:none; }
}
@media (prefers-reduced-motion:reduce) { .blob, .ribbon { animation:none; } .bokeh { display:none; } }
"""

PAGE_JS = """
(function () {
  if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
    const a = document.getElementById('aurora'), n = innerWidth < 720 ? 12 : 24;
    for (let i = 0; i < n; i++) {
      const b = document.createElement('span'); b.className = 'bokeh'; const s = 4 + Math.random() * (Math.random() < .2 ? 26 : 10);
      b.style.cssText = `left:${Math.random() * 100}vw;width:${s}px;height:${s}px;animation-duration:${18 + Math.random() * 26}s;` +
        `animation-delay:${-Math.random() * 40}s;--dx:${(Math.random() - .5) * 160}px;--o:${(.18 + Math.random() * .4).toFixed(2)}`;
      a.append(b);
    }
    if (matchMedia('(hover: hover)').matches) {
      const g = document.getElementById('glow'); let tx = 0, ty = 0, x = 0, y = 0, run = false;
      const step = () => { x += (tx - x) * .06; y += (ty - y) * .06; g.style.transform = `translate(${x - g.offsetWidth / 2}px,${y - g.offsetHeight / 2}px)`;
        run = Math.abs(tx - x) + Math.abs(ty - y) > .5; if (run) requestAnimationFrame(step); };
      addEventListener('pointermove', ev => { tx = ev.clientX; ty = ev.clientY; g.classList.add('on'); if (!run) { run = true; requestAnimationFrame(step); } }, { passive: true });
    }
  }
  const post = async (url, body) => {
    const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body || {}) });
    let j = {}; try { j = await r.json(); } catch (e) {}
    if (!r.ok) throw new Error(j.detail || 'Refused');
    return j;
  };
  const msg = t => { const m = document.getElementById('msg'); if (m) { m.className = 'note err'; m.textContent = t; } else alert(t); };
  const f = document.getElementById('u');
  if (f) f.onsubmit = async ev => {
    ev.preventDefault();
    const devices = [...f.querySelectorAll('input[name=dev]:checked')].map(x => x.value);
    const sites = [...f.querySelectorAll('input[name=site]:checked')].map(x => x.value);
    if (!sites.length) return msg('Pick the sites you will use.');
    if (!devices.length) return msg('Pick at least one device.');
    try { await post('/api/unlock', { reason: f.reason.value, devices, sites }); location.reload(); } catch (e) { msg(e.message); }
  };
  const l = document.getElementById('lock');
  if (l) l.onclick = async () => { l.disabled = true; try { await post('/api/lock'); location.reload(); } catch (e) { msg(e.message); l.disabled = false; } };
  // refresh every minute, but never while typing a reason
  setInterval(() => { if (!(document.activeElement && document.activeElement.tagName === 'INPUT') && !document.hidden) location.reload(); }, 60000);
})();
"""
