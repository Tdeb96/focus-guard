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
        elif from_funnel:
            return JSONResponse({"detail": "not found"}, 404)
        return await call_next(request)

    @app.get("/api/status")
    def api_status():
        now = time.time()
        return {
            "balance": guard.balance(now),
            "unlocked_until": {d: r["end_ts"] for d, r in guard.active_sessions(now).items()},
            "blocked": guard.desired_state(now),
            "quiet_hours": guard.in_quiet_hours(now),
        }

    @app.post("/api/unlock")
    def api_unlock(body: UnlockBody):
        if not cfg.web_unlock:
            raise HTTPException(403, "Unlocking from the web is off. Ask Claude.")
        try:
            return guard.unlock(time.time(), body.reason, body.devices, via="web")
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


def _bar_rows(items: dict, unit: str = "m", limit: int = 8) -> str:
    items = list(items.items())[:limit]
    if not items:
        return '<p class="muted">Nothing yet.</p>'
    top = max(v for _, v in items) or 1
    return "".join(
        f'<div class="row"><span class="lbl">{html.escape(str(k))}</span>'
        f'<span class="bar"><i style="width:{100 * v / top:.0f}%"></i></span><span class="val">{v}{unit}</span></div>'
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
            dev_today[f"{s} · {dev}"] = m
    dev_today = dict(sorted(dev_today.items(), key=lambda x: -x[1]))

    days_html = ""
    totals = {}
    for day, d in rep.items():
        totals[day] = sum(sum(s.values()) for s in d["dns_minutes"].values())
    top = max(totals.values()) or 1
    for day, tot in totals.items():
        label = guard.local(time.mktime(time.strptime(day, "%Y-%m-%d")) + 43200).strftime("%a %d")
        days_html += (f'<div class="col" title="{day}: ~{tot} min"><i style="height:{100 * tot / top:.0f}%"></i>'
                      f'<span>{label}</span></div>')

    if active:
        state = "Unlocked until " + ", ".join(f"{d} {guard.local(r['end_ts']):%H:%M}" for d, r in active.items())
        state_cls = "open"
    elif guard.free_window(now):
        state, state_cls = "Free window — everything open", "open"
    else:
        state, state_cls = "Blocked", "closed"
    quiet = guard.in_quiet_hours(now)
    form = ""
    if cfg.web_unlock and not quiet and bal["total"] > 0:
        form = f"""<form id="u"><input name="reason" required minlength="10"
          placeholder="What will you use {cfg.token_minutes} minutes for, and what are you putting off?">
          <button>Spend a token</button></form><p id="msg" class="muted"></p>"""
    elif quiet:
        form = f'<p class="muted">Quiet hours until {cfg.quiet_end:%H:%M}. No unlocking.</p>'
    elif bal["total"] <= 0:
        form = '<p class="muted">No tokens left. Earn one with a quest (ask Claude).</p>'
    quests = "".join(f"<li><b>{html.escape(q.name)}</b> · +{q.tokens}<br><span class='muted'>{html.escape(q.proof)}</span></li>"
                     for q in cfg.quests.values())

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Focus Guard</title>
<meta http-equiv="refresh" content="60">
<style>
:root{{--bg:#f7f7f5;--card:#fff;--fg:#1d1d1f;--muted:#6e6e73;--accent:#2f6fed;--ok:#1f9d55;--bad:#c0392b;--line:#e5e5ea}}
@media (prefers-color-scheme:dark){{:root{{--bg:#111113;--card:#1c1c1f;--fg:#f2f2f2;--muted:#9a9aa0;--accent:#6c9bff;--ok:#3ecf7a;--bad:#ff6b5b;--line:#2c2c30}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.45 -apple-system,system-ui,sans-serif}}
main{{max-width:720px;margin:0 auto;padding:16px}}h1{{font-size:20px;margin:8px 0 16px}}h2{{font-size:15px;margin:0 0 10px}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:12px}}
.state{{font-size:18px;font-weight:600}}.open{{color:var(--ok)}}.closed{{color:var(--bad)}}
.tokens{{display:flex;gap:6px;margin:10px 0}}.tok{{width:26px;height:26px;border-radius:50%;background:var(--accent)}}
.tok.e{{background:#e0a100}}.tok.x{{background:var(--line)}}.muted{{color:var(--muted);font-size:13px}}
form{{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}}input{{flex:1;min-width:200px;padding:9px 10px;border-radius:8px;border:1px solid var(--line);background:var(--bg);color:var(--fg);font:inherit}}
button{{padding:9px 14px;border:0;border-radius:8px;background:var(--accent);color:#fff;font:inherit;cursor:pointer}}
.row{{display:grid;grid-template-columns:minmax(90px,38%) 1fr 48px;gap:8px;align-items:center;margin:4px 0;font-size:13px}}
.lbl{{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}.bar{{height:8px;background:var(--line);border-radius:4px}}
.bar i{{display:block;height:100%;background:var(--accent);border-radius:4px}}.val{{text-align:right;color:var(--muted)}}
.days{{display:flex;gap:4px;align-items:flex-end;height:110px}}.col{{flex:1;display:flex;flex-direction:column;justify-content:flex-end;height:100%;align-items:center}}
.col i{{display:block;width:100%;background:var(--accent);border-radius:3px 3px 0 0;min-height:1px}}.col span{{font-size:10px;color:var(--muted);margin-top:3px;white-space:nowrap}}
ul{{padding-left:18px;margin:0}}li{{margin-bottom:6px}}
</style></head><body><main>
<h1>Focus Guard</h1>
<div class="card"><div class="state {state_cls}">{html.escape(state)}</div>
<div class="tokens">{'<span class="tok"></span>' * bal['free']}{'<span class="tok e"></span>' * bal['earned']}{'<span class="tok x"></span>' * (cfg.daily_tokens - bal['free'])}</div>
<div class="muted">{bal['free']} of {cfg.daily_tokens} daily tokens left · {bal['earned']} earned (bank max {cfg.bank_cap}) · {cfg.token_minutes} min each</div>
{form}</div>
<div class="card"><h2>Today (DNS activity, minutes)</h2>{_bar_rows(dev_today)}
<h2 style="margin-top:14px">Today in the Mac browser</h2>{_bar_rows(today['browser_minutes'])}
<p class="muted">Blocked attempts: {html.escape(', '.join(f'{s}×{n}' for s, n in today['blocked_attempts'].items()) or 'none')} · unlocked {today['unlocked_minutes']} min</p></div>
<div class="card"><h2>Last 14 days (distracting sites, DNS minutes)</h2><div class="days">{days_html}</div></div>
<div class="card"><h2>Quests (claim by telling Claude)</h2><ul>{quests}</ul></div>
</main><script>
const f=document.getElementById('u');if(f)f.onsubmit=async e=>{{e.preventDefault();
const r=await fetch('/api/unlock',{{method:'POST',headers:{{'content-type':'application/json'}},body:JSON.stringify({{reason:f.reason.value}})}});
const j=await r.json();if(r.ok)location.reload();else document.getElementById('msg').textContent=j.detail||'Refused';}};
</script></body></html>"""
