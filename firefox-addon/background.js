// Focus Guard for Firefox. Decides locally; the only thing sent anywhere is "what's my state?" to your own
// server (the connection link from setup), once a minute. No URLs, hostnames or history ever leave.
const BLOCKED_PAGE = browser.runtime.getURL("blocked.html");
let conf = { link: "", state: null };          // state: { open_until, domains, tokens, token_minutes, quiet_hours, now }
let domains = new Set();

const nowS = () => Date.now() / 1000;
// The server's clock can differ from this laptop's: keep the offset from the last answer.
let skew = 0;
const isOpen = () => !!(conf.state && conf.state.open_until && nowS() + skew < conf.state.open_until);

function matches(host) {
  host = (host || "").toLowerCase().replace(/\.$/, "");
  for (let h = host; h; h = h.includes(".") ? h.slice(h.indexOf(".") + 1) : "") if (domains.has(h)) return true;
  return false;
}

async function load() {
  conf = Object.assign(conf, await browser.storage.local.get(["link", "state", "skew"]));
  skew = conf.skew || 0;
  domains = new Set((conf.state && conf.state.domains) || []);
}

async function refresh() {
  if (!conf.link) return { ok: false, error: "not set up" };
  try {
    const r = await fetch(conf.link, { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    const st = await r.json();
    const wasOpen = isOpen();
    conf.state = st; skew = st.now - nowS(); domains = new Set(st.domains || []);
    await browser.storage.local.set({ state: st, skew });
    schedule();
    if (wasOpen && !isOpen()) relockTabs();
    return { ok: true, state: st };
  } catch (e) {
    return { ok: false, error: String(e.message || e) };   // keep the last state; it locks itself at open_until
  }
}

function schedule() {   // lock exactly when the unlock ends, without waiting for the next check
  browser.alarms.clear("relock");
  if (isOpen()) browser.alarms.create("relock", { when: (conf.state.open_until - skew) * 1000 + 500 });
}

async function relockTabs() {
  for (const t of await browser.tabs.query({})) {
    try { if (t.url && /^https?:/.test(t.url) && matches(new URL(t.url).hostname)) browser.tabs.update(t.id, { url: blockedUrl(t.url) }); } catch (e) {}
  }
}
const blockedUrl = u => BLOCKED_PAGE + "?u=" + encodeURIComponent(u);

browser.webRequest.onBeforeRequest.addListener(details => {
  if (isOpen() || !domains.size) return {};
  let host; try { host = new URL(details.url).hostname; } catch (e) { return {}; }
  if (!matches(host)) return {};
  return details.type === "main_frame" ? { redirectUrl: blockedUrl(details.url) } : { cancel: true };
}, { urls: ["http://*/*", "https://*/*"], types: ["main_frame", "sub_frame"] }, ["blocking"]);

browser.alarms.onAlarm.addListener(a => { if (a.name === "poll") refresh(); if (a.name === "relock") relockTabs(); });
browser.runtime.onMessage.addListener(async msg => {
  if (msg.type === "check") return refresh();
  if (msg.type === "state") return { link: !!conf.link, state: conf.state, open: isOpen(), skew };
  if (msg.type === "setLink") { conf.link = msg.link; await browser.storage.local.set({ link: msg.link }); return refresh(); }
});
browser.runtime.onInstalled.addListener(d => { if (d.reason === "install") browser.runtime.openOptionsPage(); });

load().then(() => { refresh(); browser.alarms.create("poll", { periodInMinutes: 1 }); schedule(); });
