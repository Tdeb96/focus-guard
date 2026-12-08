const target = new URLSearchParams(location.search).get("u") || "";
let host = ""; try { host = new URL(target).hostname.replace(/^www\./, ""); } catch (e) {}
document.getElementById("host").textContent = host || "Blocked";
const msg = document.getElementById("msg");
function show(s) {
  const st = s && s.state; if (!st) return;
  const t = document.getElementById("tokens"); t.replaceChildren();
  for (let i = 0; i < Math.max(st.tokens, 3); i++) { const d = document.createElement("i"); if (i < st.tokens) d.className = "on"; t.append(d); }
  document.getElementById("why").textContent = st.quiet_hours ? "Quiet hours: no unlocking now." :
    st.tokens ? `${st.tokens} token${st.tokens > 1 ? "s" : ""} left today · ${st.token_minutes} min each.` : "No tokens left today. Earn one with a quest.";
}
async function check() {
  msg.className = "msg"; msg.textContent = "Checking…";
  const r = await browser.runtime.sendMessage({ type: "check" });
  const s = await browser.runtime.sendMessage({ type: "state" }); show(s);
  if (s.open && target) { msg.className = "msg ok"; msg.textContent = "Unlocked — opening…"; location.replace(target); return; }
  msg.className = r.ok ? "msg" : "msg err"; msg.textContent = r.ok ? "Still locked." : `Can't reach your server (${r.error}).`;
}
document.getElementById("check").addEventListener("click", check);
browser.runtime.sendMessage({ type: "state" }).then(show);
