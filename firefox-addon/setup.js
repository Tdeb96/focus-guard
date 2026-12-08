const msg = document.getElementById("msg"), input = document.getElementById("link");
browser.runtime.sendMessage({ type: "state" }).then(s => { if (s.link) { msg.className = "msg ok"; msg.textContent = `Connected · ${s.open ? "unlocked now" : "locked"} · ${(s.state && s.state.domains || []).length} domains blocked.`; } });
document.getElementById("save").addEventListener("click", async () => {
  const link = input.value.trim();
  if (!/^https:\/\/.+\/a\/[A-Za-z0-9_-]{24,}\/state$/.test(link)) { msg.className = "msg err"; msg.textContent = "That doesn't look like a connection link."; return; }
  msg.className = "msg"; msg.textContent = "Connecting…";
  const r = await browser.runtime.sendMessage({ type: "setLink", link });
  if (r.ok) { msg.className = "msg ok"; msg.textContent = `Connected · ${r.state.domains.length} domains blocked · ${r.state.open_until ? "unlocked now" : "locked"}.`; input.value = ""; }
  else { msg.className = "msg err"; msg.textContent = `Couldn't connect (${r.error}).`; }
});
