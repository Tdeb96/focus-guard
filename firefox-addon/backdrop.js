/* Life backdrop — the shared background of the home-server apps (Mission Control, Training, Reader, TV).
 *
 * Colourful Game of Life: Conway's rules (B3/S23) with four competing colonies (the "QuadLife" variant: a
 * newborn takes the majority colour of its three parents, or the missing fourth colour if all differ),
 * so colours spread, collide and mix. Newborns flash near-white, dying cells leave fading trails, a soft
 * bloom makes it glow, and the palette drifts slowly. When the board goes quiet or freezes, gliders,
 * spaceships, chaotic seeds and (on big screens) glider guns arrive. Drag to paint cells; tap to seed.
 *
 * Performance (it has to be smooth on a phone and a TV):
 *  - runs in a Web Worker on an OffscreenCanvas, so the page's thread stays free (falls back to the page);
 *  - cells are rendered as a tiny image (1 px per cell) and scaled up: the cost per frame doesn't depend
 *    on the number of cells (a crisp pass + a smoothed bloom pass + a cached cell-gap overlay);
 *  - Life steps ~8-10x a second in flat typed arrays, no allocation in the hot loop;
 *  - phones/TV 30 fps, desktop 48; an adaptive governor drops the bloom, then the frame rate;
 *  - pauses when the tab is hidden; one still frame with prefers-reduced-motion.
 *
 * Usage: <canvas id="backdrop"></canvas><script src="backdrop.js" defer></script>  (mounts itself)
 *    or: load the script, then NeonBackdrop.mount(canvas, { tv: true })    (e.g. the Home Assistant TV card)
 */
(function neonBackdrop() {
// ================================================================================================
// The engine: runs in a Web Worker on an OffscreenCanvas when the browser can, or on the page.
// ================================================================================================
function engine(cv, env) {
  const ctx = cv.getContext('2d', { alpha: false });
  const { still, phone, tv } = env;
  const DPR = env.dpr;
  let fps = phone || tv ? 30 : 48, frame = 1000 / fps, bloom = true;
  const LUM = tv ? 0.6 : 1;                            // dimmer on the TV: its text must read across a room
  const CELL = tv ? 18 : phone ? 12 : 14;            // css px per cell
  const GEN_MS = tv ? 125 : phone ? 120 : 100;        // ~8-10 generations a second
  const mk = (w, h) => typeof OffscreenCanvas !== 'undefined' ? new OffscreenCanvas(w, h) : Object.assign(document.createElement('canvas'), { width: w, height: h });
  const raf = self.requestAnimationFrame ? (f => self.requestAnimationFrame(f)) : (f => setTimeout(() => f(performance.now()), frame));
  const caf = self.cancelAnimationFrame ? (id => self.cancelAnimationFrame(id)) : (id => clearTimeout(id));

  let W = 0, H = 0, C = 0, R = 0, N = 0;
  let alive, nextAlive, kind, nextKind, age;            // cell state
  let cr, cg, cb;                                       // displayed colour per cell (eased, 0..255)
  let img, cellCv, cellCtx, bloomCv, bloomCtx, gapCv, fieldCv, fctx;
  let hue = 0, last = 0, genTimer = 0, rafId = 0, tick = 0, quiet = 0, stroke = -1;

  // four bright colonies; their hues drift together over time
  const BASE = [188, 312, 96, 38];
  const rgb = (h, s, l) => {
    s /= 100; l /= 100; const k = n => (n + h / 30) % 12, a = s * Math.min(l, 1 - l);
    const f = n => l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1)));
    return [255 * f(0), 255 * f(8), 255 * f(4)];
  };
  let PAL = BASE.map(h => rgb(h, 95, 58));
  const refreshPalette = () => { PAL = BASE.map(h => rgb((h + hue) % 360, 95, 58)); };

  function build() {
    W = env.w; H = env.h;
    cv.width = Math.round(W * DPR); cv.height = Math.round(H * DPR);
    C = Math.ceil(W / CELL) + 1; R = Math.ceil(H / CELL) + 1; N = C * R;
    alive = new Uint8Array(N); nextAlive = new Uint8Array(N); kind = new Uint8Array(N); nextKind = new Uint8Array(N); age = new Uint16Array(N);
    cr = new Float32Array(N); cg = new Float32Array(N); cb = new Float32Array(N);
    cellCv = mk(C, R); cellCtx = cellCv.getContext('2d'); img = cellCtx.createImageData(C, R);
    for (let i = 3; i < img.data.length; i += 4) img.data[i] = 255;
    bloomCv = mk(Math.max(2, C >> 2), Math.max(2, R >> 2)); bloomCtx = bloomCv.getContext('2d');
    gapCv = mk(cv.width, cv.height); const g = gapCv.getContext('2d');   // the dark gaps between cells, drawn once
    g.fillStyle = 'rgba(3,5,11,0.9)'; const s = CELL * DPR, lw = Math.max(1, Math.round(DPR * (tv ? 2 : 1.5)));
    for (let x = 0; x <= cv.width; x += s) g.fillRect(Math.round(x), 0, lw, cv.height);
    for (let y = 0; y <= cv.height; y += s) g.fillRect(0, Math.round(y), cv.width, lw);
    fieldCv = mk(Math.max(8, Math.round(W / 10)), Math.max(8, Math.round(H / 10))); fctx = fieldCv.getContext('2d');
    seedColonies();
    paintFields();
  }

  // ---- seeding ----------------------------------------------------------------------------------
  const at = (x, y) => ((y % R + R) % R) * C + ((x % C + C) % C);
  function set(x, y, k) { const i = at(x, y); alive[i] = 1; kind[i] = k; age[i] = 0; }
  function soup(x, y, r, p, k) { for (let j = -r; j <= r; j++) for (let i = -r; i <= r; i++) if (i * i + j * j <= r * r && Math.random() < p) set(x + i, y + j, k); }
  const PAT = {
    glider: [[1, 0], [2, 1], [0, 2], [1, 2], [2, 2]],
    lwss: [[1, 0], [4, 0], [0, 1], [0, 2], [4, 2], [0, 3], [1, 3], [2, 3], [3, 3]],
    rpent: [[1, 0], [2, 0], [0, 1], [1, 1], [1, 2]],
    acorn: [[1, 0], [3, 1], [0, 2], [1, 2], [4, 2], [5, 2], [6, 2]],
    diehard: [[6, 0], [0, 1], [1, 1], [1, 2], [5, 2], [6, 2], [7, 2]],
    gun: [[0, 4], [0, 5], [1, 4], [1, 5], [10, 4], [10, 5], [10, 6], [11, 3], [11, 7], [12, 2], [12, 8], [13, 2], [13, 8], [14, 5], [15, 3], [15, 7],
          [16, 4], [16, 5], [16, 6], [17, 5], [20, 2], [20, 3], [20, 4], [21, 2], [21, 3], [21, 4], [22, 1], [22, 5], [24, 0], [24, 1], [24, 5], [24, 6],
          [34, 2], [34, 3], [35, 2], [35, 3]],
  };
  function place(name, x, y, k, fx = 1, fy = 1) { for (const [i, j] of PAT[name]) set(x + i * fx, y + j * fy, k); }
  const rk = () => Math.floor(Math.random() * 4), rx = () => Math.floor(Math.random() * C), ry = () => Math.floor(Math.random() * R);
  function seedColonies() {
    const n = Math.max(4, Math.round(N / 420));
    for (let i = 0; i < n; i++) soup(rx(), ry(), 4 + Math.floor(Math.random() * 5), 0.42, i % 4);
    for (let g = 0; g < 30; g++) stepLife(true);          // start with patterns already under way
  }
  function visitor() {
    const k = rk(), r = Math.random(), fx = Math.random() < .5 ? 1 : -1, fy = Math.random() < .5 ? 1 : -1;
    if (r < 0.3) place('glider', rx(), ry(), k, fx, fy);
    else if (r < 0.45) place('lwss', 0, ry(), k);
    else if (r < 0.65) place('rpent', rx(), ry(), k);
    else if (r < 0.78) place('acorn', rx(), ry(), k);
    else if (r < 0.88) place('diehard', rx(), ry(), k);
    else if (C > 60 && R > 30) place('gun', Math.floor(Math.random() * (C - 40)), Math.floor(Math.random() * (R - 12)), k, fx, 1);
    else soup(rx(), ry(), 5, 0.45, k);
  }

  // ---- Life: B3/S23 on a torus; a newborn takes the majority colour of its parents ----------------
  const cnt = new Uint8Array(4);
  function stepLife(silent) {
    let pop = 0, born = 0;
    for (let y = 0; y < R; y++) {
      const up = ((y - 1 + R) % R) * C, mid = y * C, dn = ((y + 1) % R) * C;
      for (let x = 0; x < C; x++) {
        const l = x === 0 ? C - 1 : x - 1, r = x === C - 1 ? 0 : x + 1;
        const n = alive[up + l] + alive[up + x] + alive[up + r] + alive[mid + l] + alive[mid + r] + alive[dn + l] + alive[dn + x] + alive[dn + r];
        const i = mid + x, a = alive[i];
        if (n === 3 || (a && n === 2)) {
          nextAlive[i] = 1; pop++;
          if (a) { nextKind[i] = kind[i]; if (age[i] < 65535) age[i]++; }
          else {
            born++; age[i] = 0; cnt[0] = cnt[1] = cnt[2] = cnt[3] = 0;
            if (alive[up + l]) cnt[kind[up + l]]++; if (alive[up + x]) cnt[kind[up + x]]++; if (alive[up + r]) cnt[kind[up + r]]++;
            if (alive[mid + l]) cnt[kind[mid + l]]++; if (alive[mid + r]) cnt[kind[mid + r]]++;
            if (alive[dn + l]) cnt[kind[dn + l]]++; if (alive[dn + x]) cnt[kind[dn + x]]++; if (alive[dn + r]) cnt[kind[dn + r]]++;
            let best = 0; for (let k = 1; k < 4; k++) if (cnt[k] > cnt[best]) best = k;
            if (cnt[best] === 1) { best = 0; while (cnt[best]) best++; }   // three different parents → the fourth colour
            nextKind[i] = best;
          }
        } else nextAlive[i] = 0;
      }
    }
    let t = alive; alive = nextAlive; nextAlive = t; t = kind; kind = nextKind; nextKind = t;
    if (silent) return;
    erode();
    quiet = (pop < N * 0.015 || born < Math.max(3, pop * 0.02)) ? quiet + 1 : 0;   // quiet or frozen → visitors
    if (quiet > 15) { quiet = 0; visitor(); visitor(); }
    else if (pop < N * 0.35 && Math.random() < 0.05) visitor();
  }

  // Still lifes (blocks, beehives, loaves…) never change and look stuck. After ~20 s a frozen cluster
  // crumbles: every old cell in its neighbourhood dies at once (killing one cell of a block would just
  // regrow it), leaving a fading trail and space for passing patterns.
  const OLD = 160;
  function erode() {
    for (let tries = 0; tries < 6; tries++) {
      const i = Math.floor(Math.random() * N);
      if (!alive[i] || age[i] < OLD + Math.random() * 120) continue;
      const x0 = i % C, y0 = (i / C) | 0;
      for (let dy = -3; dy <= 3; dy++) for (let dx = -3; dx <= 3; dx++) {
        const j = at(x0 + dx, y0 + dy);
        if (alive[j] && age[j] > 60) { alive[j] = 0; cr[j] = Math.min(255, cr[j] * 1.8); cg[j] = Math.min(255, cg[j] * 1.8); cb[j] = Math.min(255, cb[j] * 1.8); }
      }
    }
  }

  // ---- drawing --------------------------------------------------------------------------------------
  function paintFields() {
    const w = fieldCv.width, h = fieldCv.height, t = performance.now() / 1000, M = Math.max(w, h);
    fctx.fillStyle = '#04060d'; fctx.fillRect(0, 0, w, h);
    for (const [fx, fy, r, dh, al, sp] of [[0.15, 0.1, 0.8, 0, .32, .05], [0.9, 0.85, 0.75, 120, .28, .04], [0.6, 0.4, 0.5, 240, .14, .07]]) {
      const x = w * (fx + 0.08 * Math.sin(t * sp * 6.283)), y = h * (fy + 0.06 * Math.cos(t * sp * 5.1));
      const g = fctx.createRadialGradient(x, y, 0, x, y, M * r);
      g.addColorStop(0, `hsla(${(BASE[0] + hue + dh) % 360}, 80%, 32%, ${al})`); g.addColorStop(1, 'hsla(0,0%,0%,0)');
      fctx.fillStyle = g; fctx.fillRect(0, 0, w, h);
    }
  }

  function colours() {   // ease each cell's colour: newborn flash → colony colour; death → a fading trail
    const d = img.data;
    for (let i = 0, p = 0; i < N; i++, p += 4) {
      if (alive[i]) {
        const c = PAL[kind[i]], ag = age[i], flash = ag === 0 ? 0.55 : ag === 1 ? 0.25 : 0, dim = ag > 30 ? Math.max(0.4, 1 - (ag - 30) / 190) : 1;   // still lifes fade as they age
        cr[i] += ((c[0] + (255 - c[0]) * flash) * dim - cr[i]) * 0.45;
        cg[i] += ((c[1] + (255 - c[1]) * flash) * dim - cg[i]) * 0.45;
        cb[i] += ((c[2] + (255 - c[2]) * flash) * dim - cb[i]) * 0.45;
      } else if (cr[i] + cg[i] + cb[i] > 1) { cr[i] *= 0.86; cg[i] *= 0.86; cb[i] *= 0.86; }
      d[p] = cr[i]; d[p + 1] = cg[i]; d[p + 2] = cb[i];
    }
    cellCtx.putImageData(img, 0, 0);
  }

  function draw() {
    if (tick % 8 === 0) paintFields();
    colours();
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.globalCompositeOperation = 'source-over';
    ctx.imageSmoothingEnabled = true;
    ctx.drawImage(fieldCv, 0, 0, cv.width, cv.height);
    ctx.globalCompositeOperation = 'lighter';
    const w = C * CELL * DPR, h = R * CELL * DPR;
    if (bloom) {   // soft glow: the cells at 1/4 size, smoothed back up
      bloomCtx.imageSmoothingEnabled = true; bloomCtx.clearRect(0, 0, bloomCv.width, bloomCv.height);
      bloomCtx.drawImage(cellCv, 0, 0, bloomCv.width, bloomCv.height);
      ctx.globalAlpha = 0.55 * LUM; ctx.drawImage(bloomCv, 0, 0, w, h);
    }
    ctx.globalAlpha = 0.28 * LUM; ctx.drawImage(cellCv, 0, 0, w, h);         // a halo inside each cell (smoothed)
    ctx.imageSmoothingEnabled = false;
    ctx.globalAlpha = 0.78 * LUM; ctx.drawImage(cellCv, 0, 0, w, h);         // the crisp cells
    ctx.globalAlpha = 1; ctx.globalCompositeOperation = 'source-over';
    ctx.drawImage(gapCv, 0, 0);                                         // dark gaps between cells
  }

  // ---- loop + adaptive governor --------------------------------------------------------------------
  let cost = 0, samples = 0, slow = 0;
  function govern(ms) {
    cost += ms; samples++;
    if (samples < fps) return;
    const avg = cost / samples; cost = 0; samples = 0;
    slow = avg > frame * 0.45 ? slow + 1 : 0;
    if (slow >= 2) { slow = 0; if (bloom) bloom = false; else if (fps > 24) { fps = 24; frame = 1000 / fps; } }
  }
  function loop(t) {
    rafId = raf(loop);
    if (t - last < frame - 2) return;
    const dt = last ? Math.min(250, t - last) : frame; last = t; tick++;
    const t0 = performance.now();
    genTimer += dt;
    if (genTimer >= GEN_MS) { genTimer = 0; stepLife(false); }
    if (tick % 300 === 0) { hue = (hue + 3) % 360; refreshPalette(); }
    draw(); govern(performance.now() - t0);
  }

  build();
  if (still) draw(); else rafId = raf(loop);

  // inputs from the page: a tap plants a seed, dragging paints that colony
  const cellOf = (x, y) => [Math.floor(x / CELL), Math.floor(y / CELL)];
  return {
    resize(w, h) { env.w = w; env.h = h; build(); if (still) draw(); },
    down(x, y) { stroke = rk(); const [a, b] = cellOf(x, y); place('rpent', a - 1, b - 1, stroke); },
    move(x, y) { if (stroke < 0) return; const [a, b] = cellOf(x, y); soup(a, b, 1, 0.7, stroke); },
    up() { stroke = -1; },
    leave() { stroke = -1; },
    visible(on) { caf(rafId); if (on && !still) { last = 0; rafId = raf(loop); } },
  };
}

// ---- in the worker: wait for the canvas, then relay the page's messages to the engine ------------
if (typeof document === 'undefined') {
  let api = null;
  self.onmessage = e => {
    const m = e.data;
    if (m.type === 'init') api = engine(m.canvas, m.env);
    else if (api && api[m.type]) api[m.type](...(m.args || []));
  };
  return;
}

// ---- on the page: NeonBackdrop.mount(canvas, { tv }) — or automatically for <canvas id="backdrop"> ------
const SELF = document.currentScript && document.currentScript.src;
function mount(cv, opts = {}) {
  if (!cv || !cv.getContext || cv.dataset.neon) return null;
  cv.dataset.neon = '1';
  const tv = !!opts.tv;
  const phone = !tv && (matchMedia('(max-width: 760px)').matches || navigator.maxTouchPoints > 1);
  const env = { w: innerWidth, h: innerHeight, phone, tv, still: matchMedia('(prefers-reduced-motion: reduce)').matches,
                dpr: phone || tv ? 1 : Math.min(devicePixelRatio || 1, 1.5) };
  let send;
  // The worker runs this same file: from its own URL when that's on this site (works under a strict CSP
  // like the Whale Desk's script-src 'self'), else from a blob of this function's source (a blob URL has
  // the page's origin — needed when the script comes from another site, e.g. the Home Assistant cast receiver).
  // Create the worker before transferring the canvas: after a transfer there is no way back.
  if (cv.transferControlToOffscreen && typeof Worker !== 'undefined' && typeof OffscreenCanvas !== 'undefined') {
    let w = null;
    try { if (SELF && new URL(SELF).origin === location.origin) w = new Worker(SELF); } catch (e) { w = null; }
    if (!w) try { w = new Worker(URL.createObjectURL(new Blob(['(' + neonBackdrop.toString() + ')()'], { type: 'text/javascript' }))); } catch (e) { w = null; }
    if (w) {
      const off = cv.transferControlToOffscreen();
      w.postMessage({ type: 'init', canvas: off, env }, [off]);
      send = (type, ...args) => w.postMessage({ type, args });
    }
  }
  if (!send) { const api = engine(cv, env); send = (type, ...args) => api[type] && api[type](...args); }
  let resizeT = 0;
  addEventListener('resize', () => { clearTimeout(resizeT); resizeT = setTimeout(() => send('resize', innerWidth, innerHeight), 150); });
  document.addEventListener('visibilitychange', () => send('visible', !document.hidden));
  if (tv) return send;            // nobody touches a TV
  // only touches on the background itself paint: touches on cards, buttons and text are left alone
  const onBg = e => { const t = e.target; return !t || !t.closest || !t.closest('.card, button, a, input, textarea, select, label, nav, .rail, [role=dialog]'); };
  let lastMove = 0, painting = false;
  addEventListener('pointerdown', e => { painting = onBg(e); if (painting) send('down', e.clientX, e.clientY); }, { passive: true });
  addEventListener('pointermove', e => { if (!painting) return; const t = performance.now(); if (t - lastMove > 30) { lastMove = t; send('move', e.clientX, e.clientY); } }, { passive: true });
  const end = () => { if (painting) send('up'); painting = false; };
  addEventListener('pointerup', end, { passive: true });
  addEventListener('pointercancel', end, { passive: true });
  return send;
}
self.NeonBackdrop = { mount };
const own = document.getElementById('backdrop');
const ownSend = own && mount(own);
if (ownSend) {
  self.NeonBackdrop.pause = paused => { own.style.visibility = paused ? 'hidden' : ''; ownSend('visible', !paused && !document.hidden); };
  document.body.classList.add('neon');
  if (matchMedia('(max-width: 760px)').matches || navigator.maxTouchPoints > 1) document.body.classList.add('neon-lite');
}
})();
