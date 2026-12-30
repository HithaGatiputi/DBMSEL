/* Login page effects: animated blueprint background, focus corners, password-strength meter.
   Purely visual; sign-in itself is in app.js. */
(function () {
  const root = document.getElementById("login"), cv = document.getElementById("loginCanvas");
  if (!root || !cv) return;
  const ctx = cv.getContext("2d"), G = "34,84,68";
  let W = 0, H = 0, tick = 0, nodes = [], edges = [], hexes = [], orbs = [], notes = [], pulses = [], waves = [];
  const mouse = { x: -9999, y: -9999, tx: 0, ty: 0, ox: 0, oy: 0 };

  function build() {
    const dpr = Math.min(devicePixelRatio || 1, 2);
    W = innerWidth; H = innerHeight; cv.width = W * dpr; cv.height = H * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    nodes = []; edges = []; hexes = []; orbs = []; notes = []; pulses = [];
    const cx = W / 2, cy = H * .48, sx = Math.min(W * .44, 520), sy = Math.min(H * .44, 380), m = Math.min(sx, sy);
    orbs = [{ x: cx, y: cy, r: m * .62, s: .0012, t: 72, d: .25 }, { x: cx, y: cy, r: m * .92, s: -.0008, t: 96, d: .4 },
      { x: cx - sx * .52, y: cy - sy * .35, r: 68, s: .002, t: 36, d: .55 }, { x: cx + sx * .54, y: cy + sy * .32, r: 78, s: -.0016, t: 48, d: .55 }];
    const nh = W < 640 ? 16 : 32;
    for (let i = 0; i < nh; i++) {
      const a = i / nh * Math.PI * 2 + (i % 4) * .22, d = (.24 + ((i * 37) % 100) / 128) * m;
      hexes.push({ x: cx + Math.cos(a) * d * 1.22, y: cy + Math.sin(a) * d * .94, r: 25 * (.72 + (i % 3) * .22), dbl: i % 3 === 0, d: .35 + (i % 5) * .14 });
    }
    const nn = W < 640 ? 34 : 58;
    for (let i = 0; i < nn; i++) {
      const a = i / nn * Math.PI * 2 + ((i * 19) % 11) * .07, f = .2 + ((i * 53) % 100) / 110;
      nodes.push({ x: cx + Math.cos(a) * sx * f, y: cy + Math.sin(a) * sy * f, type: i % 5 === 0 ? "dia" : i % 3 === 0 ? "via" : "pad", s: i % 5 === 0 ? 5.5 : 3.2, d: .45 + (i % 4) * .18 });
    }
    for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
      const dist = Math.hypot(nodes[i].x - nodes[j].x, nodes[i].y - nodes[j].y);
      if (dist > 42 && dist < 140 && (i + j) % 3 === 0) edges.push({ a: nodes[i], b: nodes[j] });
    }
    for (let i = 0; i < Math.min(16, edges.length); i++) pulses.push({ e: edges[(i * 3) % edges.length], t: (i * .13) % 1, v: .0025 + (i % 4) * .0007 });
    ["0110101001101101", "1101001101011001", "0011101011010100", "1010110100101110", "SHA-256 // 0x9F4B2C", "TLS_AES_256_GCM_SHA384", "PKT_HDR // SYN_ACK_VERIFIED", "ARGON2ID // m=65536,t=3"]
      .forEach((t, i) => notes.push({ t, x: cx + (i % 2 ? 1 : -1) * (170 + ((i * 53) % 210)), y: cy - 210 + i * 50, p: i * .8, d: .3 + (i % 3) * .15 }));
  }
  function hex(x, y, r) { ctx.beginPath(); for (let k = 0; k < 6; k++) { const a = Math.PI / 3 * k - Math.PI / 6; k ? ctx.lineTo(x + r * Math.cos(a), y + r * Math.sin(a)) : ctx.moveTo(x + r * Math.cos(a), y + r * Math.sin(a)); } ctx.closePath(); ctx.stroke(); }
  const near = (x, y) => { const d = Math.hypot(mouse.x - x, mouse.y - y); return d < 170 ? 1 - d / 170 : 0; };

  function frame() {
    if (root.hidden) { running = false; return; }
    tick++; ctx.clearRect(0, 0, W, H);
    mouse.ox += (mouse.tx - mouse.ox) * .06; mouse.oy += (mouse.ty - mouse.oy) * .06;
    orbs.forEach(o => {
      ctx.save(); ctx.translate(o.x + mouse.ox * o.d, o.y + mouse.oy * o.d); ctx.rotate(tick * o.s);
      ctx.strokeStyle = `rgba(${G},.11)`; ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(0, 0, o.r, 0, 7); ctx.stroke();
      for (let t = 0; t < o.t; t++) { const a = t / o.t * Math.PI * 2, mj = t % 6 === 0; ctx.strokeStyle = `rgba(${G},${mj ? .2 : .09})`; ctx.beginPath(); ctx.moveTo(Math.cos(a) * (o.r - (mj ? 6 : 3)), Math.sin(a) * (o.r - (mj ? 6 : 3))); ctx.lineTo(Math.cos(a) * (o.r + (mj ? 2 : 0)), Math.sin(a) * (o.r + (mj ? 2 : 0))); ctx.stroke(); }
      ctx.restore();
    });
    hexes.forEach(h => { const x = h.x + mouse.ox * h.d, y = h.y + mouse.oy * h.d, b = near(x, y) * .18; ctx.strokeStyle = `rgba(${G},${.1 + b})`; hex(x, y, h.r); if (h.dbl) { ctx.strokeStyle = `rgba(${G},${.065 + b * .8})`; hex(x, y, h.r * .66); } });
    edges.forEach(e => { const ax = e.a.x + mouse.ox * e.a.d, ay = e.a.y + mouse.oy * e.a.d, bx = e.b.x + mouse.ox * e.b.d, by = e.b.y + mouse.oy * e.b.d; ctx.strokeStyle = `rgba(${G},${.13 + near((ax + bx) / 2, (ay + by) / 2) * .22})`; ctx.beginPath(); ctx.moveTo(ax, ay); ctx.lineTo(ax + (bx - ax) * .55, ay); ctx.lineTo(bx, by); ctx.stroke(); });
    pulses.forEach(p => { p.t = (p.t + p.v) % 1; const e = p.e, ax = e.a.x + mouse.ox * e.a.d, ay = e.a.y + mouse.oy * e.a.d, bx = e.b.x + mouse.ox * e.b.d, by = e.b.y + mouse.oy * e.b.d, ex = ax + (bx - ax) * .55; let x, y; if (p.t < .5) { x = ax + (ex - ax) * p.t * 2; y = ay; } else { const l = (p.t - .5) * 2; x = ex + (bx - ex) * l; y = ay + (by - ay) * l; } ctx.fillStyle = `rgba(${G},.36)`; ctx.beginPath(); ctx.arc(x, y, 2.1, 0, 7); ctx.fill(); });
    for (let i = waves.length - 1; i >= 0; i--) { const w = waves[i]; w.r += 6.5; const a = Math.max(0, .42 * (1 - w.r / w.max)); ctx.strokeStyle = `rgba(${G},${a})`; ctx.lineWidth = 1.6; ctx.beginPath(); ctx.arc(w.x, w.y, w.r, 0, 7); ctx.stroke(); if (w.r >= w.max) waves.splice(i, 1); }
    nodes.forEach(n => {
      const x = n.x + mouse.ox * n.d, y = n.y + mouse.oy * n.d, k = near(x, y);
      let sb = 0; waves.forEach(w => { const dd = Math.abs(Math.hypot(w.x - x, w.y - y) - w.r); if (dd < 28) sb = Math.max(sb, (1 - dd / 28) * .45); });
      if (k) { ctx.strokeStyle = `rgba(${G},${k * .24})`; ctx.lineWidth = .9; ctx.beginPath(); ctx.moveTo(mouse.x, mouse.y); ctx.lineTo(x, y); ctx.stroke(); }
      const b = Math.max(k * .38, sb); ctx.strokeStyle = `rgba(${G},${.2 + b})`; ctx.fillStyle = `rgba(${G},${.16 + b})`; ctx.lineWidth = 1.1;
      if (n.type === "dia") { ctx.beginPath(); ctx.moveTo(x, y - n.s); ctx.lineTo(x + n.s, y); ctx.lineTo(x, y + n.s); ctx.lineTo(x - n.s, y); ctx.closePath(); ctx.fill(); ctx.stroke(); }
      else if (n.type === "via") { ctx.beginPath(); ctx.arc(x, y, n.s, 0, 7); ctx.stroke(); ctx.beginPath(); ctx.arc(x, y, 1.3, 0, 7); ctx.fill(); }
      else { ctx.beginPath(); ctx.arc(x, y, 1.9 + b * 2, 0, 7); ctx.fill(); }
    });
    ctx.font = '10px ui-monospace,Menlo,monospace';
    notes.forEach(n => { const x = n.x + Math.sin(tick * .008 + n.p) * 8 + mouse.ox * n.d, y = n.y + Math.cos(tick * .006 + n.p) * 5 + mouse.oy * n.d; ctx.fillStyle = `rgba(${G},${.12 + near(x, y) * .18})`; ctx.fillText(n.t, x, y); });
    requestAnimationFrame(frame);
  }
  let running = false;
  function start() { if (running || root.hidden) return; running = true; build(); requestAnimationFrame(frame); }
  const pulse = (x, y, max) => waves.push({ x, y, r: 12, max: max || Math.max(W, H) * .75 });

  addEventListener("mousemove", e => { mouse.x = e.clientX; mouse.y = e.clientY; mouse.tx = (e.clientX / W - .5) * -30; mouse.ty = (e.clientY / H - .5) * -30; });
  addEventListener("click", e => { if (!root.hidden && !e.target.closest("form,button,a,input")) pulse(e.clientX, e.clientY); });
  addEventListener("resize", () => { if (running) build(); });
  const sp = document.getElementById("scanPulse"); if (sp) sp.onclick = () => pulse(W / 2, H * .48, Math.max(W, H) * .85);
  new MutationObserver(start).observe(root, { attributes: true, attributeFilter: ["hidden"] }); start();

  /* focus corners + password strength (bits of entropy, calculated in the browser) */
  const card = document.getElementById("loginForm"), pw = document.getElementById("lp"), out = document.getElementById("entText"), segs = [...document.querySelectorAll("#entBar i")];
  card.addEventListener("focusin", e => e.target.tagName === "INPUT" && card.classList.add("focused"));
  card.addEventListener("focusout", () => card.classList.remove("focused"));
  function meter() {
    const v = pw.value; let pool = 0;
    if (/[a-z]/.test(v)) pool += 26; if (/[A-Z]/.test(v)) pool += 26; if (/\d/.test(v)) pool += 10; if (/[^a-zA-Z0-9]/.test(v)) pool += 32;
    const bits = v ? Math.round(v.length * Math.log2(Math.max(pool, 10))) : 0;
    const lvl = !v ? 0 : bits >= 85 ? 4 : bits >= 60 ? 3 : bits >= 36 ? 2 : 1, lab = ["Waiting for input", "Weak", "Fair", "Good", "Strong"][lvl];
    out.textContent = `${bits} bits • ${lab}`; segs.forEach((s, i) => { s.className = i < lvl ? "on l" + lvl : ""; });
  }
  pw.addEventListener("input", meter);
  document.getElementById("demoFill").addEventListener("click", () => setTimeout(meter, 0));
  meter();
})();
