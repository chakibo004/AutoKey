// scene.js: everything VISUAL. It has no knowledge of the protocol.
// app.js decides WHAT happened (from real events); this file decides how it looks.
"use strict";

const $ = (sel) => document.querySelector(sel);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- stage scale
// The page is designed for 1920x1080 and scaled to fit any window/projector.
function fitStage() {
  const s = Math.min(window.innerWidth / 1920, window.innerHeight / 1080);
  const stage = $("#stage");
  stage.style.transform = `scale(${s})`;
  stage.style.left = `${(window.innerWidth - 1920 * s) / 2}px`;
  stage.style.top = `${(window.innerHeight - 1080 * s) / 2}px`;
}
window.addEventListener("resize", fitStage);

// ---------------------------------------------------------------- background
// Rain streaks + blurred city lights + a skyline silhouette. Pure decoration.
function startSky() {
  const canvas = $("#sky");
  const ctx = canvas.getContext("2d");
  let w, h, drops, lights, skyline;
  function reset() {
    w = canvas.width = window.innerWidth;
    h = canvas.height = window.innerHeight;
    drops = Array.from({ length: 160 }, () => ({ x: Math.random() * w, y: Math.random() * h, v: 6 + Math.random() * 10, l: 10 + Math.random() * 18 }));
    const colors = ["41,224,255", "255,59,92", "181,107,255", "255,179,71"];
    lights = Array.from({ length: 40 }, () => ({ x: Math.random() * w, y: h * (0.45 + Math.random() * 0.5), r: 20 + Math.random() * 60,
      c: colors[Math.floor(Math.random() * colors.length)], a: 0.03 + Math.random() * 0.07, p: Math.random() * 6 }));
    skyline = [];
    for (let x = 0; x < w; x += 30 + Math.random() * 60) skyline.push({ x, bw: 30 + Math.random() * 70, bh: h * (0.08 + Math.random() * 0.22) });
  }
  function frame(t) {
    const g = ctx.createLinearGradient(0, 0, 0, h);
    g.addColorStop(0, "#03050b"); g.addColorStop(1, "#0a1022");
    ctx.fillStyle = g; ctx.fillRect(0, 0, w, h);
    for (const l of lights) {
      const a = l.a * (0.7 + 0.3 * Math.sin(t / 900 + l.p));
      const rg = ctx.createRadialGradient(l.x, l.y, 0, l.x, l.y, l.r);
      rg.addColorStop(0, `rgba(${l.c},${a})`); rg.addColorStop(1, `rgba(${l.c},0)`);
      ctx.fillStyle = rg; ctx.beginPath(); ctx.arc(l.x, l.y, l.r, 0, 7); ctx.fill();
    }
    ctx.fillStyle = "rgba(5,8,16,0.9)";
    for (const b of skyline) ctx.fillRect(b.x, h - b.bh, b.bw, b.bh);
    ctx.strokeStyle = "rgba(150,190,255,0.16)"; ctx.lineWidth = 1; ctx.beginPath();
    for (const d of drops) {
      ctx.moveTo(d.x, d.y); ctx.lineTo(d.x - 2, d.y + d.l);
      d.y += d.v; if (d.y > h) { d.y = -20; d.x = Math.random() * w; }
    }
    ctx.stroke();
    requestAnimationFrame(frame);
  }
  window.addEventListener("resize", reset);
  reset(); requestAnimationFrame(frame);
}

// ---------------------------------------------------------------- gates
// One gate per real check in process_command, in the order the car runs them.
const GATES = [
  { name: "Unwrap", algo: "RSA-OAEP" },
  { name: "GCM tag", algo: "AES-GCM" },
  { name: "Signature", algo: "RSA-PSS" },
  { name: "Counter", algo: "sequence" },
  { name: "Time", algo: "≤ 30 s" },
];
// Packets come from the attacker (right) and move left, so gate 0 is rightmost.
const GATE_Y = 545;
const GATE_STEP = 90;
const gateLeft = (i) => 430 - 64 - i * GATE_STEP;
const gateX = (i) => 450 + 470 + gateLeft(i) + 32;

function buildGates() {
  const box = $("#gates");
  GATES.forEach((g, i) => {
    const el = document.createElement("div");
    el.className = "gate";
    el.id = `gate${i}`;
    el.style.left = `${gateLeft(i)}px`;
    el.innerHTML = `<div class="num">${i + 1}</div><div class="bar"></div><div class="label"><b>${g.name}</b>${g.algo}</div>`;
    box.appendChild(el);
  });
}
function resetGates() { GATES.forEach((_, i) => { $(`#gate${i}`).className = "gate"; }); }
function setGate(i, state) { $(`#gate${i}`).className = `gate ${state}`; }

// ---------------------------------------------------------------- key points
const P = {
  phone: [436, 430], laneL: [480, 252], laneR: [1320, 252], attacker: [1440, 330],
  attackerOut: [1350, GATE_Y], car: [690, GATE_Y], ca: [1160, 165], phoneScreen: [250, 470],
};
const ROUTE_PHONE_TO_ATTACKER = [P.phone, P.laneL, P.laneR, P.attacker];
const ROUTE_ATTACKER_TO_PHONE = [P.attacker, P.laneR, P.laneL, P.phone];

// ---------------------------------------------------------------- packets
function makePacket(text, kind = "") {
  const el = document.createElement("div");
  el.className = `packet ${kind}`;
  el.textContent = text;
  $("#stage").appendChild(el);
  return el;
}
const tf = ([x, y]) => `translate(${x}px, ${y}px) translate(-50%, -50%)`;
function place(el, point) { el.style.transform = tf(point); el._at = point; }

// Move an element along a list of points at a constant speed (px per second).
async function moveAlong(el, points, speed = 900) {
  const pts = el._at ? [el._at, ...points] : points;
  let total = 0;
  const lengths = [0];
  for (let i = 1; i < pts.length; i++) { total += Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]); lengths.push(total); }
  if (total < 1) { place(el, pts[pts.length - 1]); return; }
  const frames = pts.map((p, i) => ({ transform: tf(p), offset: lengths[i] / total }));
  const anim = el.animate(frames, { duration: (total / speed) * 1000, easing: "ease-in-out", fill: "forwards" });
  await anim.finished;
  place(el, pts[pts.length - 1]);
}

async function fadeOut(el, ms = 300) {
  if (!el) return;
  await el.animate([{ opacity: 1 }, { opacity: 0, transform: `${tf(el._at)} scale(0.4)` }], { duration: ms, fill: "forwards" }).finished;
  el.remove();
}

// Break a packet into shards at its current position.
function shatter(el) {
  const [x, y] = el._at;
  el.remove();
  for (let i = 0; i < 26; i++) {
    const s = document.createElement("div");
    s.className = "shard";
    $("#stage").appendChild(s);
    const a = Math.random() * Math.PI * 2, d = 60 + Math.random() * 160;
    s.animate([
      { transform: `translate(${x}px, ${y}px) rotate(0deg)`, opacity: 1 },
      { transform: `translate(${x + Math.cos(a) * d}px, ${y + Math.sin(a) * d}px) rotate(${Math.random() * 720}deg) scale(.3)`, opacity: 0 },
    ], { duration: 900 + Math.random() * 500, easing: "cubic-bezier(.1,.7,.3,1)", fill: "forwards" }).finished.then(() => s.remove());
  }
}

// ---------------------------------------------------------------- the car
const car = {
  locked: true, running: false,
  async flash(times = 2) {
    const beams = $("#beams");
    for (let i = 0; i < times; i++) {
      await beams.animate([{ opacity: 0 }, { opacity: 1 }, { opacity: 0 }], { duration: 380 }).finished;
    }
  },
  setLocked(locked) { this.locked = locked; $("#lock").classList.toggle("open", !locked); this.label(); },
  setRunning(on) { this.running = on; $("#engine-glow").classList.toggle("running", on); this.label(); },
  label() {
    const text = `${this.locked ? "Locked" : "Unlocked"} · engine ${this.running ? "running" : "off"}`;
    $("#car-state").textContent = text;
    $("#phone-car-state").textContent = text;
  },
  async act(command) {
    if (command === "UNLOCK") { this.setLocked(false); await this.flash(2); }
    else if (command === "LOCK") { this.setLocked(true); this.setRunning(false); await this.flash(1); }
    else if (command === "START") { this.setRunning(true); await this.flash(1); }
  },
  reboot() {
    const el = $("#car"); el.classList.remove("reboot"); void el.getBBox(); el.classList.add("reboot");
    this.setLocked(true); this.setRunning(false);
  },
};

// ---------------------------------------------------------------- text helpers
function caption(html, mood = "") {
  const c = $("#caption");
  c.className = mood;
  $("#caption-text").innerHTML = html;
}
let toastTimer;
function toast(text) {
  const t = $("#toast");
  t.textContent = text; t.classList.add("show");
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove("show"), 4000);
}
function term(text, cls = "") {
  const body = $("#term");
  const line = document.createElement("div");
  line.className = cls; line.textContent = text;
  body.appendChild(line);
  while (body.children.length > 22) body.firstChild.remove();
}
function glitch() { const g = $("#glitch"); g.classList.remove("on"); void g.offsetWidth; g.classList.add("on"); }
function escapeHtml(s) { return String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])); }
