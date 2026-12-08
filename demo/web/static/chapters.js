// chapters.js: the talk structure. Space / → = next, ← = back.
// Cards are plain HTML over the live scene. "live" slides hide the card so the
// real demo is visible. The Armor walkthrough holds the REAL packet at the
// phone and explains one protection step per key press, using its real values.
"use strict";

const TEAM = ["Chakib Heraoui", "Nour El Houda Hani", "Md Faiyaj Ahmed Limon", "Salma Benlemlih Banane", "Tianmu Yang"];

const SLIDES = [
  // Demo only: the slides live in the team's presentation, this page is just the live demo.
  { kind: "live", caption: "Live demo: real car, phone and attacker over TCP. <b>U</b> unlock · attacks <b>1–7</b> · <b>P</b> certificates ON/OFF" },
];

// ---------------------------------------------------------------- armor walkthrough
// Each step is highlighted on a key press. The packet waits at the phone until
// step 6 is done, and the reply waits until step 8.
const ARMOR_STEPS = [
  { title: "Format the command", algo: "JSON", tag: "{ }" },
  { title: "Hash the exact bytes", algo: "SHA-256", tag: "#" },
  { title: "Sign with the owner private key", algo: "RSA-PSS", tag: "✍" },
  { title: "Pack payload + signature", algo: "length ‖ payload ‖ signature", tag: "▤" },
  { title: "Encrypt with a fresh session key + nonce", algo: "AES-256-GCM", tag: "🔒" },
  { title: "Wrap the session key for the car", algo: "RSA-OAEP", tag: "🔑" },
  { title: "The car runs its five checks", algo: "unwrap · tag · signature · counter · time", tag: "⛨" },
  { title: "Signed + encrypted reply", algo: "vehicle RSA-PSS · same key, NEW nonce", tag: "↩" },
];

const armor = {
  active: false,
  step: -1,
  data: null,
  waiters: [],
  // Resolve once the presenter has advanced to at least step n (always, if inactive).
  reach(n) {
    if (!this.active || this.step >= n) return Promise.resolve();
    return new Promise((resolve) => this.waiters.push({ n, resolve }));
  },
  release() {
    this.waiters = this.waiters.filter((w) => (this.step >= w.n || !this.active ? (w.resolve(), false) : true));
  },
  start() {
    this.active = true; this.step = -1; this.data = null;
    $("#armor").classList.add("show");
    this.render();
    caption("Watch one real UNLOCK. Press <b>Space</b> for each protection step.");
    phoneCommand("UNLOCK");
  },
  stop() { this.active = false; $("#armor").classList.remove("show"); this.release(); },
  advance() { this.step++; this.render(); this.release(); },
  done() { return this.step >= ARMOR_STEPS.length - 1; },
  async setData(e) {
    const bytes = new TextEncoder().encode(e.plaintext || "");
    const digest = await crypto.subtle.digest("SHA-256", bytes);   // same bytes the phone signed
    this.data = { ...e, payloadBytes: bytes.length,
      sha256: [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("") };
    this.render();
  },
  setReply(e) { this.data = { ...(this.data || {}), reply: e }; this.render(); },
  value(i) {
    const d = this.data;
    if (!d) return "waiting for the phone…";
    const k = d.packet || {};
    switch (i) {
      case 0: return d.plaintext;
      case 1: return `${d.sha256}`;
      case 2: return `${(d.signature || "").slice(0, 48)}…  (${d.signature_bytes} B)`;
      case 3: return `4 B length ‖ ${d.payloadBytes} B payload ‖ ${d.signature_bytes} B signature = ${4 + d.payloadBytes + d.signature_bytes} B`;
      case 4: return `session key ${(d.session_key || "").slice(0, 24)}…  nonce ${k.nonce}\nciphertext ${bytesOf(k.ciphertext)} B · tag ${k.tag}`;
      case 5: return `wrapped key ${k.encrypted_session_key.slice(0, 32)}…  (${bytesOf(k.encrypted_session_key)} B)\nOnly these 4 fields go on the wire.`;
      case 6: return "Watch the gates.";
      case 7: return d.reply
        ? `${d.reply.status} · ${d.reply.command} #${d.reply.sequence} · signed by the car\nreply nonce ${d.reply.reply_nonce.slice(0, 8)}… ≠ command nonce ${k.nonce.slice(0, 8)}…`
        : "waiting for the car…";
    }
    return "";
  },
  render() {
    const box = $("#armor-steps");
    box.innerHTML = ARMOR_STEPS.map((s, i) => `
      <div class="astep ${i < this.step ? "done" : i === this.step ? "now" : ""}">
        <div class="atag">${s.tag}</div>
        <div class="abody"><div class="atitle">${i + 1} · ${s.title} <span>${s.algo}</span></div>
        ${i <= this.step ? `<pre class="aval">${escapeHtml(this.value(i))}</pre>` : ""}</div>
      </div>`).join("");
    // The panel steps aside while the packet travels and the gates work.
    $("#armor").classList.toggle("aside", this.step >= 6);
    if (this.step === 6) caption("Step 7 · The car runs its five checks: <b>unwrap → GCM tag → signature → counter → 30 s window</b>.");
    if (this.step === 7) caption(`Step 8 · Reply: <b>${escapeHtml(this.value(7)).replace("\n", "<br>")}</b>`, "ok");
    if (ui.packet && this.step >= 0 && this.step <= 5) {
      ui.packet.textContent = `${ARMOR_STEPS[this.step].tag} ${ARMOR_STEPS[this.step].algo}`;
      ui.packet.animate([{ scale: 1 }, { scale: 1.35 }, { scale: 1 }], { duration: 500 });
    }
  },
};

// ---------------------------------------------------------------- navigation
let slide = 0;

function cardVisible() { return SLIDES[slide].kind === "card"; }

function showSlide(i) {
  if (SLIDES[slide].kind === "armor" && i !== slide) armor.stop();
  slide = Math.max(0, Math.min(SLIDES.length - 1, i));
  const s = SLIDES[slide];
  const card = $("#card");
  if (s.kind === "card") {
    $("#card-body").innerHTML = s.html;
    $("#card-body").classList.toggle("center", slide === 0);
    card.classList.add("show");
  } else {
    card.classList.remove("show");
    if (s.kind === "live") caption(s.caption);
    if (s.kind === "armor") armor.start();
  }
  $("#progress").textContent = `${slide + 1} / ${SLIDES.length}`;
}

function nextSlide() {
  if (SLIDES[slide].kind === "armor" && !armor.done()) { armor.advance(); return; }
  showSlide(slide + 1);
}
function prevSlide() { showSlide(slide - 1); }
