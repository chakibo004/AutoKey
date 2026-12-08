// app.js: turns REAL protocol events (from demo/web/server.py) into animations.
// Every visual change below is triggered by an event emitted by the car, the
// phone or the attacker process. Nothing is faked.
"use strict";

const ATTACKS = [
  { n: 1, label: "Replay" },
  { n: 2, label: "Flip one bit" },
  { n: 3, label: "Forge, own key" },
  { n: 4, label: "Stolen key, expired" },
  { n: 5, label: "Impostor cert (MITM)" },
  { n: 6, label: "Claim account-5102", ca: true },
  { n: 7, label: "Impersonate the car", ca: true },
];
const shown = (n) => n;
// Show the start of a base64 field and its real size in bytes.
const bytesOf = (b64) => (b64.length * 3) / 4 - (b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0);
const short = (b64) => (b64 ? `${b64.slice(0, 16)}… ${bytesOf(b64)} B` : "");

// State the page keeps between events.
const ui = {
  pki: true,
  carFingerprint: null,
  packet: null,          // the packet element currently on screen
  pendingResult: null,   // car_result waits until its gates have been animated
  replyAtAttacker: false,
  swapGreeting: false,
  takeover: false,
};

// ---------------------------------------------------------------- connection
// Live mode: a websocket to demo/web/server.py.
// Replay mode (?replay=1): no processes at all. Each key press plays the next
// recorded segment of demo/web/recording.json for that same action.
const REPLAY = new URLSearchParams(location.search).has("replay");
let socket;
let recording = [];
let lastPlayed = -1;
let replayBusyUntil = 0;

async function loadRecording() {
  document.body.classList.add("replay");
  try { recording = (await (await fetch("/recording.json")).json()).segments || []; }
  catch { recording = []; }
  if (!recording.length) { toast("No recording found (demo/web/recording.json)"); return; }
  $("#phone-link").className = "dot on";
  playSegment(recording.findIndex((s) => s.action === "startup"));
}
const labelOf = (a) => `${a.action}:${a.command || a.n || ""}`;   // same label as server.py
function replayAction(action) {
  if (Date.now() < replayBusyUntil) { toast("Still playing the previous step."); return; }
  const label = labelOf(action);
  let i = recording.findIndex((s, k) => k > lastPlayed && s.action === label);
  if (i < 0) i = recording.findIndex((s) => s.action === label);
  if (i < 0) { toast(`"${label}" is not in the recording`); return; }
  playSegment(i);
}
function playSegment(i) {
  if (i < 0) return;
  lastPlayed = i;
  const events = recording[i].events;
  for (const ev of events) setTimeout(() => enqueue(ev), ev.dt * 1000);
  replayBusyUntil = Date.now() + (events.length ? events[events.length - 1].dt * 1000 : 0) + 300;
}

function connect() {
  if (REPLAY) { loadRecording(); return; }
  socket = new WebSocket(`ws://${location.host}/ws`);
  socket.onopen = () => $("#phone-link").className = "dot on";
  socket.onclose = () => { $("#phone-link").className = "dot bad"; setTimeout(connect, 1500); };
  socket.onmessage = (m) => enqueue(JSON.parse(m.data));
}
function send(action) {
  if (REPLAY) { replayAction(action); return; }
  if (!socket || socket.readyState !== 1) { toast("Not connected to the bridge"); return; }
  socket.send(JSON.stringify(action));
}

// Events arrive in bursts (a whole round trip takes ~50 ms). We play them one
// at a time so the audience can follow the packet.
const queue = [];
let playing = false;
function enqueue(event) { queue.push(event); if (!playing) play(); }
async function play() {
  playing = true;
  while (queue.length) {
    const event = queue.shift();
    try { await (handlers[event.event] || (() => {}))(event); } catch (e) { console.error(event, e); }
  }
  playing = false;
}

// ---------------------------------------------------------------- helpers
function setPki(on) {
  ui.pki = on;
  document.body.classList.toggle("pki-off", !on);   // hides attacks 6 and 7
  const b = $("#pki");
  b.className = `pki ${on ? "on" : "off"}`;
  $(".pki-state").textContent = on ? "ON" : "OFF";
  $("#ca").classList.toggle("offline", !on);
  $("#ca-status").textContent = on ? "Issues vehicle + owner certificates" : "Not consulted (--no-pki)";
}
function setSeq(next, last) {
  if (next != null) $("#phone-seq").textContent = `#${next}`;
  if (last != null) $("#car-seq").textContent = `#${last}`;
}
function showPairing(e) {
  const p = $("#phone-pairing");
  if (e.pki) { p.className = "pairing ok"; p.textContent = "✓ Car certificate verified: CN='AutoKey Vehicle CAR_001', signed by AutoKey Root CA"; }
  else { p.className = "pairing warn"; p.textContent = "⚠ No certificate: the car's key is trusted blindly (TOFU)"; }
}
function ensurePacketAtAttacker(text, kind) {
  if (ui.packet) return;
  ui.packet = makePacket(text, kind);
  place(ui.packet, P.attacker);
}
function commandOf(plaintext) {
  try { const c = JSON.parse(plaintext); return `${c.command} #${c.sequence_number}`; } catch { return "command"; }
}

// ---------------------------------------------------------------- handlers
const handlers = {
  async hello(e) {
    // Snapshot for a page opened after start-up: no animation, just the state.
    setPki(e.pki); setSeq(e.next_sequence, e.last_sequence);
    ui.carFingerprint = e.car_fingerprint;
    if (e.pairing) showPairing(e.pairing);
  },

  async pki_on() { setPki(true); caption("Certificates <b>ON</b>: restarting car + phone, pairing with CA-signed certificates…"); },
  async pki_off() { setPki(false); caption("Certificates <b>OFF</b> (--no-pki): restarting car + phone with bare keys (trust on first use)…", "bad"); },

  async car_listening(e) {
    ui.carFingerprint = e.fingerprint;
    car.reboot(); resetGates(); setSeq(null, 0);
    $("#takeover").classList.remove("show"); ui.takeover = false;
    term(`car up on :${e.port}  ${e.pki ? "PKI on" : "NO PKI"}  (counter reset to 0)`, "dim");
  },
  async proxy_listening(e) { term(`proxy listening on :${e.port}`, "dim"); },
  async attacker_saw_car_key(e) {
    term(`car credentials seen: fp ${e.fingerprint.slice(0, 16)}…  ${e.has_certificate ? "+ certificate" : "NO certificate"}`, "dim");
  },
  async attacker_greeted_phone(e) { ui.swapGreeting = e.swapped; },

  async phone_paired(e) {
    const cert = makePacket(ui.swapGreeting ? "attacker's key" : e.pki ? "vehicle certificate ✓" : "bare vehicle key", ui.swapGreeting ? "evil" : "cert");
    place(cert, P.attacker);
    await moveAlong(cert, ROUTE_ATTACKER_TO_PHONE, 1500);
    await fadeOut(cert);
    showPairing(e);
    setSeq(e.next_sequence, null);
    $("#phone-reply").className = "reply"; $("#phone-reply").textContent = "Paired. Ready.";
    caption(e.pki ? "Paired. The phone verified the car's certificate against <b>AutoKey Root CA</b>." : "Paired <b>without</b> certificates: the phone believes whatever key arrives.", e.pki ? "ok" : "bad");
  },
  async phone_pairing_failed(e) {
    const cert = makePacket("impostor certificate", "evil");
    place(cert, P.attacker);
    await moveAlong(cert, [P.laneR, P.laneL, [520, 380]], 1300);
    shatter(cert); glitch();
    const p = $("#phone-pairing");
    p.className = "pairing bad"; p.textContent = e.reason;
    $("#phone-reply").className = "reply bad";
    $("#phone-reply").innerHTML = `<span class="big">PAIRING STOPPED</span>Presented CN: '${escapeHtml(e.presented_cn || "?")}'`;
    caption(`Blocked at pairing: <b>${escapeHtml(e.reason)}</b>`, "bad");
    await sleep(1800);
  },
  async swap_armed(e) {
    term("> attack 5: impostor-certificate swap ARMED", "warn");
    term(`  attacker key fp ${e.attacker_fingerprint.slice(0, 16)}…`, "warn");
    document.querySelector('[data-attack="5"]').classList.add("armed");
    caption("Attack 5 armed: the next pairing gets the attacker's <b>self-signed</b> certificate.");
  },
  async swap_disarmed() { term("swap disarmed: next pairing is honest", "dim"); document.querySelector('[data-attack="5"]').classList.remove("armed"); },
  async scene(e) { caption(escapeHtml(e.note)); },

  // ----- an honest command from the phone
  async packet_sent(e) {
    resetGates();
    ui.replyAtAttacker = false;
    $("#phone-reply").className = "reply"; $("#phone-reply").textContent = `Sending ${commandOf(e.plaintext)}…`;
    await fadeOut(ui.packet, 150);
    ui.packet = makePacket(`🔒 ${commandOf(e.plaintext)}`);
    place(ui.packet, P.phone);
    if (armor.active) {
      // Chapter 2: the real packet waits here while each step is explained.
      await armor.setData(e);
      await armor.reach(6);
    } else {
      caption(`Phone sends <b>${commandOf(e.plaintext)}</b>: signed (RSA-PSS), encrypted (AES-256-GCM), key wrapped (RSA-OAEP).`);
    }
    await moveAlong(ui.packet, ROUTE_PHONE_TO_ATTACKER, 1100);
  },
  async packet_captured(e) {
    term("> captured packet phone → car", "hl");
    term(`  wrapped key ${short(e.packet.encrypted_session_key)}`);
    term(`  nonce       ${e.packet.nonce}`);
    term(`  ciphertext  ${short(e.packet.ciphertext)}`);
    term(`  tag         ${e.packet.tag}`);
    term("  command     ████████ unreadable", "dim");
    await sleep(500);
  },

  // ----- attacks launched from the attacker's laptop
  async attack_started(e) {
    resetGates();
    term(`> attack ${shown(e.attack)}: ${e.title}`, "warn");
    if (e.attack >= 6) return;   // CA attacks: handled in ca_refused / ca_issued
    if (e.packet) term(`  ciphertext  ${short(e.packet.ciphertext)}`, "dim");
    caption(`Attack ${shown(e.attack)}: <b>${escapeHtml(e.title)}</b>`);
    await fadeOut(ui.packet, 150);
    ui.packet = makePacket(`☠ attack ${shown(e.attack)}`, "evil");
    place(ui.packet, P.attacker);
    await ui.packet.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 300 }).finished;
  },
  async attack_unavailable(e) { term(`! ${e.reason}`, "bad"); toast(e.reason); },
  async attack_result(e) {
    // The car's status-only reply goes back to the attacker, not the phone.
    const r = makePacket(e.accepted ? "accepted" : "status: rejected", "status");
    place(r, P.car);
    await moveAlong(r, [P.attackerOut, P.attacker], 1400);
    await fadeOut(r);
    term(`  car replied: ${e.accepted ? "ACCEPTED" : "rejected (" + e.step_failed + ")"}`, e.accepted ? "bad" : "dim");
  },

  async ca_refused(e) {
    const req = makePacket(`☠ CSR (attack ${shown(e.attack)})`, "evil");
    place(req, P.attacker);
    caption(`Attack ${shown(e.attack)}: the attacker asks the manufacturer CA for a certificate…`);
    await moveAlong(req, [P.ca], 900);
    shatter(req);
    $("#ca").classList.add("refuse");
    $("#ca-status").textContent = e.reason;
    term(`  CA refused: ${e.reason}`, "bad");
    caption(`<b>Refused by AutoKey Root CA:</b> ${escapeHtml(e.reason)}. It never reaches the car.`, "bad");
    await sleep(2500);
    $("#ca").classList.remove("refuse");
    $("#ca-status").textContent = ui.pki ? "Issues vehicle + owner certificates" : "Not consulted (--no-pki)";
  },
  async ca_issued(e) { term(`  CA ISSUED ${e.cn} (policy broken!)`, "bad"); caption(`The CA issued <b>${escapeHtml(e.cn)}</b>`, "bad"); },

  // ----- the car's decision
  async car_result(e) {
    ui.pendingResult = e;
    ensurePacketAtAttacker("packet", "");
    await moveAlong(ui.packet, [P.attackerOut], 900);
  },
  async gate_passed(e) {
    await moveAlong(ui.packet, [[gateX(e.gate) - 10, GATE_Y]], 700);
    setGate(e.gate, "pass");
    if (e.gate === 4) await finishResult();
  },
  async gate_failed(e) {
    await moveAlong(ui.packet, [[gateX(e.gate) + 30, GATE_Y]], 700);
    setGate(e.gate, "fail");
    shatter(ui.packet); ui.packet = null;
    caption(`Rejected at gate ${e.gate + 1} (${GATES[e.gate].name}): <b>${escapeHtml(e.reason)}</b>`, "bad");
    setSeq(null, ui.pendingResult && ui.pendingResult.last_sequence);
    await sleep(900);
  },

  // ----- attack 5 with certificates OFF: the middleman reads everything
  async takeover(e) {
    ui.takeover = true;
    glitch();
    ui.packet.classList.add("evil");
    ui.packet.textContent = "re-wrapped for the car";
    $("#tk-body").textContent =
      `The phone wrapped the session key\nfor the ATTACKER's key. Decrypted:\n\n${JSON.stringify(e.command, null, 2)}\n\nsession key ${e.session_key.slice(0, 32)}…\n\nRe-wrapping with the real vehicle key\nand forwarding. Nobody notices.`;
    $("#takeover").classList.add("show");
    caption(`<b>MITM:</b> the attacker decrypted <b>${e.command.command} #${e.command.sequence_number}</b>. Without certificates the phone used the attacker's key.`, "bad");
    await sleep(2200);
  },
  async takeover_reply(e) {
    const r = makePacket("reply", "reply");
    place(r, P.car);
    await moveAlong(r, [P.attackerOut, P.attacker], 1100);
    r.classList.replace("reply", "evil"); r.textContent = "re-signed by attacker";
    ui.packet = null;
    ui.replyPacket = r;
    ui.replyAtAttacker = true;
    $("#tk-body").textContent += `\n\nCar replied ${e.response.status}.\nRe-signed with attacker key ${e.attacker_fingerprint.slice(0, 16)}…`;
    glitch();
    await sleep(900);
  },

  // ----- the reply reaches the phone
  async phone_reply_opened(e) {
    if (armor.active) { armor.setReply(e); await armor.reach(7); }
    let r;
    if (ui.replyAtAttacker && ui.replyPacket) { r = ui.replyPacket; ui.replyPacket = null; }
    else {
      r = makePacket(`✓ ${e.status}`, "reply");
      place(r, P.car);
      await moveAlong(r, [P.attackerOut, P.attacker], 1300);
    }
    await moveAlong(r, ROUTE_ATTACKER_TO_PHONE, 1300);
    await fadeOut(r);
    const mismatch = ui.carFingerprint && e.signer_fingerprint !== ui.carFingerprint;
    const box = $("#phone-reply");
    box.className = "reply ok";
    box.innerHTML = `<span class="big">✓ ${escapeHtml(e.status)}</span>${escapeHtml(e.command)} #${e.sequence} · ${escapeHtml(e.details)}<br>`
      + `<span class="fp ${mismatch ? "mismatch" : ""}">reply signed by key ${e.signer_fingerprint.slice(0, 16)}…<br>`
      + (mismatch ? `≠ real car ${ui.carFingerprint.slice(0, 16)}…  (phone can't tell!)` : "= the real car's key ✓") + "</span>";
    if (mismatch) caption("The owner sees <b>SUCCESS</b>, but the reply was signed by the <b>attacker's</b> key. Invisible MITM.", "bad");
  },
  async phone_result(e) {
    setSeq(e.next_sequence, null);
    if (!e.accepted) {
      const box = $("#phone-reply");
      box.className = "reply bad";
      box.innerHTML = `<span class="big">✗ REJECTED</span>${escapeHtml(e.reason)}`;
    }
  },

  async attack5_blocked(e) { term(`  phone refused the impostor certificate`, "dim"); },
  async recovered() { caption("Swap disarmed, phone paired again with the real car."); },
  async ui_error(e) { toast(e.message); caption(escapeHtml(e.message), "bad"); },
  async busy(e) { toast(e.note); },
  async action_started() { $("#pki").classList.add("busy"); },
  async action_done(e) { $("#pki").classList.remove("busy"); setPki(e.pki); setSeq(e.next_sequence, e.last_sequence); },
  async ready(e) { setPki(e.pki); setSeq(e.next_sequence, e.last_sequence); },
};

// Called after the 5th gate turns green: the car executes the command.
async function finishResult() {
  const r = ui.pendingResult;
  await moveAlong(ui.packet, [P.car], 900);
  await fadeOut(ui.packet); ui.packet = null;
  setSeq(null, r.last_sequence);
  if (r.accepted) {
    caption(ui.takeover
      ? `The car accepted <b>${r.command} #${r.sequence}</b>: it was really signed by the owner, but the attacker read it.`
      : `All five checks passed: <b>${r.command} #${r.sequence}</b> executed.`, ui.takeover ? "bad" : "ok");
    await car.act(r.command);
  }
}

// ---------------------------------------------------------------- controls
function phoneCommand(cmd) {
  const b = document.querySelector(`[data-cmd="${cmd}"]`);
  b.classList.add("press"); setTimeout(() => b.classList.remove("press"), 150);
  send({ action: "phone", command: cmd });
}
function attack(n) {
  if (!ui.pki && n >= 6) { toast("Attacks 6 and 7 target the certificate authority: turn certificates ON (P) first."); return; }
  send({ action: "attack", n });
}

function buildMenu() {
  const menu = $("#attack-menu");
  for (const a of ATTACKS) {
    const b = document.createElement("button");
    b.dataset.attack = a.n;
    if (a.ca) b.dataset.ca = "1";
    b.innerHTML = `<b>${a.key || a.n}</b>${a.label}`;
    b.onclick = () => attack(a.n);
    menu.appendChild(b);
  }
}

document.querySelectorAll("[data-cmd]").forEach((b) => (b.onclick = () => phoneCommand(b.dataset.cmd)));
$("#pki").onclick = () => send({ action: "pki" });

document.addEventListener("keydown", (e) => {
  const k = e.key.toLowerCase();
  if (k === "f") { document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen(); return; }
  if (k === "u") phoneCommand("UNLOCK");
  else if (k === "l") phoneCommand("LOCK");
  else if (k === "s") phoneCommand("START");
  else if (k === "p") send({ action: "pki" });
  else if (k === "r") send({ action: "reset" });
  else if (["1", "2", "3", "4", "5", "6", "7"].includes(k)) attack(Number(k));
});

fitStage();
startSky();
buildGates();
buildMenu();
setPki(true);
showSlide(0);
connect();
