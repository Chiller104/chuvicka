'use strict';
// Verejné MQTT servery slúžia iba na nájdenie zariadení a výmenu WebRTC údajov.
// Správy sú šifrované kľúčom z kódu; obraz a zvuk idú priamo medzi zariadeniami.
const BROKERS = window.CHUVICKA_BROKERS || ['wss://broker.emqx.io:8084/mqtt', 'wss://broker.hivemq.com:8884/mqtt'];
const ICE = { iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }] };
const ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
const TRY_MS = 12000, ALARM_MS = 15000;

const $ = id => document.getElementById(id);
const show = page => ['home', 'find', 'host', 'view'].forEach(p => { $(p).hidden = p !== page; });
const text = (id, t) => { $(id).textContent = t || ''; $(id).hidden = !t; };
const store = {
  get(k) { try { return localStorage.getItem('chuvicka.' + k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem('chuvicka.' + k, v); } catch { /* súkromný režim */ } },
};
const rid = () => [...crypto.getRandomValues(new Uint8Array(12))].map(b => b.toString(16).padStart(2, '0')).join('');
const me = rid();
const time = () => new Date().toLocaleTimeString('sk-SK', { hour: '2-digit', minute: '2-digit', second: '2-digit' });

/* ---------- názov zariadenia ---------- */
async function defaultName() {
  const ua = navigator.userAgent;
  const browser = /CriOS|Chrome\//.test(ua) && !/Edg/.test(ua) ? 'Chrome' : /Edg/.test(ua) ? 'Edge'
    : /FxiOS|Firefox/.test(ua) ? 'Firefox' : /Safari/.test(ua) ? 'Safari' : '';
  let dev = 'Zariadenie';
  if (/iPhone/.test(ua)) dev = 'Apple iPhone';
  // iPad sa v prehliadači hlási ako Mac, prezradí ho dotyková obrazovka
  else if (/iPad/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) dev = 'Apple iPad';
  else if (/Macintosh/.test(ua)) dev = 'Apple Mac';
  else if (/Android/.test(ua)) {
    dev = 'Android';
    try { dev = (await navigator.userAgentData.getHighEntropyValues(['model'])).model || dev; } catch { /* nepodporované */ }
  } else if (/Windows/.test(ua)) dev = 'Windows PC';
  else if (/Linux/.test(ua)) dev = 'Linux PC';
  return (dev + ' ' + browser).trim();
}

/* ---------- kód a šifrovaná signalizácia ---------- */
function makeCode() {
  let s = '';
  while (s.length < 8) {
    const b = crypto.getRandomValues(new Uint8Array(1))[0] & 31;
    if (b < ALPHABET.length) s += ALPHABET[b];
  }
  return s;
}
const cleanCode = s => s.toUpperCase().replace(/[^A-Z0-9]/g, '');
const prettyCode = c => c.slice(0, 4) + '-' + c.slice(4);

class Signal {
  async open(code, onMessage) {
    const enc = new TextEncoder();
    const base = await crypto.subtle.importKey('raw', enc.encode(code), 'PBKDF2', false, ['deriveBits']);
    const bits = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('chuvicka-v1'), iterations: 300000 }, base, 512));
    this.key = await crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']);
    this.topic = 'chuvicka/' + [...bits.slice(32, 48)].map(b => b.toString(16).padStart(2, '0')).join('');
    this.seen = new Set();
    if (this.closed) return;
    this.clients = BROKERS.map(url => {
      const c = mqtt.connect(url, { clientId: 'chuv_' + rid(), reconnectPeriod: 3000, connectTimeout: 8000, keepalive: 30, clean: true });
      c.on('connect', () => c.subscribe(this.topic, () => this.onOnline && this.onOnline()));
      c.on('error', () => {});
      c.on('message', (_, data) => this.receive(new Uint8Array(data), onMessage));
      return c;
    });
  }
  get online() { return !!this.clients && this.clients.some(c => c.connected); }
  async receive(data, onMessage) {
    let m;
    try {
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.slice(0, 12) }, this.key, data.slice(12));
      m = JSON.parse(new TextDecoder().decode(plain));
    } catch { return; } // cudzia alebo poškodená správa
    if (this.closed || m.from === me || (m.to && m.to !== me) || this.seen.has(m.id)) return;
    this.seen.add(m.id); // tá istá správa príde z oboch serverov
    if (this.seen.size > 2000) this.seen.delete(this.seen.values().next().value);
    onMessage(m);
  }
  async send(m) {
    if (!this.clients || this.closed) return;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const body = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, this.key,
      new TextEncoder().encode(JSON.stringify({ ...m, from: me, id: rid() }))));
    const out = new Uint8Array(12 + body.length);
    out.set(iv); out.set(body, 12);
    this.clients.forEach(c => { if (c.connected) c.publish(this.topic, out); });
  }
  close() { this.closed = true; (this.clients || []).forEach(c => c.end(true)); }
}

// Kandidáti môžu doraziť skôr než popis spojenia, preto čakajú v rade.
function makePeer(sig, to, sid) {
  const pc = new RTCPeerConnection(ICE);
  const waiting = [];
  pc.onicecandidate = e => { if (e.candidate) sig.send({ type: 'ice', to, sid, c: e.candidate.toJSON() }); };
  return {
    pc, to, sid,
    async remote(desc) {
      await pc.setRemoteDescription(desc);
      while (waiting.length) await pc.addIceCandidate(waiting.shift()).catch(() => {});
    },
    ice(c) { if (pc.remoteDescription) pc.addIceCandidate(c).catch(() => {}); else waiting.push(c); },
  };
}

/* ---------- displej nech nezhasne ---------- */
let lock = null, wantLock = false;
async function keepAwake(on) {
  wantLock = on;
  try {
    if (on && navigator.wakeLock && document.visibilityState === 'visible') lock = await navigator.wakeLock.request('screen');
    else if (!on && lock) { await lock.release(); lock = null; }
  } catch { /* šetrenie batérie to môže odmietnuť */ }
}

// Čierny displej: stránka ostáva v popredí, takže kamera, mikrofón aj zvuk bežia ďalej.
let darkTimer;
function goDark(msg) {
  clearTimeout(darkTimer);
  $('darkText').textContent = msg + ' Ťuknutím ho rozsvietiš.';
  $('dark').className = '';
  $('dark').hidden = false;
  darkTimer = setTimeout(() => { $('dark').className = 'black'; }, 3000);
  const el = document.documentElement; // skryje aj lišty prehliadača, ak to zariadenie vie
  if (el.requestFullscreen) el.requestFullscreen().catch(() => {});
  else if (el.webkitRequestFullscreen) el.webkitRequestFullscreen();
}
function wake() {
  clearTimeout(darkTimer);
  if ($('dark').hidden) return; // nezrušiť celú obrazovku videa
  $('dark').hidden = true;
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
  else if (document.webkitFullscreenElement) document.webkitExitFullscreen();
}

/* ---------- KAMERA ---------- */
// Displej tabletu ako nočné svetlo, zapína sa z telefónu.
function setLight(h, on) {
  if (!!h.light === on) return;
  h.light = on;
  clearTimeout(darkTimer);
  if (on) { h.wasDark = !$('dark').hidden; $('darkText').textContent = ''; $('dark').className = 'light'; $('dark').hidden = false; }
  else if (h.wasDark) $('dark').className = 'black';
  else $('dark').hidden = true;
  sendState(h);
}
// Hlasitosť meria kamera. Telefón so stíšeným zvukom ju merať nevie a plač by prepásol.
const rmsDb = (a, s) => { // priemer od posledného merania v decibeloch
  const d = s.totalSamplesDuration - (a.dur || 0), e = s.totalAudioEnergy - (a.energy || 0);
  if (!(d > 0)) return null;
  a.dur = s.totalSamplesDuration; a.energy = s.totalAudioEnergy;
  return e > 0 ? Math.max(-99, 10 * Math.log10(e / d)) : -99;
};
async function sendLevels(h) {
  for (const p of h.peers.values()) {
    if (!p.ctl || p.ctl.readyState !== 'open') continue;
    let s;
    (await p.pc.getStats()).forEach(x => { if (x.type === 'media-source' && x.kind === 'audio') s = x; });
    if (!s) continue;
    if (p.srcId !== s.id) { p.srcId = s.id; p.meter = {}; } // nový mikrofón začína počítať odznova
    const db = rmsDb(p.meter, s);
    if (db !== null) {
      h.db = db;
      // úplná digitálna nula znamená nemý mikrofón, nie tichú izbu; raz ho skúsime spustiť znova
      if (db > -95) { h.silentAt = 0; }
      else if (!h.silentAt) h.silentAt = Date.now();
      else if (!h.retried && Date.now() - h.silentAt > 20000) { h.retried = true; recapture(h, ['audio']); }
      drawMic(h);
    }
    if (db !== null && p.ctl.readyState === 'open') p.ctl.send(JSON.stringify({ db: Math.round(db) }));
  }
}
function sendState(h) {
  const b = h.battery;
  const msg = JSON.stringify({ light: !!h.light, battery: b ? { level: Math.round(b.level * 100), charging: b.charging } : null });
  h.peers.forEach(p => { if (p.ctl && p.ctl.readyState === 'open') p.ctl.send(msg); });
}
let host = null;
async function startHost() {
  text('homeErr');
  const h = { peers: new Map(), facing: store.get('facing') || 'environment', sig: null };
  h.stream = new MediaStream();
  // Prehliadač si vypýta mikrofón aj kameru. Bez mikrofónu pobeží aspoň obraz a appka to ohlási.
  try {
    const both = await navigator.mediaDevices.getUserMedia({ audio: MIC, video: camOptions(h.facing) });
    both.getTracks().forEach(t => setTrack(h, t));
  } catch { await openMic(h); }
  try { if (!h.stream.getVideoTracks().length) setTrack(h, await getCam(h.facing)); }
  catch (e) {
    h.stream.getTracks().forEach(t => t.stop());
    text('homeErr', e && e.name === 'NotAllowedError' ? 'Povoľ kameru v nastaveniach prehliadača a skús znova.'
      : 'Kameru sa nepodarilo spustiť.');
    return;
  }
  host = h;
  drawMic(h);
  $('cam').srcObject = h.stream;
  $('cam').play().catch(() => {});
  $('hostName').textContent = $('name').value;
  show('host');
  keepAwake(true);
  if (navigator.getBattery) navigator.getBattery().then(b => { // iPad stav batérie stránkam neprezradí
    h.battery = b;
    b.onlevelchange = b.onchargingchange = () => { if (host === h) sendState(h); };
    sendState(h);
  }).catch(() => {});
  await openHostSignal(h, store.get('hostCode') || makeCode());
}
const camOptions = facing => ({ facingMode: facing, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24, max: 30 } });
const getCam = async facing => (await navigator.mediaDevices.getUserMedia({ video: camOptions(facing) })).getVideoTracks()[0];
// Rovnaké nastavenie ako pri Hovoriť. Bez echoCancellation býva na iPade mikrofón nemý.
const MIC = { echoCancellation: true, noiseSuppression: true, autoGainControl: true };
async function openMic(h) {
  try {
    const t = (await navigator.mediaDevices.getUserMedia({ audio: MIC })).getAudioTracks()[0];
    h.micError = null;
    setTrack(h, t);
  } catch (e) { h.micError = (e && e.name) || 'Error'; }
  h.silentAt = 0;
}
function drawMic(h) {
  const silent = h.silentAt && Date.now() - h.silentAt > 60000;
  $('micAlert').hidden = !h.micError && !silent;
  $('micText').textContent = h.micError === 'NotAllowedError'
    ? 'Mikrofón nie je povolený, dieťa nebude počuť. Ak sa po ťuknutí nezobrazí otázka, povoľ ho pre túto stránku v nastaveniach prehliadača a stránku obnov.'
    : h.micError ? 'Mikrofón sa nepodarilo spustiť, dieťa nebude počuť.' : 'Mikrofón nedáva žiadny zvuk.';
  $('micState').textContent = h.micError ? 'Mikrofón: vypnutý' : 'Mikrofón: zapnutý';
  $('micMeter').hidden = !!h.micError || h.db === undefined;
  $('micBar').style.transform = 'scaleX(' + Math.min(1, Math.max(0, ((h.db || -99) + 60) / 50)).toFixed(2) + ')';
}
// Vymení stopu v streame aj u všetkých, čo sledujú.
function setTrack(h, t) {
  h.stream.getTracks().filter(x => x.kind === t.kind && x !== t).forEach(x => { x.onended = null; x.stop(); h.stream.removeTrack(x); });
  h.stream.addTrack(t);
  t.onended = () => { if (host === h) recapture(h, [t.kind]); };
  h.peers.forEach(p => { if (p.out) p.out[t.kind].replaceTrack(t).catch(() => {}); });
}
async function openHostSignal(h, code) {
  store.set('hostCode', code);
  $('hostCode').textContent = prettyCode(code);
  if (h.sig) h.sig.close();
  h.peers.forEach(p => dropPeer(h, p));
  const sig = h.sig = new Signal();
  await sig.open(code, m => hostMessage(h, m).catch(console.error));
}
function dropPeer(h, p) { p.pc.close(); if (p.voiceOut) p.voiceOut.srcObject = null; if (h.peers.get(p.to) === p) h.peers.delete(p.to); }
async function hostMessage(h, m) {
  if (host !== h) return;
  if (m.type === 'find') h.sig.send({ type: 'here', to: m.from, name: $('name').value });
  if (m.type === 'bye' && h.peers.has(m.from)) dropPeer(h, h.peers.get(m.from));
  if (m.type === 'connect') {
    if (h.peers.has(m.from)) dropPeer(h, h.peers.get(m.from));
    const p = makePeer(h.sig, m.from, m.sid);
    h.peers.set(m.from, p);
    p.out = {}; // miesto pre zvuk vznikne aj vtedy, keď mikrofón povolíš až neskôr
    for (const kind of ['audio', 'video']) {
      const t = h.stream.getTracks().find(x => x.kind === kind);
      p.out[kind] = p.pc.addTransceiver(t || kind, { direction: kind === 'audio' ? 'sendrecv' : 'sendonly' }).sender;
    }
    p.ctl = p.pc.createDataChannel('ctl');
    p.ctl.onopen = () => sendState(h);
    p.ctl.onmessage = e => { try { const c = JSON.parse(e.data); if (typeof c.light === 'boolean') setLight(h, c.light); } catch { /* neplatný príkaz */ } };
    p.pc.ontrack = e => { // hlas rodiča
      p.voiceOut = new Audio();
      p.voiceOut.srcObject = new MediaStream([e.track]);
      p.voiceOut.play().catch(() => {});
    };
    p.pc.onconnectionstatechange = () => {
      if (p.pc.connectionState === 'failed') dropPeer(h, p);
    };
    await p.pc.setLocalDescription(await p.pc.createOffer());
    h.sig.send({ type: 'offer', to: p.to, sid: p.sid, d: p.pc.localDescription.toJSON() });
  }
  const p = h.peers.get(m.from);
  if (!p || p.sid !== m.sid) return;
  if (m.type === 'answer') await p.remote(m.d);
  if (m.type === 'ice') p.ice(m.c);
}
async function recapture(h, kinds) {
  if (h.busy || document.visibilityState !== 'visible') return;
  h.busy = true;
  try {
    if (kinds.includes('audio')) await openMic(h);
    if (kinds.includes('video')) {
      h.stream.getVideoTracks().forEach(t => { t.onended = null; t.stop(); }); // iOS nepustí dve kamery naraz
      setTrack(h, await getCam(h.facing));
      $('cam').srcObject = h.stream;
      $('cam').play().catch(() => {});
    }
    if (host !== h) h.stream.getTracks().forEach(t => { t.onended = null; t.stop(); });
  } catch { /* skúsi to znova hostTick */ }
  finally { h.busy = false; if (host === h) drawMic(h); }
}
function hostTick() {
  const h = host;
  if (!h) return;
  const tracks = h.stream.getTracks();
  const dead = tracks.filter(t => t.readyState === 'ended' || t.muted).map(t => t.kind);
  h.deadFor = dead.length ? (h.deadFor || 0) + 1 : 0;
  if (h.deadFor && h.deadFor % 5 === 0) recapture(h, dead);
  text('hostAlert', h.deadFor > 2 ? 'Kamera alebo mikrofón nebeží. Obnovujem…' : '');
  drawMic(h);
  const n = [...h.peers.values()].filter(p => p.pc.connectionState === 'connected').length;
  $('hostState').textContent = n ? 'Sleduje: ' + n : h.sig && h.sig.online ? 'Čaká na pripojenie' : 'Pripájam sa na internet…';
}
function stopHost() {
  const h = host; host = null;
  if (!h) return;
  h.peers.forEach(p => p.pc.close());
  h.stream.getTracks().forEach(t => { t.onended = null; t.stop(); });
  if (h.sig) h.sig.close();
  h.light = false;
  wake();
  $('cam').srcObject = null;
  keepAwake(false);
  show('home');
}

/* ---------- SLEDOVANIE ---------- */
let finder = null, view = null, audio = null;
async function startFind() {
  const code = cleanCode($('code').value);
  if (code.length !== 8) { $('findMsg').textContent = 'Kód má 8 znakov.'; return; }
  stopFind();
  store.set('clientCode', code);
  const f = finder = { sig: new Signal(), hosts: new Map(), started: Date.now() };
  $('findMsg').textContent = 'Hľadám…';
  const ask = () => f.sig.send({ type: 'find' });
  f.sig.onOnline = ask;
  f.timer = setInterval(() => { ask(); drawHosts(f); }, 3000);
  await f.sig.open(code, m => {
    if (m.type === 'here') { f.hosts.set(m.from, { name: String(m.name || 'Kamera').slice(0, 40), at: Date.now() }); drawHosts(f); }
    else if (view) viewMessage(view, m).catch(console.error);
  });
}
function drawHosts(f) {
  if (finder !== f || view) return;
  for (const [id, h] of f.hosts) if (Date.now() - h.at > 10000) f.hosts.delete(id);
  const key = [...f.hosts].map(([id, h]) => id + h.name).join();
  if (key !== f.drawn) {
    f.drawn = key;
    $('list').textContent = '';
    $('list').append(...[...f.hosts].map(([id, h]) => {
      const b = document.createElement('button');
      b.className = 'main';
      b.textContent = h.name;
      b.onclick = () => startView(f, id, h.name);
      return b;
    }));
  }
  $('findMsg').textContent = f.hosts.size ? 'Ťukni na kameru:'
    : Date.now() - f.started < 9000 ? 'Hľadám…'
    : f.sig.online ? 'Zatiaľ nič. Skontroluj kód a či na druhom zariadení beží kamera.' : 'Nedá sa pripojiť na internet.';
}
function stopFind() {
  if (!finder) return;
  clearInterval(finder.timer);
  finder.sig.close();
  finder = null;
  $('list').textContent = '';
  $('findMsg').textContent = '';
}

function startView(f, hostId, name) {
  // zvuk treba na iOS odomknúť priamo pri ťuknutí
  try { audio = audio || new (window.AudioContext || window.webkitAudioContext)(); audio.resume(); } catch { /* bez alarmu */ }
  const v = view = { sig: f.sig, f, hostId, name, tries: 0, lastFrame: 0, lostAt: Date.now(), everLive: false };
  v.mode = 'on'; // stíšenie sa zámerne nepamätá, zvuk po pripojení ide vždy
  audioMode('playback');
  try { // prehrávač zvuku sa odomkne tichým zvukom ešte počas ťuknutia
    $('voice').srcObject = audio.createMediaStreamDestination().stream;
    $('voice').play().catch(() => {});
  } catch { /* odomkne sa tlačidlom */ }
  $('viewClock').textContent = '--:--:--';
  $('noise').hidden = true;
  drawInfo(v);
  show('view');
  keepAwake(true);
  watchFrames(v);
  connect(v);
}
async function connect(v) {
  stopTalk(v);
  if (v.peer) v.peer.pc.close();
  v.peer = null;
  v.tries++;
  v.tryAt = Date.now();
  // Safari ukáže WebRTC adresu Tailscale rozhrania až po povolení mikrofónu.
  // Pýtame si ho len vtedy, keď prvý pokus nevyšiel; zvuk sa nikam neposiela.
  if (v.tries >= 2 && !v.mic && !v.micDenied) {
    audioMode('auto'); // režim playback by mikrofón nepustil
    try {
      const s = await navigator.mediaDevices.getUserMedia({ audio: true });
      if (view !== v) { s.getTracks().forEach(t => t.stop()); return; }
      v.mic = s;
    } catch { v.micDenied = true; audioMode('playback'); }
    if (view !== v) return;
    v.tryAt = Date.now();
  }
  v.sid = rid();
  // po obnovení stránky má kamera nové id, nájdeme ju podľa názvu
  if (!v.f.hosts.has(v.hostId) || Date.now() - v.f.hosts.get(v.hostId).at > 10000) {
    const again = [...v.f.hosts].find(([, h]) => h.name === v.name && Date.now() - h.at < 10000);
    if (again) v.hostId = again[0];
  }
  v.peer = makePeer(v.sig, v.hostId, v.sid);
  const p = v.peer;
  p.pc.ontrack = e => {
    if (view !== v || v.peer !== p) return;
    const el = $(e.track.kind === 'audio' ? 'voice' : 'remote');
    el.srcObject = new MediaStream([e.track]);
    playRemote();
    applySound(v);
  };
  p.pc.ondatachannel = e => {
    p.ctl = e.channel;
    p.ctl.onmessage = x => { 
      if (v.peer !== p) return;
      const d = JSON.parse(x.data);
      if ('db' in d) { p.db = d.db; p.dbAt = Date.now(); } else { v.state = d; drawInfo(v); }
    };
  };
  p.pc.onconnectionstatechange = () => {
    if (v.peer !== p) return;
    if (p.pc.connectionState === 'connected') { freeMic(v); showRoute(v, p); }
    if (p.pc.connectionState === 'failed' && view === v) connect(v);
  };
  v.sig.send({ type: 'connect', to: v.hostId, sid: v.sid });
}
async function viewMessage(v, m) {
  const p = v.peer;
  if (!p || m.sid !== p.sid || m.from !== p.to) return;
  if (m.type === 'offer') {
    await p.remote(m.d);
    const tr = p.pc.getTransceivers().find(t => t.receiver.track.kind === 'audio');
    if (tr) { tr.direction = 'sendrecv'; p.voice = tr.sender; } // pripravené na Hovoriť
    await p.pc.setLocalDescription(await p.pc.createAnswer());
    v.sig.send({ type: 'answer', to: p.to, sid: p.sid, d: p.pc.localDescription.toJSON() });
  }
  if (m.type === 'ice') p.ice(m.c);
}
function freeMic(v) {
  if (!v.mic) return;
  v.mic.getTracks().forEach(t => t.stop());
  v.mic = null;
  audioMode('playback');
}
// iOS: zvuk pôjde z hlasného reproduktora aj pri zapnutom tichom režime
function audioMode(type) {
  try { if (navigator.audioSession) navigator.audioSession.type = type; } catch { /* staršie iOS */ }
  if (type === 'playback') setTimeout(() => { if (view) playRemote(); }, 300); // zmena režimu vie prehrávanie zastaviť
}
// Zvuk: stále / len keď sa dieťa ozve / vypnutý
const MODES = { on: 'Zvuk: stále', cry: 'Zvuk: pri plači', off: 'Zvuk: vypnutý' };
// Bez merania z kamery by „pri plači“ mlčalo, vtedy radšej pustíme zvuk stále.
const measured = v => !!v.peer && Date.now() - (v.peer.dbAt || 0) < 3000;
function applySound(v) {
  const want = !v.talk && (v.mode === 'on' || (v.mode === 'cry' && (v.noisy || !measured(v))));
  // stíši sa stopa, nie prehrávač: iOS by ho bez ťuknutia nemusel znova spustiť
  const src = $('voice').srcObject;
  if (src) src.getAudioTracks().forEach(t => { t.enabled = want; });
  $('sound').textContent = v.blocked ? 'Zapnúť zvuk' : MODES[v.mode];
  $('sound').classList.toggle('main', !!v.blocked);
}
// Hlasitosť z kamery a kontrola, či zvuk naozaj prichádza.
async function levelTick() {
  const v = view, p = v && v.peer;
  if (!p || p.pc.connectionState !== 'connected') { $('level').hidden = true; return; }
  let s;
  (await p.pc.getStats()).forEach(x => { if (x.type === 'inbound-rtp' && x.kind === 'audio') s = x; });
  if (view !== v || v.peer !== p) return;
  const now = Date.now(), a = p.audio || (p.audio = { packets: 0, at: now });
  if (s && s.packetsReceived > a.packets) { a.packets = s.packetsReceived; a.at = now; }
  const own = s ? rmsDb(a, s) : null; // záloha, keď kamera hlasitosť neposiela
  const bad = now - a.at > 5000;
  const db = bad ? -99 : now - (p.dbAt || 0) < 3000 ? p.db : own === null ? -99 : own;
  $('level').hidden = false;
  $('level').classList.toggle('bad', bad);
  if (db > -95 || bad) a.quietAt = 0; else a.quietAt = a.quietAt || now;
  $('levelText').textContent = bad ? 'Zvuk neprichádza' : a.quietAt && now - a.quietAt > 20000 ? 'Mikrofón mlčí' : 'Hlasitosť';
  // rovnaká stupnica ako posuvník: -60 až -10 dB
  $('levelBar').style.transform = 'scaleX(' + Math.min(1, Math.max(0, (db + 60) / 50)).toFixed(2) + ')';
  if (bad && !a.warned) { a.warned = true; wake(); setFull(false); beep(); }
  if (!bad) a.warned = false;
  noiseTick(v, db, now);
}
// Plač má prestávky, preto stačí hluk v 3 z posledných 6 meraní (asi 2 s).
function noiseTick(v, db, now) {
  if (v.talk || now < (v.deafUntil || 0)) { v.loud = []; return; }
  v.loud = [...(v.loud || []), db > +$('limit').value].slice(-6);
  if (v.loud.filter(Boolean).length >= 3) {
    v.noiseAt = now;
    if (!v.noisy) { v.noisy = true; v.lastNoise = time().slice(0, 5); wake(); }
  } else if (v.noisy && now - v.noiseAt > 10000) v.noisy = false;
  $('noise').hidden = !v.noisy;
  applySound(v);
  drawInfo(v);
}
/* ---------- celá obrazovka a zoom ---------- */
// iPhone vie natívne zväčšiť len samotné video a hodiny by zmizli, preto celú obrazovku robí stránka.
async function setFull(on) {
  if (!view || !!view.full === on) return;
  const v = view;
  v.full = on;
  $('view').classList.toggle('full', on);
  $('full').setAttribute('aria-label', on ? 'Zmenšiť' : 'Celá obrazovka');
  layout();
  try {
    if (on && document.documentElement.requestFullscreen) {
      await document.documentElement.requestFullscreen();
      if (v.full && screen.orientation && screen.orientation.lock) await screen.orientation.lock('landscape');
    } else if (!on && document.fullscreenElement) await document.exitFullscreen();
  } catch { /* iPhone to nedovolí, na šírku otočí obraz layout() */ }
}
// Telefón držaný na výšku: stránka sa otočí o 90°, funguje aj so zamknutým otáčaním.
let turned = false;
function layout() {
  turned = !!(view && view.full) && innerHeight > innerWidth && matchMedia('(pointer: coarse)').matches;
  const st = $('view').style;
  $('view').classList.toggle('turned', turned);
  st.width = turned ? innerHeight + 'px' : '';
  st.height = turned ? innerWidth + 'px' : '';
  st.left = turned ? innerWidth + 'px' : '';
  drawZoom();
}
// Poloha prsta voči stredu obrazu, aj keď je stránka otočená.
function local(e) {
  const el = $('remote'), box = $('view').getBoundingClientRect();
  const x = turned ? e.clientY - box.top : e.clientX - box.left;
  const y = turned ? box.right - e.clientX : e.clientY - box.top;
  return { x: x - el.clientWidth / 2, y: y - el.clientHeight / 2 };
}
const MAX_ZOOM = 6;
const zoom = { s: 1, x: 0, y: 0 };
function drawZoom() {
  const el = $('remote'), W = el.clientWidth, H = el.clientHeight;
  const fit = el.videoWidth ? Math.min(W / el.videoWidth, H / el.videoHeight) : 0;
  // Hranica podľa samotného obrazu, nie obrazovky: priblížiť sa dá presne na ktorýkoľvek jeho bod.
  const mx = (fit * el.videoWidth || W) * (zoom.s - 1) / 2, my = (fit * el.videoHeight || H) * (zoom.s - 1) / 2;
  zoom.x = Math.min(mx, Math.max(-mx, zoom.x));
  zoom.y = Math.min(my, Math.max(-my, zoom.y));
  el.style.transform = zoom.s === 1 ? '' : `translate(${zoom.x}px,${zoom.y}px) scale(${zoom.s})`;
  $('zoomReset').hidden = zoom.s === 1;
  $('zoomReset').textContent = zoom.s.toFixed(1).replace('.', ',') + '× zrušiť';
}
// Miesto v obraze, ktoré je práve pod bodom p, a jeho pridržanie pod bodom p pri mierke s.
const spot = p => ({ x: (p.x - zoom.x) / zoom.s, y: (p.y - zoom.y) / zoom.s });
function hold(c, p, s) {
  zoom.s = Math.min(MAX_ZOOM, Math.max(1, s));
  if (zoom.s < 1.03) zoom.s = 1;
  zoom.x = p.x - c.x * zoom.s;
  zoom.y = p.y - c.y * zoom.s;
  drawZoom();
}
function resetZoom() { zoom.s = 1; zoom.x = zoom.y = 0; drawZoom(); }
(() => {
  const el = $('remote'), fingers = new Map();
  let pinch = null, tap = null, moved = 0;
  const pair = () => {
    const [a, b] = [...fingers.values()];
    return { d: Math.hypot(a.x - b.x, a.y - b.y) || 1, x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
  };
  el.addEventListener('pointerdown', e => {
    el.setPointerCapture(e.pointerId);
    if (!fingers.size) moved = 0;
    fingers.set(e.pointerId, local(e));
    if (fingers.size === 2) { const p = pair(); pinch = { d: p.d, s: zoom.s, c: spot(p) }; moved = 99; }
  });
  el.addEventListener('pointermove', e => {
    const f = fingers.get(e.pointerId);
    if (!f) return;
    const n = local(e), dx = n.x - f.x, dy = n.y - f.y;
    f.x = n.x; f.y = n.y;
    moved += Math.abs(dx) + Math.abs(dy);
    if (fingers.size === 2 && pinch) {
      const p = pair();
      hold(pinch.c, p, pinch.s * p.d / pinch.d);
    } else if (fingers.size === 1 && zoom.s > 1) { zoom.x += dx; zoom.y += dy; drawZoom(); }
  });
  const up = e => {
    if (!fingers.delete(e.pointerId)) return;
    pinch = null;
    if (fingers.size || moved > 12 || e.type !== 'pointerup') { if (moved > 12) tap = null; return; }
    const now = Date.now();
    if (tap && now - tap.at < 350 && Math.hypot(e.clientX - tap.x, e.clientY - tap.y) < 40) { // dvojité ťuknutie
      tap = null;
      if (zoom.s > 1) resetZoom(); else { const p = local(e); hold(spot(p), p, 2.5); }
    } else tap = { at: now, x: e.clientX, y: e.clientY };
  };
  el.addEventListener('pointerup', up);
  el.addEventListener('pointercancel', up);
  el.addEventListener('wheel', e => { e.preventDefault(); const p = local(e); hold(spot(p), p, zoom.s * Math.exp(-e.deltaY / 400)); }, { passive: false });
  el.addEventListener('resize', drawZoom); // zmena rozlíšenia videa
  // Safari by inak zväčšilo celú stránku aj s hodinami
  $('view').addEventListener('gesturestart', e => e.preventDefault());
  addEventListener('resize', layout);
  document.addEventListener('fullscreenchange', () => { if (!document.fullscreenElement) setFull(false); });
  $('full').onclick = () => setFull(!view.full);
  $('zoomReset').onclick = resetZoom;
})();
function drawInfo(v) {
  const b = v.state && v.state.battery;
  const low = b && !b.charging && b.level <= 20;
  $('viewInfo').textContent = [v.name + (v.route ? ' · ' + v.route : ''),
    b ? 'Batéria ' + b.level + ' %' + (b.charging ? ' (nabíja sa)' : low ? ' – daj na nabíjačku' : '') : '',
    v.lastNoise ? 'Posledný hluk ' + v.lastNoise : ''].filter(Boolean).join('\n');
  $('viewInfo').classList.toggle('stuck', !!low);
  $('light').setAttribute('aria-pressed', String(!!(v.state && v.state.light)));
}

/* ---------- hovoriť k dieťaťu ---------- */
async function startTalk(v) {
  const p = v.peer;
  if (v.talk || !p || !p.voice || p.pc.connectionState !== 'connected') return;
  const talk = v.talk = {};
  applySound(v); // inak by sa hlas vracal ako ozvena
  $('talk').textContent = 'Zapínam…';
  audioMode('play-and-record');
  try {
    const s = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true } });
    if (view !== v || v.talk !== talk || v.peer !== p) { s.getTracks().forEach(t => t.stop()); return; }
    talk.stream = s;
    await p.voice.replaceTrack(s.getAudioTracks()[0]);
    $('talk').textContent = 'Hovoríš – ukončiť';
    $('talk').classList.add('on');
    talk.timer = setTimeout(() => stopTalk(v), 60000); // zabudnutý mikrofón sa sám vypne
  } catch {
    stopTalk(v);
    $('talk').textContent = 'Povoľ mikrofón';
  }
}
function stopTalk(v) {
  const t = v.talk;
  if (!t) return;
  v.talk = null;
  v.deafUntil = Date.now() + 1500; // doznievanie vlastného hlasu nie je plač
  clearTimeout(t.timer);
  if (t.stream) t.stream.getTracks().forEach(x => x.stop());
  if (v.peer && v.peer.voice) v.peer.voice.replaceTrack(null).catch(() => {});
  $('talk').textContent = 'Hovoriť';
  $('talk').classList.remove('on');
  audioMode('playback');
  applySound(v);
}

async function playRemote() {
  $('remote').play().catch(() => {});
  const v = view;
  if (!v) return;
  try { await $('voice').play(); if (v.blocked) { v.blocked = false; applySound(v); } }
  catch (e) { if (e.name === 'NotAllowedError' && view === v) { v.blocked = true; setFull(false); applySound(v); } }
}
async function showRoute(v, p) {
  const stats = await p.pc.getStats();
  let pair;
  stats.forEach(s => { if (s.type === 'transport' && s.selectedCandidatePairId) pair = stats.get(s.selectedCandidatePairId); });
  if (!pair) stats.forEach(s => { if (s.type === 'candidate-pair' && s.nominated && s.state === 'succeeded') pair = s; });
  const ends = pair ? [stats.get(pair.localCandidateId), stats.get(pair.remoteCandidateId)].filter(Boolean) : [];
  const ts = ends.some(c => isTailscale(c.address || c.ip || ''));
  if (view === v) { v.route = ts ? 'Tailscale' : 'priamo'; drawInfo(v); }
}
function isTailscale(ip) {
  const m = /^100\.(\d+)\./.exec(ip);
  return m ? +m[1] >= 64 && +m[1] <= 127 : /^\[?fd7a:115c:a1e0:/i.test(ip);
}
// Hodiny posúva iba nová snímka videa. Keď obraz zamrzne, zastanú aj ony.
function watchFrames(v) {
  const el = $('remote');
  const frame = () => { v.lastFrame = Date.now(); $('viewClock').textContent = time(); };
  if (el.requestVideoFrameCallback) {
    const next = () => { if (view !== v) return; frame(); el.requestVideoFrameCallback(next); };
    el.requestVideoFrameCallback(next);
  } else {
    let last = -1;
    const t = setInterval(() => {
      if (view !== v) return clearInterval(t);
      if (el.currentTime !== last) { last = el.currentTime; if (last > 0) frame(); }
    }, 500);
  }
}
function viewTick() {
  const v = view;
  if (!v) return;
  const now = Date.now(), live = now - v.lastFrame < 3000;
  $('viewClock').classList.toggle('stuck', v.everLive && !live);
  if (live) { v.everLive = true; v.lostAt = 0; v.tries = 0; text('viewAlert'); return; }
  if (!v.lostAt) v.lostAt = v.tryAt = now;
  $('viewAlert').classList.toggle('calm', !v.everLive);
  text('viewAlert', v.everLive ? 'Obraz stojí ' + Math.round((now - v.lastFrame) / 1000) + ' s. Pripájam znova…'
    : v.tries < 3 ? 'Pripájam sa…' : 'Nedarí sa pripojiť. Je na oboch zariadeniach zapnutý Tailscale?');
  if (v.everLive && now - v.lostAt > ALARM_MS) { wake(); beep(); }
  if (now - v.tryAt > TRY_MS && document.visibilityState === 'visible') connect(v);
}
function beep() {
  if (!audio || audio.state !== 'running') return;
  const o = audio.createOscillator(), g = audio.createGain();
  g.gain.value = 0.25; o.frequency.value = 880;
  o.connect(g).connect(audio.destination);
  o.start(); o.stop(audio.currentTime + 0.25);
}
function stopView() {
  const v = view;
  if (!v) return;
  stopTalk(v);
  setFull(false);
  resetZoom();
  view = null;
  wake();
  v.sig.send({ type: 'bye', to: v.hostId });
  if (v.peer) v.peer.pc.close();
  freeMic(v);
  $('remote').srcObject = $('voice').srcObject = null;
  $('level').hidden = true;
  audioMode('auto');
  keepAwake(false);
  show('find');
  v.f.drawn = null;
  drawHosts(v.f);
}

/* ---------- ovládanie ---------- */
$('goHost').onclick = async () => { $('goHost').disabled = true; try { await startHost(); } finally { $('goHost').disabled = false; } };
$('goClient').onclick = () => { show('find'); if (cleanCode($('code').value).length === 8) startFind(); };
$('search').onclick = startFind;
$('code').onkeydown = e => { if (e.key === 'Enter') startFind(); };
$('findBack').onclick = () => { stopFind(); show('home'); };
$('name').onchange = async () => { const n = $('name').value.trim(); store.set('name', n); $('name').value = n || await defaultName(); };
$('flip').onclick = () => { host.facing = host.facing === 'user' ? 'environment' : 'user'; store.set('facing', host.facing); recapture(host, ['video']); };
$('micAsk').onclick = () => recapture(host, ['audio']);
$('newCode').onclick = () => { if (confirm('Vytvoriť nový kód? Sledujúci sa odpoja a budú ho musieť zadať.')) openHostSignal(host, makeCode()); };
$('dim').onclick = () => goDark('Kamera aj mikrofón bežia ďalej.');
$('viewDim').onclick = () => goDark('Zvuk beží ďalej. Pri plači alebo výpadku sa displej rozsvieti.');
$('dark').onclick = () => { if (host && host.light) setLight(host, false); wake(); };
$('hostStop').onclick = stopHost;
$('viewStop').onclick = stopView;
$('sound').onclick = () => {
  const v = view;
  if (v.blocked) { playRemote(); return; }
  else { v.mode = { on: 'cry', cry: 'off', off: 'on' }[v.mode]; }
  applySound(v);
};
$('talk').onclick = () => { if (view.talk) stopTalk(view); else startTalk(view); };
$('light').onclick = () => {
  const c = view.peer && view.peer.ctl;
  if (c && c.readyState === 'open') c.send(JSON.stringify({ light: !(view.state && view.state.light) }));
};
// Kamera iPadu infračervené svetlo nevidí, dá sa len zosvetliť to málo, čo zachytí.
const NIGHT = [1, 2, 4, 8];
let night = 0;
function drawNight() {
  $('remote').style.filter = night ? 'grayscale(1) brightness(' + NIGHT[night] + ') contrast(1.15)' : '';
  $('night').textContent = night ? 'Zosvetlenie ' + night + '/3' : 'Zosvetliť obraz';
}
$('night').onclick = () => { night = (night + 1) % NIGHT.length; store.set('night', night); drawNight(); };
$('limit').oninput = () => store.set('limit', $('limit').value);

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState !== 'visible') return;
  if (wantLock) keepAwake(true);
  if (view) { if (audio) audio.resume(); playRemote(); }
});
$('voice').addEventListener('pause', () => setTimeout(() => { if (view && $('voice').paused) playRemote(); }, 500));
setInterval(() => { $('hostClock').textContent = time(); hostTick(); viewTick(); }, 1000);
setInterval(() => { levelTick().catch(() => {}); if (host) sendLevels(host).catch(() => {}); }, 300);

(async () => {
  $('name').value = store.get('name') || await defaultName();
  $('limit').value = store.get('limit') || -35;
  night = (+store.get('night') || 0) % NIGHT.length;
  drawNight();
  const c = store.get('clientCode');
  if (c) $('code').value = prettyCode(c);
  if (!window.isSecureContext || !navigator.mediaDevices || !window.RTCPeerConnection) {
    text('homeErr', 'Tento prehliadač nedovolí kameru. Otvor stránku cez https v Safari alebo Chrome.');
  }
})();
