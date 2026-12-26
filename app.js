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

/* ---------- KAMERA ---------- */
let host = null;
async function startHost() {
  text('homeErr');
  const h = { peers: new Map(), facing: store.get('facing') || 'environment', sig: null };
  try { h.stream = await capture(h.facing); }
  catch (e) {
    text('homeErr', e && e.name === 'NotAllowedError' ? 'Povoľ kameru a mikrofón v nastaveniach prehliadača a skús znova.'
      : 'Kameru alebo mikrofón sa nepodarilo spustiť.');
    return;
  }
  host = h;
  watchTracks(h);
  $('cam').srcObject = h.stream;
  $('cam').play().catch(() => {});
  $('hostName').textContent = $('name').value;
  show('host');
  keepAwake(true);
  await openHostSignal(h, store.get('hostCode') || makeCode());
}
const capture = facing => navigator.mediaDevices.getUserMedia({
  video: { facingMode: facing, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24, max: 30 } },
  // potlačenie šumu by mohlo odfiltrovať tiché zvuky dieťaťa
  audio: { echoCancellation: false, noiseSuppression: false, autoGainControl: true },
});
async function openHostSignal(h, code) {
  store.set('hostCode', code);
  $('hostCode').textContent = prettyCode(code);
  if (h.sig) h.sig.close();
  h.peers.forEach(p => dropPeer(h, p));
  const sig = h.sig = new Signal();
  await sig.open(code, m => hostMessage(h, m).catch(console.error));
}
function dropPeer(h, p) { p.pc.close(); if (h.peers.get(p.to) === p) h.peers.delete(p.to); }
async function hostMessage(h, m) {
  if (host !== h) return;
  if (m.type === 'find') h.sig.send({ type: 'here', to: m.from, name: $('name').value });
  if (m.type === 'bye' && h.peers.has(m.from)) dropPeer(h, h.peers.get(m.from));
  if (m.type === 'connect') {
    if (h.peers.has(m.from)) dropPeer(h, h.peers.get(m.from));
    const p = makePeer(h.sig, m.from, m.sid);
    h.peers.set(m.from, p);
    h.stream.getTracks().forEach(t => p.pc.addTrack(t, h.stream));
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
function watchTracks(h) { h.stream.getTracks().forEach(t => { t.onended = () => { if (host === h) recapture(h); }; }); }
async function recapture(h) {
  if (h.busy || document.visibilityState !== 'visible') return;
  h.busy = true;
  try {
    h.stream.getTracks().forEach(t => { t.onended = null; t.stop(); }); // iOS nepustí dve kamery naraz
    const s = await capture(h.facing);
    if (host !== h) { s.getTracks().forEach(t => t.stop()); return; }
    h.stream = s;
    watchTracks(h);
    $('cam').srcObject = s;
    $('cam').play().catch(() => {});
    for (const p of h.peers.values()) for (const snd of p.pc.getSenders()) {
      const t = snd.track && s.getTracks().find(x => x.kind === snd.track.kind);
      if (t) await snd.replaceTrack(t).catch(() => {});
    }
  } catch { /* skúsi to znova hostTick */ }
  finally { h.busy = false; }
}
function hostTick() {
  const h = host;
  if (!h) return;
  const tracks = h.stream.getTracks();
  const dead = tracks.some(t => t.readyState === 'ended' || t.muted);
  h.deadFor = dead ? (h.deadFor || 0) + 1 : 0;
  if (h.deadFor && h.deadFor % 5 === 0) recapture(h);
  text('hostAlert', h.deadFor > 2 ? 'Kamera alebo mikrofón nebeží. Obnovujem…' : '');
  const n = [...h.peers.values()].filter(p => p.pc.connectionState === 'connected').length;
  $('hostState').textContent = n ? 'Sleduje: ' + n : h.sig && h.sig.online ? 'Čaká na pripojenie' : 'Pripájam sa na internet…';
}
function stopHost() {
  const h = host; host = null;
  if (!h) return;
  h.peers.forEach(p => p.pc.close());
  h.stream.getTracks().forEach(t => { t.onended = null; t.stop(); });
  if (h.sig) h.sig.close();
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
    $('list').replaceChildren(...[...f.hosts].map(([id, h]) => {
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
  $('list').replaceChildren();
  $('findMsg').textContent = '';
}

function startView(f, hostId, name) {
  // zvuk treba na iOS odomknúť priamo pri ťuknutí
  try { audio = audio || new (window.AudioContext || window.webkitAudioContext)(); audio.resume(); } catch { /* bez alarmu */ }
  const v = view = { sig: f.sig, f, hostId, name, tries: 0, lastFrame: 0, lostAt: Date.now(), everLive: false };
  $('remote').muted = false;
  $('remote').play().catch(() => {});
  $('viewClock').textContent = '--:--:--';
  $('viewInfo').textContent = name;
  show('view');
  keepAwake(true);
  watchFrames(v);
  connect(v);
}
async function connect(v) {
  if (v.peer) v.peer.pc.close();
  v.peer = null;
  v.tries++;
  v.tryAt = Date.now();
  // Safari ukáže WebRTC adresu Tailscale rozhrania až po povolení mikrofónu.
  // Pýtame si ho len vtedy, keď prvý pokus nevyšiel; zvuk sa nikam neposiela.
  if (v.tries >= 2 && !v.mic && !v.micDenied) {
    try {
      const s = await navigator.mediaDevices.getUserMedia({ audio: true });
      if (view !== v) { s.getTracks().forEach(t => t.stop()); return; }
      v.mic = s;
    } catch { v.micDenied = true; }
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
    $('remote').srcObject = e.streams[0];
    playRemote();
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
    await p.pc.setLocalDescription(await p.pc.createAnswer());
    v.sig.send({ type: 'answer', to: p.to, sid: p.sid, d: p.pc.localDescription.toJSON() });
  }
  if (m.type === 'ice') p.ice(m.c);
}
function freeMic(v) { if (v.mic) { v.mic.getTracks().forEach(t => t.stop()); v.mic = null; } }
async function playRemote() {
  const el = $('remote');
  try { await el.play(); $('sound').hidden = !el.muted; }
  catch (e) {
    if (e.name !== 'NotAllowedError') return;
    el.muted = true; // obraz aspoň bez zvuku, zvuk zapne tlačidlo
    $('sound').hidden = false;
    el.play().catch(() => {});
  }
}
async function showRoute(v, p) {
  const stats = await p.pc.getStats();
  let pair;
  stats.forEach(s => { if (s.type === 'transport' && s.selectedCandidatePairId) pair = stats.get(s.selectedCandidatePairId); });
  if (!pair) stats.forEach(s => { if (s.type === 'candidate-pair' && s.nominated && s.state === 'succeeded') pair = s; });
  const ends = pair ? [stats.get(pair.localCandidateId), stats.get(pair.remoteCandidateId)].filter(Boolean) : [];
  const ts = ends.some(c => isTailscale(c.address || c.ip || ''));
  if (view === v) $('viewInfo').textContent = v.name + (ts ? ' · Tailscale' : ' · priamo');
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
  if (v.everLive && now - v.lostAt > ALARM_MS) beep();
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
  const v = view; view = null;
  if (!v) return;
  v.sig.send({ type: 'bye', to: v.hostId });
  if (v.peer) v.peer.pc.close();
  freeMic(v);
  $('remote').srcObject = null;
  $('sound').hidden = true;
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
$('flip').onclick = () => { host.facing = host.facing === 'user' ? 'environment' : 'user'; store.set('facing', host.facing); recapture(host); };
$('newCode').onclick = () => { if (confirm('Vytvoriť nový kód? Sledujúci sa odpoja a budú ho musieť zadať.')) openHostSignal(host, makeCode()); };
$('dim').onclick = () => { $('dark').hidden = false; };
$('dark').onclick = () => { $('dark').hidden = true; };
$('hostStop').onclick = stopHost;
$('viewStop').onclick = stopView;
$('sound').onclick = () => { $('remote').muted = false; playRemote(); };

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState !== 'visible') return;
  if (wantLock) keepAwake(true);
  if (view) { if (audio) audio.resume(); playRemote(); }
});
setInterval(() => { $('hostClock').textContent = time(); hostTick(); viewTick(); }, 1000);

(async () => {
  $('name').value = store.get('name') || await defaultName();
  const c = store.get('clientCode');
  if (c) $('code').value = prettyCode(c);
  if (!window.isSecureContext || !navigator.mediaDevices || !window.RTCPeerConnection) {
    text('homeErr', 'Tento prehliadač nedovolí kameru. Otvor stránku cez https v Safari alebo Chrome.');
  }
})();
