/*
 * Navee GT5 Max — companion over Web Bluetooth.
 *
 * A small, self-contained controller for your OWN scooter: connect, lock / unlock,
 * read status (battery, speed, odometer, firmware, serial). No speed tuning, no
 * firmware flashing — this only uses the everyday commands the scooter already obeys.
 *
 * Everything runs in your browser. Nothing is sent to any server. No tracking.
 *
 * Protocol (Navee kick-scooter BLE, community-documented; written here from scratch):
 *   GATT service  0000d0ff-3c17-d293-8e48-14fe2e4da212
 *   WRITE  char   0000b002-...  (write-without-response)
 *   NOTIFY char   0000b003-...
 *   WRITE frame   55 AA 00 <cmd> <len> <payload...> <cksum> FE FD
 *   READ  frame   55 AA 00 <cmd> <cksum> FE FD
 *   RX    frame   55 AA <flag> <cmd> <len> <errcode> <data...> <cksum> FE FD
 *                 cksum = (sum of every byte from 0x55 to the last payload byte) & 0xFF
 *                 on receive, byte[5] is a status code (0 = ok); data starts at byte[6];
 *                 <len> counts errcode + data.
 *   Commands used here: 0x51 lock (payload [0]=unlock / [1]=lock), 0x70 read status,
 *                 0x73 read firmware, 0x74 read serial, 0x90 live telemetry push.
 *   Auth (0x30/0x31) is OPTIONAL for these everyday commands; it is only needed on a
 *                 scooter bound to a Navee account and is offered under "Advanced".
 */
'use strict';

const SERVICE = '0000d0ff-3c17-d293-8e48-14fe2e4da212';
const WRITE_CHAR = '0000b002-0000-1000-8000-00805f9b34fb';
const NOTIFY_CHAR = '0000b003-0000-1000-8000-00805f9b34fb';

const CMD = {
  AUTH_INIT: 0x30,
  AUTH_RESP: 0x31,
  LOCK: 0x51,
  READ_STATUS: 0x70,
  READ_FW: 0x73,
  READ_SN: 0x74,
  TELEMETRY: 0x90,
};

// AES-128 keys built into the Navee app, shared across the kick-scooter line (used only
// when you choose to authenticate under Advanced). Index 0 is the factory default.
const KEYS = [
  [0xA0,0xA1,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,0xA8,0xA9,0xAA,0xAB,0xAC,0xAD,0xAE,0xAF],
  [0x44,0x6D,0x10,0x72,0x6D,0xBE,0x05,0xF6,0x62,0xDF,0xAA,0xF0,0x13,0x27,0x30,0x3F],
  [0xA2,0x85,0xCC,0xEC,0x81,0x4F,0xE9,0x61,0x74,0x29,0x95,0xE8,0xEB,0xA9,0x22,0x47],
  [0x3F,0xEE,0x80,0xFF,0x9A,0xDF,0x5C,0xF5,0x42,0xEA,0xAC,0x93,0x28,0x1F,0xE5,0x29],
  [0x4E,0xB4,0xD4,0x64,0xD6,0xEF,0x53,0xED,0x6C,0xE9,0x45,0x58,0xDE,0x9A,0x5E,0xE3],
].map((k) => new Uint8Array(k));

// ---- state ----
let device = null;
let writeCh = null;
let notifyCh = null;
let connected = false;
let authed = false;
let authNeeded = false; // set when we have a userId / want to run auth
let curKeyIdx = 0;
let phase2Sent = false;
let rx = [];
let statusTimer = null;
let reconnectWanted = false;
let everConnected = false;
let lastLock = null;

// ---- tiny DOM helpers ----
const $ = (id) => document.getElementById(id);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (arr) => Array.from(arr).map((b) => b.toString(16).padStart(2, '0')).join(' ');

function log(msg) {
  const el = $('log');
  if (!el) return;
  const line = document.createElement('div');
  line.textContent = `${new Date().toLocaleTimeString()}  ${msg}`;
  el.appendChild(line);
  el.scrollTop = el.scrollHeight;
  while (el.childNodes.length > 400) el.removeChild(el.firstChild);
}

function setStatus(state, text) {
  const el = $('conn-dot');
  if (el) el.dataset.state = state;
  const t = $('conn-text');
  if (t) t.textContent = text;
}

// ---- framing ----
function cksum(arr) {
  let s = 0;
  for (const b of arr) s = (s + b) & 0xff;
  return s;
}
function readFrame(cmd) {
  const body = [0x55, 0xAA, 0x00, cmd];
  return new Uint8Array([...body, cksum(body), 0xFE, 0xFD]);
}
function writeCmd(cmd, payload = []) {
  const body = [0x55, 0xAA, 0x00, cmd, payload.length, ...payload];
  return new Uint8Array([...body, cksum(body), 0xFE, 0xFD]);
}
function frameParts(f) {
  return { cmd: f[3], len: f[4], err: f[5], data: f.slice(6, 5 + f[4]) };
}

// ---- auth (optional) ----
function s6(userId) {
  let v = BigInt(Math.trunc(Number(userId))) & 0xffffffffffffn;
  const b = new Uint8Array(6);
  for (let i = 5; i >= 0; i--) { b[i] = Number(v & 0xffn); v >>= 8n; }
  if (b[0] === 0 || b[0] >= 0x80) b[0] = 0x88;
  return b;
}
function authInitFrame(userId, keyIdx, shareFlag) {
  return writeCmd(CMD.AUTH_INIT, [keyIdx, shareFlag ? 1 : 0, ...s6(userId), 0x00]);
}
async function aesEcb16(key16, block16) {
  const k = await crypto.subtle.importKey('raw', key16, { name: 'AES-CBC' }, false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: new Uint8Array(16) }, k, block16));
  return ct.slice(0, 16);
}
function xor16(block16, key16) {
  const o = new Uint8Array(16);
  for (let i = 0; i < 16; i++) o[i] = (block16[i] ^ key16[i]) & 0xff;
  return o;
}
async function authRespFrame(block16, keyIdx, useXor) {
  const ct = useXor ? xor16(block16, KEYS[keyIdx]) : await aesEcb16(KEYS[keyIdx], block16);
  return writeCmd(CMD.AUTH_RESP, [...ct]);
}
function secRandInt(max) {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return a[0] % max;
}

// ---- connect ----
async function connect() {
  if (!navigator.bluetooth) {
    log('This browser has no Web Bluetooth. On Android use Chrome; on iPhone use the Bluefy browser.');
    alert('Tu navegador no tiene Web Bluetooth. En Android usa Chrome; en iPhone, el navegador Bluefy.');
    return;
  }
  try {
    setStatus('connecting', 'Buscando patín…');
    device = await navigator.bluetooth.requestDevice({
      filters: [{ namePrefix: 'NAVEE' }],
      optionalServices: [SERVICE],
    });
    device.addEventListener('gattserverdisconnected', onDisconnected);
    reconnectWanted = true;
    await openGatt();
  } catch (e) {
    setStatus('idle', 'Sin conectar');
    log('Connect cancelled or failed: ' + (e && e.message || e));
  }
}

// One attempt at the whole GATT handshake: connect, find the service and the two
// characteristics. Throws on any failure so the caller can retry.
async function gattOnce() {
  const server = await device.gatt.connect();
  await sleep(400); // let Android finish service discovery before we ask
  let service = null;
  for (let i = 0; i < 6 && !service; i++) {
    try { service = await server.getPrimaryService(SERVICE); }
    catch (e) { await sleep(400); }
  }
  if (!service) throw new Error('service-not-found');
  const w = await service.getCharacteristic(WRITE_CHAR);
  const n = await service.getCharacteristic(NOTIFY_CHAR);
  return { w, n };
}

async function openGatt() {
  log('Connecting to ' + (device.name || 'device') + '…');
  setStatus('connecting', 'Conectando…');
  // "GATT operation failed for unknown reason" on Android is usually transient (the scooter
  // was still held by another connection, or discovery raced). Retry a few times with a clean
  // disconnect between tries before giving up.
  let chars = null, lastErr = null;
  for (let attempt = 1; attempt <= 4 && !chars; attempt++) {
    try {
      chars = await gattOnce();
    } catch (e) {
      lastErr = e;
      log('Connect attempt ' + attempt + ' failed: ' + (e && e.message || e));
      try { if (device.gatt && device.gatt.connected) device.gatt.disconnect(); } catch (_) {}
      if (attempt < 4) { setStatus('connecting', 'Reintentando… (' + attempt + ')'); await sleep(700 * attempt); }
    }
  }
  if (!chars) {
    setStatus('idle', 'Sin conectar');
    log('No se pudo conectar. Cierra del todo la app oficial de Navee, apaga/enciende el patín y vuelve a intentarlo. Si el patín aparece emparejado en los ajustes Bluetooth del móvil, pulsa "Olvidar" y reintenta.');
    throw lastErr || new Error('gatt-failed');
  }
  const writeChLocal = chars.w, notifyChLocal = chars.n;
  writeCh = writeChLocal;
  notifyCh = notifyChLocal;
  await notifyCh.startNotifications();
  notifyCh.addEventListener('characteristicvaluechanged', onNotify);
  connected = true;
  everConnected = true;
  authed = false;
  phase2Sent = false;
  rx = [];
  setStatus('connected', 'Conectado');
  log('Connected. Notifications on.');
  refreshButtons();

  if (authNeeded) {
    await startAuth();
  } else {
    // everyday commands need no auth: go straight to a status read
    await afterReady();
  }
}

async function startAuth() {
  const raw = ($('uid-in') && $('uid-in').value || '').trim();
  let userId, shareFlag;
  if (raw) { userId = raw.replace(/\D/g, '') || '0'; shareFlag = true; }
  else { userId = String(secRandInt(1000000000) + 1); shareFlag = false; }
  curKeyIdx = 1;
  log('Auth init (key ' + curKeyIdx + (raw ? ', account id' : ', unbound/random') + ')…');
  await sendFrame(authInitFrame(userId, curKeyIdx, shareFlag));
}

async function afterReady() {
  await sleep(300);
  await readStatus();
  if (statusTimer) clearInterval(statusTimer);
  statusTimer = setInterval(() => { if (connected) readStatus(); }, 5000);
}

function onDisconnected() {
  connected = false; authed = false; writeCh = null; notifyCh = null;
  if (statusTimer) { clearInterval(statusTimer); statusTimer = null; }
  setStatus('idle', 'Desconectado');
  refreshButtons();
  log('Disconnected.');
  // Only auto-reconnect after a session that was actually working, so a failed first
  // connect doesn't spawn a reconnect loop that fights openGatt's own retry.
  if (reconnectWanted && everConnected && device) autoReconnect();
}

async function autoReconnect() {
  for (let attempt = 1; attempt <= 6 && reconnectWanted && !connected; attempt++) {
    const wait = Math.min(1000 * attempt, 4000);
    setStatus('connecting', 'Reconectando… (' + attempt + ')');
    log('Reconnect attempt ' + attempt + ' in ' + wait + ' ms');
    await sleep(wait);
    if (!reconnectWanted) return;
    try { await openGatt(); return; }
    catch (e) { log('Reconnect failed: ' + (e && e.message || e)); }
  }
  if (!connected) setStatus('idle', 'Sin conectar');
}

function disconnect() {
  reconnectWanted = false;
  if (device && device.gatt && device.gatt.connected) device.gatt.disconnect();
  else onDisconnected();
}

// ---- send / receive ----
async function sendFrame(bytes) {
  if (!writeCh) throw new Error('not connected');
  log('TX ' + hex(bytes));
  if (writeCh.writeValueWithoutResponse) {
    try { await writeCh.writeValueWithoutResponse(bytes); return; } catch (e) { /* fall through */ }
  }
  if (writeCh.writeValueWithResponse) await writeCh.writeValueWithResponse(bytes);
  else await writeCh.writeValue(bytes);
}

function onNotify(ev) {
  for (const b of new Uint8Array(ev.target.value.buffer)) rx.push(b);
  for (;;) {
    const start = rx.findIndex((b, i) => b === 0x55 && rx[i + 1] === 0xAA);
    if (start < 0) { rx = []; break; }
    if (start > 0) rx = rx.slice(start);
    const end = rx.findIndex((b, i) => b === 0xFE && rx[i + 1] === 0xFD);
    if (end < 0) break;
    const frame = new Uint8Array(rx.slice(0, end + 2));
    rx = rx.slice(end + 2);
    handleFrame(frame);
  }
}

async function handleFrame(f) {
  log('RX ' + hex(f));
  const { cmd, err, data } = frameParts(f);

  if (cmd === CMD.AUTH_INIT) {
    if (err !== 0) {
      setStatus('connected', 'Conectado (sin auth)');
      if (err === 255) log('Auth rejected (255): this scooter is bound to an account. Enter its numeric account id under Advanced, or just use lock/status without auth.');
      else log('Auth error code ' + err);
      await afterReady();
      return;
    }
    if (data.length >= 16) {
      let block, useXor;
      if (data.length > 16) { useXor = data[0] === 0; block = data.slice(1, 17); }
      else { useXor = false; block = data.slice(0, 16); }
      log('Auth challenge received; responding (' + (useXor ? 'xor' : 'aes') + ').');
      await sendFrame(await authRespFrame(block, curKeyIdx, useXor));
    } else if (!authed) {
      authed = true; setStatus('connected', 'Conectado'); refreshButtons();
      log('Authenticated.');
      await afterReady();
    }
    return;
  }

  if (cmd === CMD.AUTH_RESP) {
    if (err === 0) {
      if (!phase2Sent) {
        phase2Sent = true;
        log('Auth response accepted; phase-2 init.');
        const raw = ($('uid-in') && $('uid-in').value || '').trim();
        const userId = raw ? (raw.replace(/\D/g, '') || '0') : String(secRandInt(1000000000) + 1);
        await sendFrame(authInitFrame(userId, curKeyIdx, !!raw));
      } else if (!authed) {
        authed = true; setStatus('connected', 'Conectado'); refreshButtons();
        log('Authenticated.');
        await afterReady();
      }
    } else {
      log('Auth response rejected, code ' + err);
    }
    return;
  }

  if (cmd === CMD.READ_STATUS) decodeStatus(f);
  else if (cmd === CMD.READ_SN) decodeSN(f);
  else if (cmd === CMD.READ_FW) decodeFirmware(f);
  else if (cmd === CMD.TELEMETRY) decodeTelemetry(f);
  else if (cmd === CMD.LOCK) {
    log(err === 0 ? 'Lock command acknowledged.' : 'Lock command error ' + err);
    setTimeout(readStatus, 400);
  }
}

// ---- reads ----
function readStatus() { if (writeCh) sendFrame(readFrame(CMD.READ_STATUS)).catch((e) => log('read status: ' + e)); }
function readSN() { if (writeCh) sendFrame(readFrame(CMD.READ_SN)).catch(() => {}); }
function readFirmware() { if (writeCh) sendFrame(readFrame(CMD.READ_FW)).catch(() => {}); }

function rd(p, off, len, be) {
  if (off + len > p.length) return null;
  let b = [...p.slice(off, off + len)];
  if (!be) b = b.reverse();
  let v = 0;
  for (const x of b) v = v * 256 + (x & 0xff);
  return v;
}

function decodeStatus(f) {
  const { err, data: p } = frameParts(f);
  if (err !== 0) { log('Status error code ' + err); return; }
  const at = (i) => (i < p.length ? p[i] : null);
  const lock = at(2);
  const unit = at(7); // 0 km, 1 mph
  const maxSpeed = at(25);
  if (lock != null) {
    lastLock = lock;
    setLockUi(lock === 1);
  }
  if (maxSpeed != null) setTile('max', maxSpeed + (unit === 1 ? ' mph' : ' km/h'));
  log('Status: lock=' + lock + ' max=' + maxSpeed + ' unit=' + (unit === 1 ? 'mph' : 'km'));
  // raw block helps if your unit lays battery/odometer out differently
  log('Raw status: ' + hex(p));
  decodeStatusExtras(p, unit);
}

// Some fields vary across Navee units; read them defensively and only show what parses.
function decodeStatusExtras(p, unit) {
  const battery = p.length > 4 ? p[4] : null; // percent, common offset
  if (battery != null && battery >= 0 && battery <= 100) setTile('battery', battery + ' %');
  const speed = rd(p, 8, 2, false);
  if (speed != null && speed < 1000) setTile('speed', (speed / 10).toFixed(1) + (unit === 1 ? ' mph' : ' km/h'));
  const odo = rd(p, 11, 4, false);
  if (odo != null && odo < 100000000) setTile('odo', (odo / 1000).toFixed(1) + (unit === 1 ? ' mi' : ' km'));
}

function decodeTelemetry(f) {
  const { err, data: p } = frameParts(f);
  if (err !== 0) return;
  const battery = p.length > 0 ? p[0] : null;
  if (battery != null && battery <= 100) setTile('battery', battery + ' %');
  const speed = rd(p, 1, 2, false);
  if (speed != null && speed < 1000) setTile('speed', (speed / 10).toFixed(1) + ' km/h');
}

function decodeSN(f) {
  const { err, data: p } = frameParts(f);
  if (err !== 0) return;
  let sn = '';
  for (const c of p) if (c >= 0x20 && c < 0x7f) sn += String.fromCharCode(c);
  sn = sn.trim();
  if (sn.length >= 8) { setTile('sn', sn); log('Serial: ' + sn); }
}

function decodeFirmware(f) {
  const { err, data: p } = frameParts(f);
  if (err !== 0) return;
  let fw = '';
  for (const c of p) if (c >= 0x20 && c < 0x7f) fw += String.fromCharCode(c);
  fw = fw.trim();
  if (fw) { setTile('fw', fw); log('Firmware: ' + fw); }
}

// ---- lock / unlock ----
async function setLock(lock) {
  if (!writeCh) { log('Not connected.'); return; }
  log((lock ? 'Locking' : 'Unlocking') + '…');
  try { await sendFrame(writeCmd(CMD.LOCK, [lock ? 1 : 0])); }
  catch (e) { log('Lock command failed: ' + (e && e.message || e)); }
}

// ---- UI ----
function setTile(key, val) {
  const b = $('tv-' + key);
  const w = $('tile-' + key);
  if (b) b.textContent = val;
  if (w) w.hidden = false;
}
function setLockUi(isLocked) {
  const card = $('lock-card');
  if (card) card.dataset.locked = isLocked ? '1' : '0';
  const s = $('lock-state');
  if (s) s.textContent = isLocked ? 'Bloqueado' : 'Desbloqueado';
}
function refreshButtons() {
  const on = connected;
  for (const id of ['btn-unlock', 'btn-lock', 'btn-refresh', 'btn-disconnect']) {
    const el = $(id); if (el) el.disabled = !on;
  }
  const c = $('btn-connect'); if (c) c.disabled = on;
}

function wire() {
  $('btn-connect').addEventListener('click', connect);
  $('btn-disconnect').addEventListener('click', disconnect);
  $('btn-unlock').addEventListener('click', () => setLock(false));
  $('btn-lock').addEventListener('click', () => setLock(true));
  $('btn-refresh').addEventListener('click', () => { readStatus(); readSN(); readFirmware(); });
  const adv = $('adv-toggle');
  if (adv) adv.addEventListener('click', () => {
    const box = $('adv-box');
    box.hidden = !box.hidden;
    authNeeded = !box.hidden && !!($('uid-in').value || '').trim();
  });
  const uid = $('uid-in');
  if (uid) uid.addEventListener('input', () => { authNeeded = !!uid.value.trim(); });
  const clearLog = $('btn-clearlog');
  if (clearLog) clearLog.addEventListener('click', () => { $('log').textContent = ''; });
  refreshButtons();
  setStatus('idle', 'Sin conectar');
  log('Listo. Pulsa "Conectar" con el patín encendido y cerca.');
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
}

document.addEventListener('DOMContentLoaded', wire);
