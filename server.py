'use strict';
/*
 * Code Vault - backend (server.js). Node.js only, NO npm packages needed.
 *
 * - Password login (APP_PASSWORD env var). Nothing works without logging in.
 * - Encrypts / decrypts HTML and JS with AES-256-GCM.
 *   The key is derived from your password with scrypt + a random salt per
 *   message, so nothing secret is stored on the server's disk.
 *
 * Run locally:   APP_PASSWORD="your long password" node server.js
 * Render:        set APP_PASSWORD in Environment, Start Command: node server.js
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// ---------- config ----------
const PORT = parseInt(process.env.PORT || '8000', 10);
const PASSWORD = process.env.APP_PASSWORD || '';
if (PASSWORD.length < 10) {
  console.error('ERROR: set the APP_PASSWORD environment variable (at least 10 characters).');
  process.exit(1);
}
// Sessions are signed with a random secret generated at start-up
// (a restart/redeploy logs you out). Set SESSION_SECRET to keep sessions across restarts.
const SESSION_SECRET = process.env.SESSION_SECRET
  ? Buffer.from(process.env.SESSION_SECRET)
  : crypto.randomBytes(32);
const SESSION_MS = 12 * 60 * 60 * 1000;
const MAX_BODY = 10 * 1024 * 1024;
const MAGIC = { html: 'HTMLCRYPT2:', js: 'JSCRYPT2:' };
const INDEX = fs.readFileSync(path.join(__dirname, 'index.html'));

class UserError extends Error {}

// ---------- crypto ----------
const SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 128 * 1024 * 1024 };
const deriveKey = (salt) =>
  new Promise((resolve, reject) =>
    crypto.scrypt(PASSWORD, salt, 32, SCRYPT, (e, k) => (e ? reject(e) : resolve(k))));

async function encrypt(kind, text) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', await deriveKey(salt), iv);
  const ct = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return MAGIC[kind] + Buffer.concat([salt, iv, ct, c.getAuthTag()]).toString('base64');
}

async function decrypt(kind, token) {
  token = token.replace(/\s+/g, '');
  if (!token.startsWith(MAGIC[kind])) {
    throw new UserError(`This is not encrypted ${kind.toUpperCase()} text.`);
  }
  try {
    const raw = Buffer.from(token.slice(MAGIC[kind].length), 'base64');
    if (raw.length < 16 + 12 + 16) throw new Error('short');
    const salt = raw.subarray(0, 16);
    const iv = raw.subarray(16, 28);
    const tag = raw.subarray(raw.length - 16);
    const ct = raw.subarray(28, raw.length - 16);
    const d = crypto.createDecipheriv('aes-256-gcm', await deriveKey(salt), iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(ct), d.final()]).toString('utf8');
  } catch {
    throw new UserError('Cannot decrypt: text is damaged or was made with a different password.');
  }
}

// ---------- sessions (signed cookie) ----------
const sign = (p) => crypto.createHmac('sha256', SESSION_SECRET).update(p).digest('base64url');
const revoked = new Set();

function makeSession() {
  const n = crypto.randomBytes(8).toString('hex');
  const p = Buffer.from(JSON.stringify({ exp: Date.now() + SESSION_MS, n })).toString('base64url');
  return `${p}.${sign(p)}`;
}

function validSession(req) {
  const m = (req.headers.cookie || '').match(/(?:^|;\s*)vault_sid=([^;]+)/);
  if (!m) return null;
  const [p, s] = m[1].split('.');
  if (!p || !s) return null;
  const a = Buffer.from(s), b = Buffer.from(sign(p));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(p, 'base64url').toString());
    return data.exp > Date.now() && !revoked.has(data.n) ? data : null;
  } catch { return null; }
}

const isHttps = (req) => req.socket.encrypted || req.headers['x-forwarded-proto'] === 'https';
const cookie = (req, value, maxAge) =>
  `vault_sid=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${isHttps(req) ? '; Secure' : ''}`;

// ---------- brute-force protection ----------
const WINDOW = 15 * 60 * 1000, MAX_IP = 5, MAX_GLOBAL = 30;
const ipFails = new Map();
let globalFails = [];
const recent = (arr) => { const t = Date.now() - WINDOW; return arr.filter((x) => x > t); };
const clientIp = (req) =>
  ((req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || '?';

function isLocked(ip) {
  globalFails = recent(globalFails);
  const a = recent(ipFails.get(ip) || []);
  ipFails.set(ip, a);
  return a.length >= MAX_IP || globalFails.length >= MAX_GLOBAL;
}
function addFail(ip) {
  const now = Date.now();
  ipFails.set(ip, [...recent(ipFails.get(ip) || []), now]);
  globalFails.push(now);
}
setInterval(() => {
  for (const [ip, a] of ipFails) { const r = recent(a); r.length ? ipFails.set(ip, r) : ipFails.delete(ip); }
}, 10 * 60 * 1000).unref();

// ---------- http helpers ----------
const sha = (s) => crypto.createHash('sha256').update(s).digest();
const PW_HASH = sha(PASSWORD);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function headers(res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  res.setHeader('Content-Security-Policy',
    "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
    "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
}

function send(res, code, body, type = 'application/json; charset=utf-8', extra = {}) {
  res.writeHead(code, { 'Content-Type': type, ...extra });
  res.end(body);
}
const json = (res, code, obj, extra) => send(res, code, JSON.stringify(obj), undefined, extra);

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(new UserError('Too large (max 10 MB).')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(new UserError('Bad request.')); }
    });
    req.on('error', reject);
  });
}

function sameOrigin(req) {
  const o = req.headers.origin;
  if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch { return false; }
}

// ---------- server ----------
const server = http.createServer(async (req, res) => {
  headers(res);
  try {
    const p = new URL(req.url, 'http://x').pathname;

    if (req.method === 'GET') {
      if (p === '/' || p === '/index.html') return send(res, 200, INDEX, 'text/html; charset=utf-8');
      if (p === '/api/me') { const ok = !!validSession(req); return json(res, ok ? 200 : 401, { auth: ok }); }
      if (p === '/robots.txt') return send(res, 200, 'User-agent: *\nDisallow: /\n', 'text/plain');
      return json(res, 404, { error: 'Not found' });
    }

    if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });
    if (!sameOrigin(req)) return json(res, 403, { error: 'Forbidden' });
    if (!/^application\/json/i.test(req.headers['content-type'] || '')) {
      return json(res, 415, { error: 'JSON only' });
    }

    if (p === '/api/login') {
      const ip = clientIp(req);
      if (isLocked(ip)) return json(res, 429, { error: 'Too many attempts. Wait 15 minutes.' });
      const body = await readJson(req);
      const given = sha(String(body.password || ''));
      if (!crypto.timingSafeEqual(given, PW_HASH)) {
        addFail(ip);
        await sleep(600);
        return json(res, 401, { error: 'Wrong password.' });
      }
      ipFails.delete(ip);
      return json(res, 200, { ok: true }, { 'Set-Cookie': cookie(req, makeSession(), SESSION_MS / 1000) });
    }

    if (p === '/api/logout') {
      const s = validSession(req);
      if (s) revoked.add(s.n);
      return json(res, 200, { ok: true }, { 'Set-Cookie': cookie(req, '', 0) });
    }

    if (p === '/api/encrypt' || p === '/api/decrypt') {
      if (!validSession(req)) return json(res, 401, { error: 'Please log in.' });
      const { kind, text } = await readJson(req);
      if (!MAGIC[kind] || typeof text !== 'string') return json(res, 400, { error: 'Bad request.' });
      const result = p === '/api/encrypt' ? await encrypt(kind, text) : await decrypt(kind, text);
      return json(res, 200, { result });
    }

    return json(res, 404, { error: 'Not found' });
  } catch (e) {
    if (e instanceof UserError) return json(res, 400, { error: e.message });
    console.error(e);
    return json(res, 500, { error: 'Server error' });
  }
});

server.listen(PORT, '0.0.0.0', () => console.log(`Code Vault running on port ${PORT}`));
