const crypto = require('crypto');

const SESSION_COOKIE = 'jaheziya_session';
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days

function getAuthSecret() {
  return process.env.AUTH_SECRET || process.env.BLOB_READ_WRITE_TOKEN || 'dev-fallback-secret';
}

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function userBlobPath(email) {
  const hash = crypto.createHash('sha256').update(normalizeEmail(email)).digest('hex');
  return `users/${hash}.json`;
}

function hashPassword(password, saltHex = null) {
  const salt = saltHex || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return { salt, hash };
}

function verifyPassword(password, salt, expectedHashHex) {
  try {
    const derived = crypto.scryptSync(String(password), salt, 64);
    const expected = Buffer.from(expectedHashHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function signToken(payload) {
  const data = { ...payload, exp: Date.now() + SESSION_TTL_MS };
  const b64 = Buffer.from(JSON.stringify(data), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', getAuthSecret()).update(b64).digest('base64url');
  return `${b64}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [b64, sig] = token.split('.');
  if (!b64 || !sig) return null;
  const expected = crypto.createHmac('sha256', getAuthSecret()).update(b64).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(b64, 'base64url').toString('utf8'));
    if (!parsed || !parsed.email || !parsed.exp || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  header.split(';').forEach(part => {
    const idx = part.indexOf('=');
    if (idx > -1) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (k) out[k] = decodeURIComponent(v);
    }
  });
  return out;
}

function getSessionFromReq(req) {
  const cookies = parseCookies(req);
  return verifyToken(cookies[SESSION_COOKIE]);
}

function setSessionCookie(res, req, token) {
  const isHttps = req.headers['x-forwarded-proto'] === 'https' || process.env.VERCEL === '1';
  const attrs = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'Path=/',
    'SameSite=Lax',
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
  ];
  if (isHttps) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(res, req) {
  const isHttps = req.headers['x-forwarded-proto'] === 'https' || process.env.VERCEL === '1';
  const attrs = [`${SESSION_COOKIE}=`, 'HttpOnly', 'Path=/', 'SameSite=Lax', 'Max-Age=0'];
  if (isHttps) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}

async function readUserRecord(email) {
  const { get } = await import('@vercel/blob');
  try {
    const res = await get(userBlobPath(email), { access: 'private', useCache: false });
    if (!res || res.statusCode !== 200 || !res.stream) return null;
    const text = await new Response(res.stream).text();
    return JSON.parse(text);
  } catch {
    return null;
  }
}

async function writeUserRecord(record) {
  const { put } = await import('@vercel/blob');
  await put(userBlobPath(record.email), JSON.stringify(record), {
    access: 'private',
    allowOverwrite: true,
    contentType: 'application/json',
  });
}

async function parseJsonBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') {
    try { return JSON.parse(req.body); } catch { return {}; }
  }
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8');
  try { return JSON.parse(raw || '{}'); } catch { return {}; }
}

function sanitizeUserState(raw) {
  const s = (raw && typeof raw === 'object') ? raw : {};
  return {
    selectedAnswers: (s.selectedAnswers && typeof s.selectedAnswers === 'object' && !Array.isArray(s.selectedAnswers)) ? s.selectedAnswers : {},
    checkedStatus: (s.checkedStatus && typeof s.checkedStatus === 'object' && !Array.isArray(s.checkedStatus)) ? s.checkedStatus : {},
    bookmarked: Array.isArray(s.bookmarked) ? Array.from(new Set(s.bookmarked)).slice(0, 500) : [],
    readChecklist: Array.isArray(s.readChecklist) ? Array.from(new Set(s.readChecklist)).slice(0, 200) : [],
    mockHistory: Array.isArray(s.mockHistory) ? s.mockHistory.slice(0, 30) : [],
  };
}

module.exports = {
  normalizeEmail,
  hashPassword,
  verifyPassword,
  signToken,
  getSessionFromReq,
  setSessionCookie,
  clearSessionCookie,
  readUserRecord,
  writeUserRecord,
  parseJsonBody,
  sanitizeUserState,
};
