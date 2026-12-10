const crypto = require('crypto');
const {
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
} = require('./_store');

function mergeStates(cloudState, localState) {
  const c = sanitizeUserState(cloudState);
  const l = sanitizeUserState(localState);
  return {
    selectedAnswers: { ...l.selectedAnswers, ...c.selectedAnswers },
    checkedStatus: { ...l.checkedStatus, ...c.checkedStatus },
    bookmarked: Array.from(new Set([...c.bookmarked, ...l.bookmarked])),
    readChecklist: Array.from(new Set([...c.readChecklist, ...l.readChecklist])),
    mockHistory: [...c.mockHistory, ...l.mockHistory]
      .filter((v, idx, arr) => arr.findIndex(x => x.date === v.date && x.total === v.total) === idx)
      .sort((a, b) => (b.date || 0) - (a.date || 0))
      .slice(0, 30),
  };
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');

  if (req.method === 'GET') {
    try {
      const session = getSessionFromReq(req);
      if (!session) return res.status(200).json({ user: null });
      const record = await readUserRecord(session.email);
      if (!record) return res.status(200).json({ user: null });
      return res.status(200).json({
        user: { uid: record.uid, name: record.name, email: record.email },
        state: sanitizeUserState(record.state),
        updatedAt: record.updatedAt,
      });
    } catch (err) {
      return res.status(500).json({ error: 'Failed to load session' });
    }
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const body = await parseJsonBody(req);
    const action = body.action;

    if (action === 'logout') {
      clearSessionCookie(res, req);
      return res.status(200).json({ ok: true });
    }

    const email = normalizeEmail(body.email);
    const password = String(body.password || '');

    if (!email || !email.includes('@')) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });
    }

    if (action === 'register') {
      const name = String(body.name || '').trim().slice(0, 60) || email.split('@')[0];
      const existing = await readUserRecord(email);
      if (existing) {
        return res.status(409).json({ error: 'An account with this email already exists. Try signing in.' });
      }
      const { salt, hash } = hashPassword(password);
      const now = Date.now();
      const record = {
        uid: crypto.randomUUID(),
        name,
        email,
        salt,
        passwordHash: hash,
        state: sanitizeUserState(body.localState),
        createdAt: now,
        updatedAt: now,
      };
      await writeUserRecord(record);
      const token = signToken({ uid: record.uid, email: record.email, name: record.name });
      setSessionCookie(res, req, token);
      return res.status(201).json({
        user: { uid: record.uid, name: record.name, email: record.email },
        state: record.state,
        updatedAt: now,
      });
    }

    if (action === 'login') {
      const record = await readUserRecord(email);
      if (!record || !verifyPassword(password, record.salt, record.passwordHash)) {
        return res.status(401).json({ error: 'Invalid email or password.' });
      }
      const merged = body.localState ? mergeStates(record.state, body.localState) : sanitizeUserState(record.state);
      record.state = merged;
      record.updatedAt = Date.now();
      await writeUserRecord(record);

      const token = signToken({ uid: record.uid, email: record.email, name: record.name });
      setSessionCookie(res, req, token);
      return res.status(200).json({
        user: { uid: record.uid, name: record.name, email: record.email },
        state: merged,
        updatedAt: record.updatedAt,
      });
    }

    return res.status(400).json({ error: 'Unsupported action' });
  } catch (err) {
    return res.status(500).json({ error: 'Authentication service error' });
  }
};
