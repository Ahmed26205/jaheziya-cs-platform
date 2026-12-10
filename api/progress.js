const {
  getSessionFromReq,
  readUserRecord,
  writeUserRecord,
  parseJsonBody,
  sanitizeUserState,
} = require('./_store');

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const session = getSessionFromReq(req);
    if (!session) {
      return res.status(401).json({ error: 'Not signed in' });
    }

    const record = await readUserRecord(session.email);
    if (!record) {
      return res.status(404).json({ error: 'User account not found' });
    }

    const body = await parseJsonBody(req);
    record.state = sanitizeUserState(body.state);
    record.updatedAt = Date.now();
    await writeUserRecord(record);

    return res.status(200).json({ ok: true, updatedAt: record.updatedAt });
  } catch (err) {
    return res.status(500).json({ error: 'Failed to save progress' });
  }
};
