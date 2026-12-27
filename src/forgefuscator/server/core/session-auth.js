const { randomBytes } = require('node:crypto');

const sessions = new Map();
const TTL_MS = 5 * 60 * 1000;
const MAX_SESSIONS = 1000;

function issueSession() {
  if (sessions.size >= MAX_SESSIONS) {
    for (const [token, session] of sessions) {
      if (session.expiresAt <= Date.now()) sessions.delete(token);
    }
  }
  if (sessions.size >= MAX_SESSIONS) throw new Error('Session capacity reached.');
  const token = randomBytes(32).toString('base64url');
  sessions.set(token, { expiresAt: Date.now() + TTL_MS, nonces: new Set() });
  return { token, expiresAt: sessions.get(token).expiresAt };
}

function consumeNonce(token, nonce) {
  const session = sessions.get(token);
  if (!session || session.expiresAt <= Date.now()) {
    sessions.delete(token);
    return false;
  }
  if (typeof nonce !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(nonce) || session.nonces.has(nonce)) return false;
  session.nonces.add(nonce);
  if (session.nonces.size > 100) session.nonces.delete(session.nonces.values().next().value);
  return true;
}

module.exports = { issueSession, consumeNonce, TTL_MS };
