function sameOrigin(req) {
  const origin = req.headers.origin;
  const host = req.headers.host;
  if (!origin || !host) return false;
  try {
    const url = new URL(origin);
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.host === host;
  } catch {
    return false;
  }
}

function authorized(req) {
  const expected = process.env.OBFUSCATOR_API_KEY;
  if (!expected) return true;
  const authorization = req.headers.authorization || '';
  if (authorization === `Bearer ${expected}`) return true;
  return sameOrigin(req);
}

module.exports = { authorized, sameOrigin };
// ci: re-trigger (v3.13.41) round 2
