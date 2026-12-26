'use strict';

// Checks the login tokens issued by the Auth Manager.
//
// Tokens are signed with ES256: only the Auth Manager holds the private key,
// this app gets the public one (JWT_PUBLIC_KEY) and can therefore check tokens
// but never issue them. The old HS256 tokens are accepted only while JWT_SECRET
// is still set; remove that variable to end the transition.
//
// Each algorithm gets its own verify call with its own key. Never merge them:
// a public key accepted as an HMAC secret would let anyone forge tokens.
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

// Accepts the one-line base64 form the Auth Manager prints, or a PEM (also with
// literal "\n", as some compose UIs store it).
function parsePublicKey(value) {
  const text = String(value || '').trim();
  if (!text) return null;
  const base64 = text.replace(/-----(BEGIN|END) PUBLIC KEY-----/g, '').replace(/\\n|\s/g, '');
  let key;
  try {
    key = crypto.createPublicKey({ key: Buffer.from(base64, 'base64'), format: 'der', type: 'spki' });
  } catch {
    throw new Error('JWT_PUBLIC_KEY is not a valid public key');
  }
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw new Error('JWT_PUBLIC_KEY must be an EC P-256 key');
  }
  return key;
}

function createTokenVerifier(env = process.env) {
  const publicKey = parsePublicKey(env.JWT_PUBLIC_KEY);
  const legacySecret = env.JWT_SECRET || '';

  function verify(token) {
    if (!token) return null;
    if (publicKey) {
      try { return jwt.verify(token, publicKey, { algorithms: ['ES256'] }); } catch { /* try the legacy check */ }
    }
    if (legacySecret) {
      try { return jwt.verify(token, legacySecret, { algorithms: ['HS256'] }); } catch { /* rejected */ }
    }
    return null;
  }

  function logStatus() {
    if (publicKey && legacySecret) console.log('[auth] Accepting ES256 tokens and, while JWT_SECRET is set, old HS256 tokens.');
    else if (publicKey) console.log('[auth] Accepting ES256 tokens only.');
    else if (legacySecret) console.warn('[auth] WARNING: JWT_PUBLIC_KEY not set. Only old HS256 tokens are accepted.');
    else console.warn('[auth] WARNING: JWT_PUBLIC_KEY not set. Shared auth will reject all tokens.');
  }

  return { verify, logStatus };
}

module.exports = { createTokenVerifier, parsePublicKey };
