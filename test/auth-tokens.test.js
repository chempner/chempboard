'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { test } = require('node:test');
const jwt = require('jsonwebtoken');
const { createTokenVerifier, parsePublicKey } = require('../auth-tokens');

const p256 = () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const spki = key => key.export({ type: 'spki', format: 'der' }).toString('base64');

const { privateKey, publicKey } = p256();
const JWT_PUBLIC_KEY = spki(publicKey);
const PEM = publicKey.export({ type: 'spki', format: 'pem' });
const JWT_SECRET = crypto.randomBytes(48).toString('hex');
const claims = { sub: 'u1', username: 'alice', is_admin: false, apps: ['demo'] };

const es256 = (key = privateKey, options = { expiresIn: 60 }) => jwt.sign(claims, key, { algorithm: 'ES256', ...options });
const hs256 = secret => jwt.sign(claims, secret, { algorithm: 'HS256', expiresIn: 60 });
const both = createTokenVerifier({ JWT_PUBLIC_KEY, JWT_SECRET });
const es256Only = createTokenVerifier({ JWT_PUBLIC_KEY });

// jsonwebtoken refuses to sign with a PEM as HMAC secret, so forge by hand.
function forgeHs256(secret) {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const input = `${part({ alg: 'HS256', typ: 'JWT' })}.${part({ ...claims, exp: Math.floor(Date.now() / 1000) + 60 })}`;
  return `${input}.${crypto.createHmac('sha256', secret).update(input).digest('base64url')}`;
}

test('accepts a valid ES256 token and keeps its claims', () => {
  for (const verifier of [both, es256Only]) {
    const payload = verifier.verify(es256());
    assert.equal(payload.sub, 'u1');
    assert.deepEqual(payload.apps, ['demo']);
  }
});

test('rejects ES256 tokens from another key, expired ones and modified ones', () => {
  const [header, , signature] = es256().split('.');
  const forged = Buffer.from(JSON.stringify({ ...claims, is_admin: true, exp: 9999999999 })).toString('base64url');
  for (const verifier of [both, es256Only]) {
    assert.equal(verifier.verify(es256(p256().privateKey)), null);
    assert.equal(verifier.verify(es256(privateKey, { expiresIn: -1 })), null);
    assert.equal(verifier.verify(`${header}.${forged}.${signature}`), null);
  }
});

test('rejects alg none, missing and malformed tokens', () => {
  const none = jwt.sign(claims, null, { algorithm: 'none', expiresIn: 60 });
  for (const verifier of [both, es256Only]) {
    for (const token of [none, undefined, '', 'x', 'a.b.c']) assert.equal(verifier.verify(token), null);
  }
});

test('rejects HS256 tokens signed with the public key as secret', () => {
  const forms = [PEM, PEM.trim(), JWT_PUBLIC_KEY, Buffer.from(JWT_PUBLIC_KEY, 'base64')];
  for (const secret of forms) {
    assert.equal(both.verify(forgeHs256(secret)), null);
    assert.equal(es256Only.verify(forgeHs256(secret)), null);
  }
  assert.equal(both.verify(forgeHs256(JWT_SECRET)).sub, 'u1', 'the forging helper itself works');
});

test('accepts old HS256 tokens only while JWT_SECRET is set', () => {
  assert.equal(both.verify(hs256(JWT_SECRET)).sub, 'u1');
  assert.equal(both.verify(hs256('another-secret')), null);
  assert.equal(es256Only.verify(hs256(JWT_SECRET)), null);
  assert.equal(createTokenVerifier({ JWT_PUBLIC_KEY, JWT_SECRET: '' }).verify(hs256(JWT_SECRET)), null);
});

test('without JWT_PUBLIC_KEY the app behaves as before', () => {
  const legacyOnly = createTokenVerifier({ JWT_SECRET });
  assert.equal(legacyOnly.verify(hs256(JWT_SECRET)).sub, 'u1');
  assert.equal(legacyOnly.verify(es256()), null);
  assert.equal(createTokenVerifier({}).verify(hs256(JWT_SECRET)), null);
});

test('reads the public key as base64, PEM and PEM with literal \\n', () => {
  for (const value of [JWT_PUBLIC_KEY, PEM, PEM.replace(/\n/g, '\\n')]) {
    assert.equal(createTokenVerifier({ JWT_PUBLIC_KEY: value }).verify(es256()).sub, 'u1');
  }
  assert.equal(parsePublicKey(''), null);
});

test('refuses to start with an unusable JWT_PUBLIC_KEY', () => {
  const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey;
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  for (const value of ['nonsense', spki(p384), privatePem]) {
    assert.throws(() => createTokenVerifier({ JWT_PUBLIC_KEY: value }), /JWT_PUBLIC_KEY/);
  }
});
