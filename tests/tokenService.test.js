const { test, beforeEach } = require('node:test');
const assert = require('node:assert');
const {
  signAccessToken,
  signRefreshToken,
  issueTokenPair,
  verifyAccessToken,
  verifyRefreshToken,
  revokeToken,
  refreshAccessToken,
  generateJti,
} = require('../src/auth/tokenService');
const { blacklist } = require('../src/auth/blacklist');

const payload = { userId: 42, role: 'user' };

beforeEach(() => {
  blacklist.clear();
});

test('generateJti returns unique hex strings', () => {
  const a = generateJti();
  const b = generateJti();
  assert.ok(a.length > 0);
  assert.notStrictEqual(a, b);
});

test('signAccessToken produces a valid decodable JWT', () => {
  const { token, jti } = signAccessToken(payload);
  assert.ok(token);
  assert.ok(jti);
  const decoded = verifyAccessToken(token);
  assert.strictEqual(decoded.userId, 42);
  assert.strictEqual(decoded.role, 'user');
  assert.strictEqual(decoded.type, 'access');
  assert.strictEqual(decoded.jti, jti);
});

test('signRefreshToken produces a valid decodable JWT', () => {
  const { token, jti } = signRefreshToken(payload);
  assert.ok(token);
  assert.ok(jti);
  const decoded = verifyRefreshToken(token);
  assert.strictEqual(decoded.userId, 42);
  assert.strictEqual(decoded.type, 'refresh');
  assert.strictEqual(decoded.jti, jti);
});

test('issueTokenPair returns both tokens with different jtis', () => {
  const pair = issueTokenPair(payload);
  assert.ok(pair.accessToken);
  assert.ok(pair.refreshToken);
  assert.ok(pair.accessJti);
  assert.ok(pair.refreshJti);
  assert.notStrictEqual(pair.accessJti, pair.refreshJti);
});

test('verifyAccessToken throws on wrong token type', () => {
  const { token } = signRefreshToken(payload);
  assert.throws(() => verifyAccessToken(token), /Not an access token|invalid signature/);
});

test('verifyRefreshToken throws on wrong token type', () => {
  const { token } = signAccessToken(payload);
  assert.throws(() => verifyRefreshToken(token), /Not a refresh token|invalid signature/);
});

test('verifyAccessToken throws on invalid token', () => {
  assert.throws(() => verifyAccessToken('invalid.token.here'));
});

test('revokeToken by payload marks token as revoked', () => {
  const { token, jti, exp } = signAccessToken(payload);
  revokeToken({ jti, exp });
  assert.throws(() => verifyAccessToken(token), /revoked/);
});

test('revokeToken by string marks access token as revoked', () => {
  const { token } = signAccessToken(payload);
  revokeToken(token, 'access');
  assert.throws(() => verifyAccessToken(token), /revoked/);
});

test('revokeToken by string marks refresh token as revoked', () => {
  const { token } = signRefreshToken(payload);
  revokeToken(token, 'refresh');
  assert.throws(() => verifyRefreshToken(token), /revoked/);
});

test('refreshAccessToken issues a new pair and revokes old refresh', () => {
  const { refreshToken } = issueTokenPair(payload);
  const newPair = refreshAccessToken(refreshToken);
  assert.ok(newPair.accessToken);
  assert.ok(newPair.refreshToken);
  assert.notStrictEqual(newPair.refreshToken, refreshToken);

  // Old refresh token should be revoked
  assert.throws(() => verifyRefreshToken(refreshToken), /revoked/);

  // New tokens should be valid
  const decodedAccess = verifyAccessToken(newPair.accessToken);
  assert.strictEqual(decodedAccess.userId, 42);
});

test('refreshAccessToken throws on invalid refresh token', () => {
  assert.throws(() => refreshAccessToken('invalid'));
});

test('refreshAccessToken throws on revoked refresh token', () => {
  const { refreshToken } = issueTokenPair(payload);
  refreshAccessToken(refreshToken); // first refresh is fine
  // Second use of the same (now revoked) refresh token should fail
  assert.throws(() => refreshAccessToken(refreshToken), /revoked/);
});
