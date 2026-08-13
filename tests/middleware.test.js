const { test } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const { requireAuth, optionalAuth, requireRole, extractBearerToken } = require('../src/middleware/auth');
const { signAccessToken, issueTokenPair } = require('../src/auth/tokenService');
const { blacklist } = require('../src/auth/blacklist');

// Helper: create a mock Express req/res/next
function mockReq(headers = {}) {
  return { headers };
}
function mockRes() {
  const res = { statusCode: 200, body: null, status(code) { this.statusCode = code; return this; }, json(data) { this.body = data; return this; } };
  return res;
}
function mockNext() {
  let called = false;
  const fn = () => { called = true; };
  fn.called = () => called;
  return fn;
}

test('extractBearerToken extracts from Bearer header', () => {
  assert.strictEqual(extractBearerToken('Bearer abc123'), 'abc123');
  assert.strictEqual(extractBearerToken('Bearer  '), null);
  assert.strictEqual(extractBearerToken('Basic abc123'), null);
  assert.strictEqual(extractBearerToken(null), null);
  assert.strictEqual(extractBearerToken(undefined), null);
});

test('requireAuth rejects without token', () => {
  const req = mockReq();
  const res = mockRes();
  const next = mockNext();
  requireAuth(req, res, next);
  assert.strictEqual(res.statusCode, 401);
  assert.strictEqual(res.body.error, 'No authorization token provided');
  assert.strictEqual(next.called(), false);
});

test('requireAuth accepts valid token and sets req.user', () => {
  const { token } = signAccessToken({ userId: 5, role: 'admin' });
  const req = mockReq({ authorization: `Bearer ${token}` });
  const res = mockRes();
  const next = mockNext();
  requireAuth(req, res, next);
  assert.strictEqual(next.called(), true);
  assert.strictEqual(req.user.userId, 5);
  assert.strictEqual(req.user.role, 'admin');
});

test('requireAuth rejects invalid token', () => {
  const req = mockReq({ authorization: 'Bearer invalid.token.here' });
  const res = mockRes();
  const next = mockNext();
  requireAuth(req, res, next);
  assert.strictEqual(res.statusCode, 401);
  assert.strictEqual(next.called(), false);
});

test('requireAuth rejects revoked token', () => {
  const { token, jti, exp } = signAccessToken({ userId: 5, role: 'admin' });
  blacklist.revoke(jti, exp);
  const req = mockReq({ authorization: `Bearer ${token}` });
  const res = mockRes();
  const next = mockNext();
  requireAuth(req, res, next);
  assert.strictEqual(res.statusCode, 401);
  assert.strictEqual(next.called(), false);
});

test('optionalAuth does not set req.user when no token', () => {
  const req = mockReq();
  const res = mockRes();
  const next = mockNext();
  optionalAuth(req, res, next);
  assert.strictEqual(next.called(), true);
  assert.strictEqual(req.user, undefined);
});

test('optionalAuth sets req.user with valid token', () => {
  const { token } = signAccessToken({ userId: 7, role: 'user' });
  const req = mockReq({ authorization: `Bearer ${token}` });
  const res = mockRes();
  const next = mockNext();
  optionalAuth(req, res, next);
  assert.strictEqual(next.called(), true);
  assert.strictEqual(req.user.userId, 7);
});

test('optionalAuth does not reject on invalid token', () => {
  const req = mockReq({ authorization: 'Bearer bad' });
  const res = mockRes();
  const next = mockNext();
  optionalAuth(req, res, next);
  assert.strictEqual(next.called(), true);
  assert.strictEqual(req.user, undefined);
});

test('requireRole allows matching role', () => {
  const req = { user: { role: 'admin' } };
  const res = mockRes();
  const next = mockNext();
  requireRole('admin')(req, res, next);
  assert.strictEqual(next.called(), true);
});

test('requireRole rejects non-matching role with 403', () => {
  const req = { user: { role: 'user' } };
  const res = mockRes();
  const next = mockNext();
  requireRole('admin')(req, res, next);
  assert.strictEqual(res.statusCode, 403);
  assert.strictEqual(next.called(), false);
});

test('requireRole rejects with 401 if no user', () => {
  const req = {};
  const res = mockRes();
  const next = mockNext();
  requireRole('admin')(req, res, next);
  assert.strictEqual(res.statusCode, 401);
  assert.strictEqual(next.called(), false);
});
