const { test } = require('node:test');
const assert = require('node:assert');
const { TokenBlacklist } = require('../src/auth/blacklist');

test('revoke and isRevoked', () => {
  const bl = new TokenBlacklist();
  bl.revoke('jti-1', Date.now() / 1000 + 3600);
  assert.strictEqual(bl.isRevoked('jti-1'), true);
  assert.strictEqual(bl.isRevoked('jti-2'), false);
});

test('isRevoked returns false for undefined jti', () => {
  const bl = new TokenBlacklist();
  assert.strictEqual(bl.isRevoked(undefined), false);
  assert.strictEqual(bl.isRevoked(null), false);
});

test('revoke requires jti', () => {
  const bl = new TokenBlacklist();
  assert.throws(() => bl.revoke(null, 0), /jti is required/);
  assert.throws(() => bl.revoke('', 0), /jti is required/);
});

test('expired entries are cleaned up on isRevoked check', () => {
  const bl = new TokenBlacklist();
  bl.revoke('expired-jti', Date.now() / 1000 - 1); // already expired
  assert.strictEqual(bl.isRevoked('expired-jti'), false);
  assert.strictEqual(bl.size, 0); // cleaned up
});

test('prune removes expired entries', () => {
  const bl = new TokenBlacklist();
  const future = Date.now() / 1000 + 3600;
  const past = Date.now() / 1000 - 1;
  bl.revoke('active', future);
  bl.revoke('expired1', past);
  bl.revoke('expired2', past);
  const pruned = bl.prune();
  assert.strictEqual(pruned, 2);
  assert.strictEqual(bl.size, 1);
  assert.strictEqual(bl.isRevoked('active'), true);
});

test('clear removes all entries', () => {
  const bl = new TokenBlacklist();
  bl.revoke('a', Date.now() / 1000 + 100);
  bl.revoke('b', Date.now() / 1000 + 100);
  bl.clear();
  assert.strictEqual(bl.size, 0);
});
