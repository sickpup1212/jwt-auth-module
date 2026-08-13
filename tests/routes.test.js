const { test, beforeEach } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const app = require('../src/app');
const { blacklist } = require('../src/auth/blacklist');

let server;

function request(port, method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const opts = {
      hostname: '127.0.0.1',
      port,
      path,
      method,
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': data ? Buffer.byteLength(data) : 0,
        ...headers,
      },
    };
    const req = http.request(opts, (res) => {
      let body = '';
      res.on('data', (chunk) => (body += chunk));
      res.on('end', () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(body || '{}') }); }
        catch { resolve({ status: res.statusCode, body }); }
      });
    });
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

beforeEach(async () => {
  blacklist.clear();
  if (server) { server.close(); server = null; }
  await new Promise((r) => {
    server = app.listen(0, '127.0.0.1', r);
  });
});

test.after(() => {
  if (server) server.close();
});

test('health endpoint returns ok', async () => {
  const port = server.address().port;
  const res = await request(port, 'GET', '/health');
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.body.status, 'ok');
});

test('login with valid credentials returns tokens', async () => {
  const port = server.address().port;
  const res = await request(port, 'POST', '/api/auth/login', { username: 'admin', password: 'admin123' });
  assert.strictEqual(res.status, 200);
  assert.ok(res.body.accessToken);
  assert.ok(res.body.refreshToken);
  assert.strictEqual(res.body.tokenType, 'Bearer');
});

test('login with invalid credentials returns 401', async () => {
  const port = server.address().port;
  const res = await request(port, 'POST', '/api/auth/login', { username: 'admin', password: 'wrong' });
  assert.strictEqual(res.status, 401);
  assert.strictEqual(res.body.error, 'Invalid credentials');
});

test('login without username/password returns 400', async () => {
  const port = server.address().port;
  const res = await request(port, 'POST', '/api/auth/login', {});
  assert.strictEqual(res.status, 400);
});

test('me endpoint without token returns 401', async () => {
  const port = server.address().port;
  const res = await request(port, 'GET', '/api/auth/me');
  assert.strictEqual(res.status, 401);
});

test('me endpoint with valid token returns user info', async () => {
  const port = server.address().port;
  const loginRes = await request(port, 'POST', '/api/auth/login', { username: 'user', password: 'user123' });
  const res = await request(port, 'GET', '/api/auth/me', null, { Authorization: `Bearer ${loginRes.body.accessToken}` });
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.body.role, 'user');
});

test('refresh endpoint issues new token pair', async () => {
  const port = server.address().port;
  const loginRes = await request(port, 'POST', '/api/auth/login', { username: 'admin', password: 'admin123' });
  const res = await request(port, 'POST', '/api/auth/refresh', { refreshToken: loginRes.body.refreshToken });
  assert.strictEqual(res.status, 200);
  assert.ok(res.body.accessToken);
  assert.ok(res.body.refreshToken);
  assert.notStrictEqual(res.body.refreshToken, loginRes.body.refreshToken);
});

test('refresh with old (revoked) refresh token returns 401', async () => {
  const port = server.address().port;
  const loginRes = await request(port, 'POST', '/api/auth/login', { username: 'admin', password: 'admin123' });
  await request(port, 'POST', '/api/auth/refresh', { refreshToken: loginRes.body.refreshToken });
  // Second attempt with old refresh token
  const res = await request(port, 'POST', '/api/auth/refresh', { refreshToken: loginRes.body.refreshToken });
  assert.strictEqual(res.status, 401);
});

test('logout revokes the access token', async () => {
  const port = server.address().port;
  const loginRes = await request(port, 'POST', '/api/auth/login', { username: 'admin', password: 'admin123' });
  const accessToken = loginRes.body.accessToken;

  // Logout
  const logoutRes = await request(port, 'POST', '/api/auth/logout', {}, { Authorization: `Bearer ${accessToken}` });
  assert.strictEqual(logoutRes.status, 200);

  // Token should no longer work
  const meRes = await request(port, 'GET', '/api/auth/me', null, { Authorization: `Bearer ${accessToken}` });
  assert.strictEqual(meRes.status, 401);
});

test('admin-only route allows admin', async () => {
  const port = server.address().port;
  const loginRes = await request(port, 'POST', '/api/auth/login', { username: 'admin', password: 'admin123' });
  const res = await request(port, 'GET', '/api/auth/admin-only', null, { Authorization: `Bearer ${loginRes.body.accessToken}` });
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.body.message, 'Welcome, admin');
});

test('admin-only route rejects regular user with 403', async () => {
  const port = server.address().port;
  const loginRes = await request(port, 'POST', '/api/auth/login', { username: 'user', password: 'user123' });
  const res = await request(port, 'GET', '/api/auth/admin-only', null, { Authorization: `Bearer ${loginRes.body.accessToken}` });
  assert.strictEqual(res.status, 403);
});
