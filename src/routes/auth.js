/**
 * Express routes for authentication: login, refresh, logout, and a
 * protected example route.
 */

const express = require('express');
const { issueTokenPair, refreshAccessToken, revokeToken } = require('../auth/tokenService');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();

// --- In-memory user store (replace with database in production) ---
const users = [
  { id: 1, username: 'admin', password: 'admin123', role: 'admin' },
  { id: 2, username: 'user', password: 'user123', role: 'user' },
];

/**
 * POST /api/auth/login
 * Body: { username, password }
 * Returns: { accessToken, refreshToken }
 */
router.post('/login', (req, res) => {
  const { username, password } = req.body || {};

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required' });
  }

  const user = users.find((u) => u.username === username && u.password === password);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const tokens = issueTokenPair({ userId: user.id, role: user.role });
  return res.json({
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken,
    tokenType: 'Bearer',
    expiresIn: 900, // 15 min in seconds
  });
});

/**
 * POST /api/auth/refresh
 * Body: { refreshToken }
 * Returns: { accessToken, refreshToken }
 */
router.post('/refresh', (req, res) => {
  const { refreshToken } = req.body || {};

  if (!refreshToken) {
    return res.status(400).json({ error: 'Refresh token is required' });
  }

  try {
    const tokens = refreshAccessToken(refreshToken);
    return res.json({
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      tokenType: 'Bearer',
      expiresIn: 900,
    });
  } catch (err) {
    const message = err.name === 'TokenExpiredError' ? 'Refresh token expired' : 'Invalid refresh token';
    return res.status(401).json({ error: message });
  }
});

/**
 * POST /api/auth/logout
 * Body: { refreshToken } (optional)
 * Revokes the current access token (from header) and optionally the refresh token.
 */
router.post('/logout', requireAuth, (req, res) => {
  // Revoke the current access token
  revokeToken({ jti: req.user.jti, exp: undefined });

  // Also revoke the refresh token if provided
  const { refreshToken } = req.body || {};
  if (refreshToken) {
    try {
      revokeToken(refreshToken, 'refresh');
    } catch {
      // Ignore invalid refresh tokens on logout
    }
  }

  return res.json({ message: 'Logged out successfully' });
});

/**
 * GET /api/auth/me
 * Returns the current authenticated user info.
 */
router.get('/me', requireAuth, (req, res) => {
  return res.json({ userId: req.user.userId, role: req.user.role });
});

/**
 * GET /api/auth/admin-only
 * Example route requiring the 'admin' role.
 */
router.get('/admin-only', requireAuth, requireRole('admin'), (req, res) => {
  return res.json({ message: 'Welcome, admin', userId: req.user.userId });
});

module.exports = router;
