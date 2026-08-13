/**
 * Auth middleware: protects routes by validating the JWT access token
 * in the Authorization header. Also supports optional auth for routes
 * that behave differently for logged-in vs. anonymous users.
 */

const { verifyAccessToken } = require('../auth/tokenService');

/**
 * Extract the bearer token from the Authorization header.
 * @param {string} header
 * @returns {string|null}
 */
function extractBearerToken(header) {
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return token || null;
}

/**
 * Require a valid access token. Calls next() with an AuthError on failure.
 */
function requireAuth(req, res, next) {
  const token = extractBearerToken(req.headers.authorization);
  if (!token) {
    return res.status(401).json({ error: 'No authorization token provided' });
  }

  try {
    const decoded = verifyAccessToken(token);
    req.user = { userId: decoded.userId, role: decoded.role, jti: decoded.jti };
    next();
  } catch (err) {
    const message = err.name === 'TokenExpiredError' ? 'Token expired' : 'Invalid token';
    return res.status(401).json({ error: message });
  }
}

/**
 * Optional auth: attaches req.user if a valid token is present, but
 * does not reject the request if absent or invalid.
 */
function optionalAuth(req, res, next) {
  const token = extractBearerToken(req.headers.authorization);
  if (!token) return next();

  try {
    const decoded = verifyAccessToken(token);
    req.user = { userId: decoded.userId, role: decoded.role, jti: decoded.jti };
  } catch {
    // Silently ignore — optional auth
  }
  next();
}

/**
 * Require a specific role. Must be used after requireAuth.
 * @param {...string} roles
 */
function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }
    next();
  };
}

module.exports = { requireAuth, optionalAuth, requireRole, extractBearerToken };
