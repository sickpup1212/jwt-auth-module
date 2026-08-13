/**
 * Token service: generation, verification, and refresh of access/refresh JWTs.
 *
 * Access tokens are short-lived (15 min) and carry the user's identity.
 * Refresh tokens are long-lived (7 days) and are only used to mint new
 * access tokens. Both tokens carry a unique `jti` so they can be revoked
 * individually via the blacklist.
 */

const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const jwtConfig = require('../config/jwt');
const { blacklist } = require('./blacklist');

/**
 * Generate a unique JWT ID.
 * @returns {string}
 */
function generateJti() {
  return crypto.randomBytes(16).toString('hex');
}

/**
 * Sign an access token for a user.
 * @param {object} payload - e.g. { userId, role }
 * @returns {{ token: string, jti: string, exp: number }}
 */
function signAccessToken(payload) {
  const jti = generateJti();
  const token = jwt.sign(
    { ...payload, jti, type: 'access' },
    jwtConfig.access.secret,
    { expiresIn: jwtConfig.access.expiresIn, issuer: jwtConfig.issuer, algorithm: jwtConfig.algorithm }
  );
  const decoded = jwt.decode(token);
  return { token, jti, exp: decoded.exp };
}

/**
 * Sign a refresh token for a user.
 * @param {object} payload - e.g. { userId, role }
 * @returns {{ token: string, jti: string, exp: number }}
 */
function signRefreshToken(payload) {
  const jti = generateJti();
  const token = jwt.sign(
    { ...payload, jti, type: 'refresh' },
    jwtConfig.refresh.secret,
    { expiresIn: jwtConfig.refresh.expiresIn, issuer: jwtConfig.issuer, algorithm: jwtConfig.algorithm }
  );
  const decoded = jwt.decode(token);
  return { token, jti, exp: decoded.exp };
}

/**
 * Issue both an access and refresh token pair.
 * @param {object} payload
 * @returns {{ accessToken: string, refreshToken: string, accessJti: string, refreshJti: string }}
 */
function issueTokenPair(payload) {
  const access = signAccessToken(payload);
  const refresh = signRefreshToken(payload);
  return {
    accessToken: access.token,
    refreshToken: refresh.token,
    accessJti: access.jti,
    refreshJti: refresh.jti,
    accessExp: access.exp,
    refreshExp: refresh.exp,
  };
}

/**
 * Verify an access token. Throws if invalid, expired, or revoked.
 * @param {string} token
 * @returns {object} decoded payload
 */
function verifyAccessToken(token) {
  const decoded = jwt.verify(token, jwtConfig.access.secret, {
    issuer: jwtConfig.issuer,
    algorithms: [jwtConfig.algorithm],
  });

  if (decoded.type !== 'access') {
    throw new Error('Not an access token');
  }
  if (blacklist.isRevoked(decoded.jti)) {
    throw new Error('Token has been revoked');
  }
  return decoded;
}

/**
 * Verify a refresh token. Throws if invalid, expired, or revoked.
 * @param {string} token
 * @returns {object} decoded payload
 */
function verifyRefreshToken(token) {
  const decoded = jwt.verify(token, jwtConfig.refresh.secret, {
    issuer: jwtConfig.issuer,
    algorithms: [jwtConfig.algorithm],
  });

  if (decoded.type !== 'refresh') {
    throw new Error('Not a refresh token');
  }
  if (blacklist.isRevoked(decoded.jti)) {
    throw new Error('Refresh token has been revoked');
  }
  return decoded;
}

/**
 * Revoke a token (add its jti to the blacklist).
 * Accepts either a raw token string or a decoded payload with jti + exp.
 * @param {string|object} tokenOrPayload
 * @param {'access'|'refresh'} [type]
 */
function revokeToken(tokenOrPayload, type) {
  let jti, exp;
  if (typeof tokenOrPayload === 'string') {
    const secret = type === 'refresh' ? jwtConfig.refresh.secret : jwtConfig.access.secret;
    const decoded = jwt.verify(tokenOrPayload, secret, { issuer: jwtConfig.issuer, algorithms: [jwtConfig.algorithm] });
    jti = decoded.jti;
    exp = decoded.exp;
  } else {
    jti = tokenOrPayload.jti;
    exp = tokenOrPayload.exp;
  }
  blacklist.revoke(jti, exp);
}

/**
 * Refresh an access token using a valid refresh token.
 * The old refresh token is revoked (rotation) and a new pair is issued.
 * @param {string} refreshTokenString
 * @returns {{ accessToken, refreshToken, accessJti, refreshJti }}
 */
function refreshAccessToken(refreshTokenString) {
  const decoded = verifyRefreshToken(refreshTokenString);

  // Revoke the old refresh token (rotation)
  revokeToken(decoded);

  // Issue a fresh pair
  const payload = { userId: decoded.userId, role: decoded.role };
  return issueTokenPair(payload);
}

module.exports = {
  signAccessToken,
  signRefreshToken,
  issueTokenPair,
  verifyAccessToken,
  verifyRefreshToken,
  revokeToken,
  refreshAccessToken,
  generateJti,
};
