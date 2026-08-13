/**
 * Centralized JWT configuration.
 * Secrets are read from environment variables with sensible dev fallbacks.
 * In production, always set JWT_ACCESS_SECRET and JWT_REFRESH_SECRET.
 */

const DEFAULT_ACCESS_SECRET = 'dev-access-secret-change-in-production';
const DEFAULT_REFRESH_SECRET = 'dev-refresh-secret-change-in-production';

module.exports = {
  access: {
    secret: process.env.JWT_ACCESS_SECRET || DEFAULT_ACCESS_SECRET,
    expiresIn: '15m', // short-lived access token
  },
  refresh: {
    secret: process.env.JWT_REFRESH_SECRET || DEFAULT_REFRESH_SECRET,
    expiresIn: '7d', // long-lived refresh token
  },
  issuer: process.env.JWT_ISSUER || 'jwt-auth-module',
  algorithm: 'HS256',
};
