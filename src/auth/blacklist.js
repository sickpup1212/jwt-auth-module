/**
 * Token blacklist for tracking revoked JWTs.
 *
 * A token is blacklisted by its `jti` (JWT ID) claim. Each entry stores
 * an expiry timestamp so stale entries can be garbage-collected. In a
 * production system this would be backed by Redis or a database; the
 * in-memory Map here is a drop-in that satisfies the same interface.
 */

class TokenBlacklist {
  constructor() {
    this._store = new Map();
  }

  /**
   * Revoke a token by its jti.
   * @param {string} jti - JWT ID claim
   * @param {number} exp - Unix expiry (seconds) of the token
   */
  revoke(jti, exp) {
    if (!jti) throw new Error('jti is required for revocation');
    this._store.set(jti, { exp: exp || 0 });
  }

  /**
   * Check whether a jti has been revoked.
   * @param {string} jti
   * @returns {boolean}
   */
  isRevoked(jti) {
    if (!jti) return false;
    const entry = this._store.get(jti);
    if (!entry) return false;

    // If the token has naturally expired, clean it up and treat as not revoked
    // (an expired token will fail verification on its own).
    if (entry.exp > 0 && Date.now() / 1000 > entry.exp) {
      this._store.delete(jti);
      return false;
    }
    return true;
  }

  /**
   * Remove all entries whose tokens have expired.
   * @returns {number} number of entries pruned
   */
  prune() {
    const now = Date.now() / 1000;
    let pruned = 0;
    for (const [jti, entry] of this._store) {
      if (entry.exp > 0 && now > entry.exp) {
        this._store.delete(jti);
        pruned++;
      }
    }
    return pruned;
  }

  /**
   * Number of entries currently in the blacklist.
   */
  get size() {
    return this._store.size;
  }

  /**
   * Clear all entries (for testing).
   */
  clear() {
    this._store.clear();
  }
}

// Singleton instance shared across the app
const blacklist = new TokenBlacklist();

module.exports = { TokenBlacklist, blacklist };
