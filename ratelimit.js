import { createHash } from 'node:crypto';

/*
 * Fixed-window per-key event rate limit (in memory; a restart resets it).
 *
 * Ported from the stack's Rust collector (1c-11), where the same design
 * guards the same route. The cap equals the client's documented buffer
 * size (USAGE_MAX = 500 in browser-agent/src/background/service-worker.js
 * and the OSS extension's queue cap): a max-size flush must always fit in
 * one window, or a healthy backlog becomes a guaranteed 429.
 *
 * The key is the presented ingest token's digest (rotation: a device still
 * sending SAM_TOKEN_PREVIOUS has its own bucket, which is what per-key
 * means), or the shared "open" bucket when ingest auth is opted out.
 */
export const RATE_EVENTS = 500; // events per key per minute
export const RATE_WINDOW_MS = 60_000;

export function createRateLimiter() {
  const hits = new Map(); // key → [windowStartMs, count]

  return {
    /**
     * Rejected requests consume nothing: a rejected batch must not poison
     * the rest of the window for smaller legitimate flushes.
     */
    allow(key, events) {
      const now = Date.now();
      let entry = hits.get(key);
      if (!entry || now - entry[0] >= RATE_WINDOW_MS) {
        entry = [now, 0];
        hits.set(key, entry);
      }
      if (entry[1] + events > RATE_EVENTS) return false;
      entry[1] += events;
      return true;
    },

    /**
     * Seconds until the current window rolls, for the Retry-After header
     * (ceiling, so a client that waits exactly that long is inside the
     * next window).
     */
    retryAfter(key) {
      const entry = hits.get(key);
      if (!entry) return 1;
      const elapsed = Date.now() - entry[0];
      if (elapsed >= RATE_WINDOW_MS) return 0;
      return Math.ceil((RATE_WINDOW_MS - elapsed) / 1000);
    },
  };
}

/** The limiter key for a presented bearer credential ('' = open ingest). */
export function rateKey(token) {
  if (!token) return 'open';
  return createHash('sha256').update(token).digest('hex');
}
