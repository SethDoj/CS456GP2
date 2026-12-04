import path from 'node:path';

/** Project root (one level above src/). Works the same on Windows, macOS and Linux. */
const rootDir = path.resolve(import.meta.dirname, '..');

export const config = {
  rootDir,
  port: Number(process.env.PORT ?? 8000),
  // Localhost only by default; set HOST=0.0.0.0 to accept connections from other machines.
  host: process.env.HOST ?? '127.0.0.1',
  dbPath: process.env.DB_PATH ?? path.join(rootDir, 'data', 'inventory.db'),

  cookieName: 'sid',
  // Set COOKIE_SECURE=true when serving over HTTPS. Must stay false on plain http://localhost.
  secureCookies: process.env.COOKIE_SECURE === 'true',

  /** Session ends after this much inactivity (sliding expiry). */
  idleTimeoutMs: 30 * 60 * 1000,
  /** Session ends this long after login no matter what. */
  absoluteTimeoutMs: 8 * 60 * 60 * 1000,

  /** Failed logins allowed per username before a temporary lockout. */
  maxFailedLogins: 5,
  lockoutMs: 60 * 1000,
} as const;
