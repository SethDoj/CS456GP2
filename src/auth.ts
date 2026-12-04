// Authentication: password hashing, the server-side session store, the session cookie,
// and the middleware that turns a cookie into req.user.
import { createHash, randomBytes, scrypt as scryptCallback, timingSafeEqual, type ScryptOptions } from 'node:crypto';
import type { CookieOptions, NextFunction, Request, Response } from 'express';
import { config } from './config.ts';
import { all, one, run } from './db.ts';

export type Role = 'user' | 'admin';

export interface SessionUser {
  id: number;
  username: string;
  role: Role;
}

export interface ActiveSession {
  tokenHash: string;
  csrfToken: string;
  createdAt: number;
  expiresAt: number;
  user: SessionUser;
}

// Adds the fields set by loadSession to Express's Request type.
declare global {
  namespace Express {
    interface Request {
      user?: SessionUser;
      authSession?: ActiveSession;
    }
  }
}

// ---------------------------------------------------------------------------
// Passwords
// ---------------------------------------------------------------------------

// scrypt is built into Node, so there is no native bcrypt/argon2 module to compile.
const N = 16384;
const r = 8;
const p = 1;
const KEY_LENGTH = 64;

function scrypt(password: string, salt: Buffer, keyLength: number, options: ScryptOptions): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scryptCallback(password, salt, keyLength, options, (err, key) => (err ? reject(err) : resolve(key)));
  });
}

/** Returns a self-describing hash string: scrypt$N$r$p$salt$key (salt and key in base64). */
export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const key = await scrypt(password, salt, KEY_LENGTH, { N, r, p });
  return ['scrypt', N, r, p, salt.toString('base64'), key.toString('base64')].join('$');
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const [, n, rr, pp, saltB64, keyB64] = parts as [string, string, string, string, string, string];

  const expected = Buffer.from(keyB64, 'base64');
  const actual = await scrypt(password, Buffer.from(saltB64, 'base64'), expected.length, {
    N: Number(n),
    r: Number(rr),
    p: Number(pp),
  });
  // Constant-time comparison so response timing doesn't leak how much of the hash matched.
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

/**
 * A real hash of a random value. Login checks against this when the username doesn't exist,
 * so "unknown user" and "wrong password" take the same time.
 */
export const DUMMY_HASH = await hashPassword(randomBytes(16).toString('hex'));

// ---------------------------------------------------------------------------
// Sessions (server-side store in the sessions table)
// ---------------------------------------------------------------------------

/** 32 random bytes = 256 bits of entropy from the OS's secure random source, base64url-encoded (43 chars). */
function newToken(): string {
  return randomBytes(32).toString('base64url');
}

function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

/**
 * Stateless -> stateful: called after a successful login. Creates the server-side session record
 * and returns the raw token, which goes to the client only once, in the cookie.
 */
export function createSession(userId: number, meta: { ip?: string; userAgent?: string } = {}): string {
  const token = newToken();
  const now = Date.now();
  run(
    `INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, last_seen_at, expires_at, ip, user_agent)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    hashToken(token), userId, newToken(), now, now, now + config.idleTimeoutMs,
    meta.ip ?? null, meta.userAgent?.slice(0, 200) ?? null,
  );
  return token;
}

interface SessionRow {
  token_hash: string;
  csrf_token: string;
  created_at: number;
  expires_at: number;
  user_id: number;
  username: string;
  role: Role;
}

/**
 * Checks the token from the cookie on every request. Returns null if it is missing, unknown,
 * idle-expired or past the absolute lifetime. Valid sessions get their idle expiry extended.
 */
export function validateSession(token: string | undefined): ActiveSession | null {
  // Real tokens are exactly 43 base64url characters; reject anything else without a DB lookup.
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;

  const tokenHash = hashToken(token);
  const row = one<SessionRow>(
    `SELECT s.token_hash, s.csrf_token, s.created_at, s.expires_at,
            u.id AS user_id, u.username, u.role
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?`,
    tokenHash,
  );
  if (!row) return null;

  const now = Date.now();
  const absoluteDeadline = row.created_at + config.absoluteTimeoutMs;
  if (now >= row.expires_at || now >= absoluteDeadline) {
    run('DELETE FROM sessions WHERE token_hash = ?', tokenHash);
    return null;
  }

  const expiresAt = Math.min(now + config.idleTimeoutMs, absoluteDeadline);
  run('UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE token_hash = ?', now, expiresAt, tokenHash);

  return {
    tokenHash,
    csrfToken: row.csrf_token,
    createdAt: row.created_at,
    expiresAt,
    user: { id: row.user_id, username: row.username, role: row.role },
  };
}

/** Logout: removes the session on the server so the token is useless even if someone kept a copy. */
export function destroySession(tokenHash: string): void {
  run('DELETE FROM sessions WHERE token_hash = ?', tokenHash);
}

export function destroyUserSessions(userId: number, exceptTokenHash?: string): number {
  return run(
    'DELETE FROM sessions WHERE user_id = ? AND token_hash != ?',
    userId, exceptTokenHash ?? '',
  ).changes;
}

export function purgeExpiredSessions(): number {
  const now = Date.now();
  return run(
    'DELETE FROM sessions WHERE expires_at <= ? OR created_at <= ?',
    now, now - config.absoluteTimeoutMs,
  ).changes;
}

export interface SessionSummary {
  id: string; // first 12 hex chars of the token hash: enough to identify, useless for hijacking
  user_id: number;
  username: string;
  created_at: number;
  last_seen_at: number;
  expires_at: number;
  ip: string | null;
  user_agent: string | null;
}

export function listSessions(userId?: number): SessionSummary[] {
  const base = `SELECT substr(s.token_hash, 1, 12) AS id, s.user_id, u.username,
                       s.created_at, s.last_seen_at, s.expires_at, s.ip, s.user_agent
                  FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.expires_at > ?`;
  return userId === undefined
    ? all<SessionSummary>(`${base} ORDER BY s.last_seen_at DESC`, Date.now())
    : all<SessionSummary>(`${base} AND s.user_id = ? ORDER BY s.last_seen_at DESC`, Date.now(), userId);
}

// ---------------------------------------------------------------------------
// Session cookie
// ---------------------------------------------------------------------------

const cookieOptions: CookieOptions = {
  httpOnly: true, // JavaScript can't read the token (limits XSS token theft)
  sameSite: 'lax', // not sent on cross-site POSTs (CSRF defence in depth)
  secure: config.secureCookies,
  path: '/',
  // No maxAge: a browser-session cookie. The server enforces the real expiry.
};

export function setSessionCookie(res: Response, token: string): void {
  res.cookie(config.cookieName, token, cookieOptions);
}

export function clearSessionCookie(res: Response): void {
  res.clearCookie(config.cookieName, cookieOptions);
}

/** Reads one cookie from the Cookie header (undefined if absent or malformed). */
function readCookie(req: Request, name: string): string | undefined {
  for (const part of req.headers.cookie?.split(';') ?? []) {
    const eq = part.indexOf('=');
    if (eq === -1 || part.slice(0, eq).trim() !== name) continue;
    try {
      return decodeURIComponent(part.slice(eq + 1).trim());
    } catch {
      return undefined;
    }
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

/**
 * Runs on every request. Looks the session cookie up in the server-side store and, if valid,
 * attaches the user. No valid session = anonymous visitor.
 */
export function loadSession(req: Request, res: Response, next: NextFunction): void {
  const token = readCookie(req, config.cookieName);
  const session = validateSession(token);

  if (session) {
    req.authSession = session;
    req.user = session.user;
  } else if (token) {
    // The browser sent a token the server doesn't recognise (expired, revoked or forged): drop it.
    clearSessionCookie(res);
  }

  res.locals.user = req.user ?? null;
  res.locals.csrfToken = session?.csrfToken ?? '';
  next();
}

/** Allows authenticated users only (standard users and admins). */
export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  if (!req.user) {
    res.redirect(303, '/login');
    return;
  }
  next();
}

/** Allows admins only. Anonymous visitors are sent to log in; standard users get 403. */
export function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  if (!req.user) {
    res.redirect(303, '/login');
    return;
  }
  if (req.user.role !== 'admin') {
    res.status(403).render('error', { title: 'Forbidden', message: 'This page is for administrators only.' });
    return;
  }
  next();
}
