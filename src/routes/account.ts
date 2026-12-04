// Account routes: login/logout, the caller's own profile, and the admin dashboard.
import { Router } from 'express';
import { config } from '../config.ts';
import { all, one } from '../db.ts';
import {
  DUMMY_HASH,
  clearSessionCookie,
  createSession,
  destroySession,
  destroyUserSessions,
  listSessions,
  requireAdmin,
  requireAuth,
  setSessionCookie,
  verifyPassword,
} from '../auth.ts';
import { field, parseId, type Item } from './items.ts';

export const accountRouter = Router();
accountRouter.use('/profile', requireAuth);
accountRouter.use('/admin', requireAdmin); // every /admin route is admin-only

// ---------------------------------------------------------------------------
// Login / logout
// ---------------------------------------------------------------------------

// Simple in-memory brute-force limiter, keyed by username.
const failedLogins = new Map<string, { count: number; lockedUntil: number }>();

function isLockedOut(username: string): boolean {
  const entry = failedLogins.get(username);
  return entry !== undefined && entry.lockedUntil > Date.now();
}

function recordFailure(username: string): void {
  const entry = failedLogins.get(username) ?? { count: 0, lockedUntil: 0 };
  entry.count += 1;
  if (entry.count >= config.maxFailedLogins) {
    entry.count = 0;
    entry.lockedUntil = Date.now() + config.lockoutMs;
  }
  failedLogins.set(username, entry);
}

// Always shows the form, even with an active session: logging in again replaces the session.
accountRouter.get('/login', (_req, res) => {
  res.render('login', { title: 'Log in', error: null, username: '' });
});

accountRouter.post('/login', async (req, res) => {
  const username = field(req, 'username').toLowerCase().slice(0, 64);
  const password = field(req, 'password').slice(0, 256);
  const fail = (status: number, error: string) =>
    res.status(status).render('login', { title: 'Log in', error, username });

  if (isLockedOut(username)) {
    return fail(429, 'Too many failed attempts. Try again in a minute.');
  }

  const user = one<{ id: number; password_hash: string }>(
    'SELECT id, password_hash FROM users WHERE username = ?',
    username,
  );
  // Always run a hash check, even for unknown usernames, so timing doesn't reveal which usernames exist.
  const valid = await verifyPassword(password, user?.password_hash ?? DUMMY_HASH);

  if (!user || !valid) {
    recordFailure(username);
    return fail(401, 'Invalid username or password.'); // same message either way: no username enumeration
  }
  failedLogins.delete(username);

  // Session fixation defence: never reuse a token from before login. Drop any existing session
  // and always issue a brand-new token.
  if (req.authSession) destroySession(req.authSession.tokenHash);

  const token = createSession(user.id, { ip: req.ip, userAgent: req.get('user-agent') });
  setSessionCookie(res, token);
  res.redirect(303, '/items');
});

accountRouter.post('/logout', requireAuth, (req, res) => {
  destroySession(req.authSession!.tokenHash);
  clearSessionCookie(res);
  res.redirect(303, '/');
});

// ---------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------

// Private profile: always the caller's own. There's no user id in the URL, so there's nothing to tamper with.
accountRouter.get('/profile', (req, res) => {
  const profile = one<{ username: string; role: string }>(
    'SELECT username, role FROM users WHERE id = ?',
    req.user!.id,
  );
  const sessions = listSessions(req.user!.id);
  const currentId = req.authSession!.tokenHash.slice(0, 12);
  // Only a number is read from the query string, so arbitrary text can't be injected into the page.
  const revoked = typeof req.query.revoked === 'string' ? parseInt(req.query.revoked, 10) : NaN;
  const message = Number.isInteger(revoked) ? `Signed out ${revoked} other session(s).` : null;
  res.render('profile', { title: 'My profile', profile, sessions, currentId, message });
});

// Sign out everywhere else: deletes this user's other sessions from the server-side store.
accountRouter.post('/profile/sessions/revoke-others', (req, res) => {
  const n = destroyUserSessions(req.user!.id, req.authSession!.tokenHash);
  res.redirect(303, `/profile?revoked=${n}`);
});

// ---------------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------------

// ADMIN OPERATION: view all users, all items and all active sessions.
accountRouter.get('/admin', (req, res) => {
  const users = all<{ id: number; username: string; role: string; item_count: number }>(
    `SELECT u.id, u.username, u.role,
            (SELECT COUNT(*) FROM items i WHERE i.owner_id = u.id) AS item_count
       FROM users u ORDER BY u.id`,
  );
  const items = all<Item>(
    `SELECT i.*, u.username AS owner_username FROM items i JOIN users u ON u.id = i.owner_id
      ORDER BY u.username, i.name`,
  );
  const sessions = listSessions();

  // Confirmation after a revoke. Only numbers are read from the query string, so arbitrary text can't be injected.
  let message: string | null = null;
  const revoked = typeof req.query.revoked === 'string' ? parseInt(req.query.revoked, 10) : NaN;
  const target = users.find((u) => String(u.id) === req.query.uid);
  if (Number.isInteger(revoked) && target) message = `Revoked ${revoked} session(s) for ${target.username}.`;

  res.render('admin', { title: 'Admin', users, items, sessions, message });
});

// ADMIN OPERATION: force-logout a user by deleting all their sessions on the server.
accountRouter.post('/admin/users/:id/revoke-sessions', (req, res) => {
  const id = parseId(req.params.id);
  const target = id === null ? undefined : one<{ id: number; username: string }>('SELECT id, username FROM users WHERE id = ?', id);
  if (!target) return res.status(404).render('error', { title: 'Not found', message: 'User not found.' });

  const n = destroyUserSessions(target.id);
  // If admins revoke their own sessions, they're logged out too; the next request lands on /login.
  res.redirect(303, `/admin?revoked=${n}&uid=${target.id}`);
});
