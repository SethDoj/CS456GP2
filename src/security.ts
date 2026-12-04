import { timingSafeEqual } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** Standard hardening headers. no-store keeps logged-in pages out of the browser cache (back button after logout). */
export function securityHeaders(_req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
  );
  res.setHeader('Cache-Control', 'no-store');
  next();
}

/**
 * Rejects state-changing requests that a browser says came from another site.
 * Covers the login form too, which has no session (and so no CSRF token) yet.
 * Requests with no Origin header (curl, older clients) are allowed through.
 */
export function originCheck(req: Request, res: Response, next: NextFunction): void {
  const origin = req.headers.origin;
  if (!UNSAFE_METHODS.has(req.method) || origin === undefined) return next();

  let sameOrigin = false;
  try {
    sameOrigin = new URL(origin).host === req.headers.host;
  } catch {
    sameOrigin = false; // includes Origin: null
  }
  if (!sameOrigin) {
    res.status(403).render('error', { title: 'Forbidden', message: 'Cross-origin request blocked.' });
    return;
  }
  next();
}

/**
 * Synchronizer-token CSRF protection: every state-changing request from a logged-in user must
 * include the per-session token (rendered as a hidden _csrf field in every form).
 */
export function verifyCsrf(req: Request, res: Response, next: NextFunction): void {
  if (!UNSAFE_METHODS.has(req.method) || !req.authSession) return next();
  // Login is exempt: it checks credentials itself and always replaces any existing session.
  // Requiring the old session's token would let a planted cookie block the real user from logging in.
  // Cross-site login attempts are still blocked by originCheck and SameSite cookies.
  if (req.path === '/login') return next();

  const sent: unknown = req.body?._csrf;
  const expected = Buffer.from(req.authSession.csrfToken);
  const ok =
    typeof sent === 'string' &&
    Buffer.byteLength(sent) === expected.length &&
    timingSafeEqual(Buffer.from(sent), expected);

  if (!ok) {
    res.status(403).render('error', { title: 'Forbidden', message: 'Invalid or missing CSRF token.' });
    return;
  }
  next();
}
