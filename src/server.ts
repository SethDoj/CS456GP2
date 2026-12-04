import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { config } from './config.ts';
import { db, initDb, one } from './db.ts';
import { loadSession, purgeExpiredSessions } from './auth.ts';
import { originCheck, securityHeaders, verifyCsrf } from './security.ts';
import { itemsRouter } from './routes/items.ts';
import { accountRouter } from './routes/account.ts';

await initDb();

const app = express();
app.disable('x-powered-by');
app.set('view engine', 'ejs');
app.set('views', path.join(config.rootDir, 'views'));
app.locals.fmtTime = (ms: number) => new Date(ms).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';

// Template defaults, so error pages rendered before loadSession runs still work.
app.use((_req: Request, res: Response, next: NextFunction) => {
  res.locals.user = null;
  res.locals.csrfToken = '';
  next();
});
app.use(securityHeaders);
app.use(express.static(path.join(config.rootDir, 'public'), { index: false }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
app.use(originCheck);
app.use(loadSession); // identifies the caller: anonymous, user or admin
app.use(verifyCsrf);

// Public home page (anonymous visitors allowed).
app.get('/', (req, res) => {
  const stats = one<{ items: number; units: number }>('SELECT COUNT(*) AS items, COALESCE(SUM(quantity), 0) AS units FROM items');
  res.render('index', { title: 'Inventory Tracker', stats });
});

// Small JSON endpoint that makes session state easy to test with curl.
app.get('/api/whoami', (req, res) => {
  res.json(
    req.user
      ? { authenticated: true, user: req.user, sessionExpiresAt: new Date(req.authSession!.expiresAt).toISOString() }
      : { authenticated: false, user: null },
  );
});

app.use(accountRouter);
app.use(itemsRouter);

app.use((_req: Request, res: Response) => {
  res.status(404).render('error', { title: 'Not found', message: 'Page not found.' });
});

// Generic error page: never send stack traces to the browser.
app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  console.error(err);
  res.status(500).render('error', { title: 'Server error', message: 'Something went wrong.' });
});

const cleanup = setInterval(() => purgeExpiredSessions(), 10 * 60 * 1000);
cleanup.unref();

const server = app.listen(config.port, config.host, () => {
  const shownHost = config.host === '0.0.0.0' || config.host === '127.0.0.1' ? 'localhost' : config.host;
  console.log(`Inventory Tracker running at http://${shownHost}:${config.port}`);
});

function shutdown(): void {
  server.close(() => {
    db.close();
    process.exit(0);
  });
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
