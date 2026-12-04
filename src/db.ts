import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { config } from './config.ts';
import { hashPassword } from './auth.ts';

// `node src/db.ts --reset` (npm run reset-db): delete the database before opening it, then re-seed below.
const isResetRun = path.resolve(process.argv[1] ?? '') === import.meta.filename && process.argv.includes('--reset');
if (isResetRun) {
  for (const suffix of ['', '-journal', '-wal', '-shm']) fs.rmSync(config.dbPath + suffix, { force: true });
}

// node:sqlite ships with Node, so there is no native module and no separate database server.
fs.mkdirSync(path.dirname(config.dbPath), { recursive: true });
export const db = new DatabaseSync(config.dbPath);
db.exec('PRAGMA foreign_keys = ON;');

/** Run a query and return the first row (or undefined). */
export function one<T>(sql: string, ...params: SQLInputValue[]): T | undefined {
  return db.prepare(sql).get(...params) as unknown as T | undefined;
}

/** Run a query and return all rows. */
export function all<T>(sql: string, ...params: SQLInputValue[]): T[] {
  return db.prepare(sql).all(...params) as unknown as T[];
}

/** Run an INSERT/UPDATE/DELETE. Returns the number of changed rows and the last inserted id. */
export function run(sql: string, ...params: SQLInputValue[]): { changes: number; lastId: number } {
  const result = db.prepare(sql).run(...params);
  return { changes: Number(result.changes), lastId: Number(result.lastInsertRowid) };
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT    NOT NULL UNIQUE,
  password_hash TEXT    NOT NULL,
  role          TEXT    NOT NULL CHECK (role IN ('user', 'admin'))
);

-- Server-side session store. The raw token only ever exists in the user's cookie;
-- the database keeps its SHA-256 hash, so a leaked database can't be used to hijack sessions.
CREATE TABLE IF NOT EXISTS sessions (
  token_hash    TEXT    PRIMARY KEY,
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token    TEXT    NOT NULL,
  created_at    INTEGER NOT NULL,
  last_seen_at  INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  ip            TEXT,
  user_agent    TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS items (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name        TEXT    NOT NULL,
  quantity    INTEGER NOT NULL CHECK (quantity >= 0),
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_items_owner ON items(owner_id);
`;

/** Pre-seeded test accounts. These credentials are listed in README.md. */
const SEED_USERS = [
  { username: 'user1', password: 'user1pass', role: 'user' },
  { username: 'user2', password: 'user2pass', role: 'user' },
  { username: 'admin', password: 'adminpass', role: 'admin' },
] as const;

const SEED_ITEMS: Record<string, Array<[name: string, qty: number]>> = {
  user1: [
    ['USB-C cables', 40],
    ['Laptop stands', 12],
    ['Wireless mice', 25],
  ],
  user2: [
    ['Printer paper (A4)', 300],
    ['Toner cartridges', 8],
    ['Whiteboard markers', 60],
  ],
  admin: [['Spare server PSU', 2]],
};

/** Create tables and, on first run, insert the test accounts and sample items. */
export async function initDb(): Promise<void> {
  db.exec(SCHEMA);

  const existing = one<{ n: number }>('SELECT COUNT(*) AS n FROM users');
  if (existing && existing.n > 0) return;

  const now = Date.now();
  for (const u of SEED_USERS) {
    const hash = await hashPassword(u.password);
    const { lastId } = run(
      'INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)',
      u.username, hash, u.role,
    );
    for (const [name, qty] of SEED_ITEMS[u.username] ?? []) {
      run(
        'INSERT INTO items (owner_id, name, quantity, created_at, updated_at) VALUES (?, ?, ?, ?, ?)',
        lastId, name, qty, now, now,
      );
    }
  }
  console.log('Database seeded with test accounts: user1, user2, admin');
}

if (isResetRun) {
  await initDb();
  db.close();
  console.log(`Database reset: ${config.dbPath}`);
}
