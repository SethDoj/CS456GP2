import { Router, type Request, type Response } from 'express';
import { all, one, run } from '../db.ts';
import { requireAuth, type SessionUser } from '../auth.ts';

export const itemsRouter = Router();
itemsRouter.use('/items', requireAuth);

/** Reads a form field as a trimmed string ('' if missing or not a string). */
export function field(req: Request, name: string): string {
  const value: unknown = req.body?.[name];
  return typeof value === 'string' ? value.trim() : '';
}

/** Parses a route id like /items/:id. Returns null for anything that isn't a positive integer. */
export function parseId(raw: string | string[] | undefined): number | null {
  if (typeof raw !== 'string' || !/^[1-9]\d{0,9}$/.test(raw)) return null;
  return Number(raw);
}

export interface Item {
  id: number;
  owner_id: number;
  owner_username: string;
  name: string;
  quantity: number;
  created_at: number;
  updated_at: number;
}

/**
 * The single authorization rule for items, enforced in the SQL itself:
 * a standard user can only reach rows where owner_id = their id; an admin can reach any row.
 * Returns undefined both when the item doesn't exist and when it belongs to someone else,
 * so callers answer 404 either way and other users' item ids can't be discovered.
 */
function findAccessibleItem(id: number, user: SessionUser): Item | undefined {
  return one<Item>(
    `SELECT i.*, u.username AS owner_username
       FROM items i JOIN users u ON u.id = i.owner_id
      WHERE i.id = ? AND (i.owner_id = ? OR ? = 'admin')`,
    id, user.id, user.role,
  );
}

type ItemInput = { name: string; quantity: number };

function readItemForm(req: Request): { input?: ItemInput; error?: string } {
  const name = field(req, 'name');
  const quantityRaw = field(req, 'quantity');

  if (name.length < 1 || name.length > 100) return { error: 'Name must be 1–100 characters.' };
  if (!/^\d{1,7}$/.test(quantityRaw)) return { error: 'Quantity must be a whole number from 0 to 9,999,999.' };

  return { input: { name, quantity: Number(quantityRaw) } };
}

function renderList(req: Request, res: Response, status = 200, error: string | null = null) {
  const items = all<Item>(
    `SELECT i.*, u.username AS owner_username FROM items i JOIN users u ON u.id = i.owner_id
      WHERE i.owner_id = ? ORDER BY i.name`,
    req.user!.id,
  );
  res.status(status).render('items', { title: 'My inventory', items, error });
}

// List: only the caller's own items (admins see everyone's on /admin).
itemsRouter.get('/items', (req, res) => renderList(req, res));

// Create: the owner is always the logged-in user. Never taken from the form.
itemsRouter.post('/items', (req, res) => {
  const { input, error } = readItemForm(req);
  if (!input) return renderList(req, res, 400, error ?? 'Invalid input.');

  const now = Date.now();
  run(
    'INSERT INTO items (owner_id, name, quantity, created_at, updated_at) VALUES (?, ?, ?, ?, ?)',
    req.user!.id, input.name, input.quantity, now, now,
  );
  res.redirect(303, '/items');
});

// PROTECTED OPERATION 1: view a private record (owner or admin only).
itemsRouter.get('/items/:id', (req, res) => {
  const id = parseId(req.params.id);
  const item = id === null ? undefined : findAccessibleItem(id, req.user!);
  if (!item) return res.status(404).render('error', { title: 'Not found', message: 'Item not found.' });
  res.render('item', { title: item.name, item, error: null });
});

// PROTECTED OPERATION 2: update a record (owner or admin only).
itemsRouter.post('/items/:id/update', (req, res) => {
  const id = parseId(req.params.id);
  const item = id === null ? undefined : findAccessibleItem(id, req.user!);
  if (!item) return res.status(404).render('error', { title: 'Not found', message: 'Item not found.' });

  const { input, error } = readItemForm(req);
  if (!input) return res.status(400).render('item', { title: item.name, item, error });

  run(
    'UPDATE items SET name = ?, quantity = ?, updated_at = ? WHERE id = ?',
    input.name, input.quantity, Date.now(), item.id,
  );
  res.redirect(303, `/items/${item.id}`);
});

// PROTECTED OPERATION 3: delete a record (owner or admin only).
itemsRouter.post('/items/:id/delete', (req, res) => {
  const id = parseId(req.params.id);
  const item = id === null ? undefined : findAccessibleItem(id, req.user!);
  if (!item) return res.status(404).render('error', { title: 'Not found', message: 'Item not found.' });

  run('DELETE FROM items WHERE id = ?', item.id);
  const deletedOwnItem = item.owner_id === req.user!.id;
  res.redirect(303, deletedOwnItem ? '/items' : '/admin');
});
