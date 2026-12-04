# Inventory Tracker: Session Management Demo

A mock multi-user inventory app built with **TypeScript + Express 5 + SQLite**. It shows the move from stateless (anonymous) to stateful (authenticated) requests, using **server-side sessions** that tie authentication to role-based authorization.

- **URL:** http://localhost:8000
- **Database:** SQLite file, created and seeded automatically on first start
- **No native modules, no database server.** Works the same on Windows, macOS (Intel and Apple Silicon) and Linux.

---

## Test accounts (pre-seeded)

| Username | Password    | Role  | Notes                                |
|----------|-------------|-------|--------------------------------------|
| `user1`  | `user1pass` | user  | Owns items **1, 2, 3**               |
| `user2`  | `user2pass` | user  | Owns items **4, 5, 6**               |
| `admin`  | `adminpass` | admin | Owns item **7**; can manage everything |

An **anonymous visitor** is anyone without a valid session cookie.

---

## Quick start

Requires **Node.js 22.18 or newer** (Node 24 LTS recommended; see `.nvmrc`). Check with `node --version`. Node runs the TypeScript source directly, so there is no build step.

```bash
npm install
npm start
```

Open **http://localhost:8000**. Stop with `Ctrl+C`.

`npm install` creates `node_modules/` on your machine from `package-lock.json`. That folder is not committed to git. If you only want to run the app (not `npm run typecheck`), `npm install --omit=dev` skips TypeScript.

These commands are the same in Windows PowerShell, Windows cmd, macOS Terminal and Linux shells.

| Script              | What it does                                                   |
|---------------------|----------------------------------------------------------------|
| `npm start`         | Run the server on http://localhost:8000                        |
| `npm run dev`       | Same, restarting automatically when files change               |
| `npm run reset-db`  | Delete and re-seed the database (stop the server first)        |
| `npm run typecheck` | Run the TypeScript compiler's type check                       |

---

## Roles and permissions

| Action                                   | Anonymous | user1 / user2        | admin |
|------------------------------------------|:---------:|:--------------------:|:-----:|
| View home page (public stats)            | ✅        | ✅                   | ✅    |
| View own item list / create items        | ❌ → login | ✅                  | ✅    |
| **View an item's private record**        | ❌ → login | ✅ own only (else 404) | ✅ any |
| **Update an item**                       | ❌ → login | ✅ own only (else 404) | ✅ any |
| **Delete an item**                       | ❌ → login | ✅ own only (else 404) | ✅ any |
| View own profile and sessions            | ❌ → login | ✅                  | ✅    |
| **Admin dashboard** (all users, items, sessions) | ❌ → login | ❌ 403       | ✅    |
| **Revoke another user's sessions**       | ❌ → login | ❌ 403              | ✅    |

Requests for another user's item return **404, not 403**, so a standard user can't tell whether an item ID exists.

## Routes

| Method | Path                               | Access        | Purpose                                   |
|--------|------------------------------------|---------------|-------------------------------------------|
| GET    | `/`                                | public        | Home page                                 |
| GET    | `/login`                           | public        | Login form                                |
| POST   | `/login`                           | public        | Authenticate, create session              |
| POST   | `/logout`                          | authenticated | Destroy session on the server             |
| GET    | `/api/whoami`                      | public        | JSON: current session state (for testing) |
| GET    | `/items`                           | authenticated | List own items                            |
| POST   | `/items`                           | authenticated | Create item (owner = current user)        |
| GET    | `/items/:id`                       | owner / admin | View private record                       |
| POST   | `/items/:id/update`                | owner / admin | Update record                             |
| POST   | `/items/:id/delete`                | owner / admin | Delete record                             |
| GET    | `/profile`                         | authenticated | Own private profile + active sessions     |
| POST   | `/profile/sessions/revoke-others`  | authenticated | Sign out own other sessions               |
| GET    | `/admin`                           | admin         | All users, items, active sessions         |
| POST   | `/admin/users/:id/revoke-sessions` | admin         | Force-logout a user                       |

---

## How sessions work

```
Anonymous request ──► POST /login (username + password)
                          │  verify scrypt hash (constant-time)
                          ▼
              token = 32 random bytes (256-bit), base64url
              INSERT sessions(token_hash = SHA-256(token), user_id, csrf_token, expiries…)
                          │
                          ▼
              Set-Cookie: sid=<token>; HttpOnly; SameSite=Lax; Path=/
                          │
Every later request ──────┘
   loadSession middleware: hash cookie token → look up in sessions table
     • not found / idle-expired / past absolute lifetime → anonymous (stale cookie cleared)
     • valid → req.user = { id, username, role }; idle expiry extended
   requireAuth / requireAdmin middleware → 303 to /login or 403
   item queries: WHERE id = ? AND (owner_id = :me OR :role = 'admin')
```

| Property                | Implementation                                                                  |
|-------------------------|---------------------------------------------------------------------------------|
| Token entropy           | `crypto.randomBytes(32)`: 256 bits from the OS's secure random source           |
| Server-side state       | `sessions` table in SQLite (`src/auth.ts`)                                    |
| Token storage           | Only the **SHA-256 hash** is stored; a leaked DB can't be used to hijack sessions |
| Validation              | Every request; format check, then DB lookup and expiry check                    |
| Idle timeout            | 30 minutes (sliding)                                                            |
| Absolute timeout        | 8 hours after login                                                             |
| Logout                  | Row deleted server-side; replaying the old cookie fails                         |
| Session fixation        | Any existing session is destroyed and a new token issued on every login         |
| Revocation              | Users can sign out other sessions; admins can revoke any user's sessions       |
| Cookie flags            | `HttpOnly`, `SameSite=Lax`, `Path=/`; `Secure` when `COOKIE_SECURE=true` (HTTPS) |
| Cleanup                 | Expired sessions purged every 10 minutes                                        |

### Other security controls

- **Passwords:** scrypt (N=16384, r=8, p=1) with a random 16-byte salt per user; constant-time comparison. Unknown usernames are checked against a dummy hash so response timing doesn't reveal valid usernames.
- **Login errors:** the same message for unknown user and wrong password.
- **Brute force:** 5 failed logins for a username trigger a 60-second lockout (HTTP 429). The counter is in memory and resets on restart.
- **CSRF:** a per-session synchronizer token in every form (`_csrf`), plus an Origin header check on all POSTs and `SameSite=Lax` cookies. Login has no session yet, so it's protected by the Origin check.
- **Broken access control / IDOR:** ownership is enforced inside the SQL query; owner IDs are never taken from the request.
- **Mass assignment:** item create/update read only whitelisted fields.
- **XSS:** EJS `<%= %>` escapes all output; strict Content-Security-Policy with no inline scripts.
- **Headers:** `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cache-Control: no-store` (logged-in pages aren't cached, so Back after logout shows nothing).
- **SQL injection:** parameterized queries only.
- **Errors:** generic error pages; stack traces only in the server log.

---

## Manual test walkthrough

**In a browser:** log in as `user1`, open item 1, then change the URL to `/items/4` (user2's item): you get 404. Log in as `admin` in a private window to see all items and active sessions, and click **Revoke sessions** for user1: user1's next click sends them to the login page.

**With curl** (macOS/Linux; on Windows PowerShell use `curl.exe` instead of `curl`):

```bash
# Anonymous
curl -s http://localhost:8000/api/whoami
# {"authenticated":false,"user":null}

# Log in as user1 (cookie saved to jar.txt)
curl -s -c jar.txt -o /dev/null -w "%{http_code}\n" -d "username=user1&password=user1pass" http://localhost:8000/login
# 303

curl -s -b jar.txt http://localhost:8000/api/whoami
# {"authenticated":true,"user":{"id":1,"username":"user1",...},...}

# Own item vs. another user's item
curl -s -b jar.txt -o /dev/null -w "%{http_code}\n" http://localhost:8000/items/1   # 200
curl -s -b jar.txt -o /dev/null -w "%{http_code}\n" http://localhost:8000/items/4   # 404

# Admin page as a standard user
curl -s -b jar.txt -o /dev/null -w "%{http_code}\n" http://localhost:8000/admin     # 403

# A POST without the CSRF token is rejected
curl -s -b jar.txt -o /dev/null -w "%{http_code}\n" -X POST http://localhost:8000/items/1/delete   # 403
```

On Windows PowerShell, replace `-o /dev/null` with `-o NUL`.

---

## Project layout

```
src/
  server.ts          Express app setup, middleware order, home page, /api/whoami
  config.ts          Port, host, DB path, timeouts (environment variables)
  db.ts              SQLite connection, schema, seed data; `--reset` for npm run reset-db
  auth.ts            Password hashing, session store, session cookie,
                     loadSession / requireAuth / requireAdmin, req.user types
  security.ts        Security headers, Origin check, CSRF check
  routes/items.ts    Item list, create, view, update, delete (+ form helpers)
  routes/account.ts  Login/logout, profile, admin dashboard
views/               EJS templates
public/style.css
```

## Configuration

| Variable        | Default                  | Purpose                                         |
|-----------------|--------------------------|-------------------------------------------------|
| `PORT`          | `8000`                   | HTTP port                                       |
| `HOST`          | `127.0.0.1`              | Bind address                                    |
| `DB_PATH`       | `./data/inventory.db`    | SQLite file location                            |
| `COOKIE_SECURE` | `false`                  | Set `true` only when served over HTTPS          |

## Troubleshooting

- **`Cannot find module 'node:sqlite'` or a "No such built-in module" error:** your Node.js is too old (22.18+ is needed). A `SyntaxError` on TypeScript syntax such as `interface` means the same thing. Install Node 24 LTS from nodejs.org (or `nvm install 24`).
- **Port 8000 already in use:** stop the other program, or run with another port (`PORT=8080 npm start` on macOS/Linux, `$env:PORT=8080; npm start` in PowerShell) and use that port in the URL.
- **Want a clean slate:** `npm run reset-db` (stop the server first).
- **`localhost` doesn't connect:** try http://127.0.0.1:8000.
