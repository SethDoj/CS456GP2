# Inventory Tracker: Session Management Demo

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
