# Diary API Worker (Cloudflare Workers + D1)

Backend for `/diary/` on `https://alexzhong233.tech`, providing strict server-side `public`/`private` visibility isolation and authenticated CRUD backed by Cloudflare D1.

Default API endpoint: `https://api.alexzhong233.tech` (configurable in `wrangler.toml` and `diary/index.html`).

## 1. Create the D1 Database

```bash
cd worker
npx wrangler d1 create diary-db
```

Copy the returned `database_id` into `worker/wrangler.toml` replacing `REPLACE_WITH_D1_DATABASE_ID`.

## 2. Apply the Schema

```bash
npx wrangler d1 execute diary-db --remote --file=./schema.sql
```

(Use `--local` instead of `--remote` when testing locally with `npx wrangler dev`.)

## 3. Generate Secrets

Do **not** commit real passwords or secrets to Git.

Generate a `PBKDF2/SHA-256` hash for your admin password (format: `pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>`; note Cloudflare Workers Web Crypto enforces a hard cap of **100,000** PBKDF2 iterations):

```bash
node -e '
const crypto = require("crypto");
const password = process.argv[1];
const iterations = 100000;
const salt = crypto.randomBytes(16);
const hash = crypto.pbkdf2Sync(password, salt, iterations, 32, "sha256");
console.log(`pbkdf2_sha256$${iterations}$${salt.toString("base64")}$${hash.toString("base64")}`);
' 'YOUR_STRONG_PASSWORD'
```

Generate a random session signing secret:

```bash
node -e 'console.log(require("crypto").randomBytes(32).toString("base64url"))'
```

Store both as Cloudflare Worker secrets:

```bash
npx wrangler secret put ADMIN_PASSWORD_HASH
npx wrangler secret put SESSION_SECRET
```

## 4. Deploy & Bind Custom Domain

```bash
npx wrangler deploy
```

In `worker/wrangler.toml`, uncomment the `routes` block (or bind `api.alexzhong233.tech` under **Workers & Pages → alexzhong233-diary-api → Settings → Domains & Routes** in the Cloudflare Dashboard).

Because `alexzhong233.tech` and `api.alexzhong233.tech` share the same registrable domain, the `HttpOnly; Secure; SameSite=Lax` session cookie works cleanly across both with `credentials: "include"`. All state-changing requests (`POST`/`PUT`/`DELETE`) additionally require an exact `Origin` match against `ALLOWED_ORIGIN`.

> **Recommended hardening**: Add a Cloudflare WAF Rate Limiting rule for `POST https://api.alexzhong233.tech/api/auth/login` (e.g. 5 requests / minute per IP) to throttle password brute-force attempts.

## API Summary

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| `GET` | `/api/health` | Public | Liveness check |
| `GET` | `/api/auth/me` | Public | Returns `{ authenticated: boolean }` |
| `POST` | `/api/auth/login` | Public | Verifies password, sets `diary_session` cookie |
| `POST` | `/api/auth/logout` | Public | Clears `diary_session` cookie |
| `GET` | `/api/entries` | Public / Auth | Supports `?tag=` and `?visibility=` (private requires auth) |
| `GET` | `/api/entries/:id` | Public / Auth | Returns `404` for private entries when unauthenticated |
| `POST` | `/api/entries` | Auth | Creates an entry |
| `PUT` | `/api/entries/:id` | Auth | Updates an entry |
| `DELETE` | `/api/entries/:id` | Auth | Deletes an entry |
