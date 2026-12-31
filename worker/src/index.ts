export interface Env {
  DB: D1Database;
  ALLOWED_ORIGIN: string;
  ADMIN_PASSWORD_HASH: string;
  SESSION_SECRET: string;
}

interface EntryRow {
  id: string;
  title: string;
  body: string;
  visibility: "public" | "private";
  tags: string;
  mood: string;
  entry_date: string;
  created_at: string;
  updated_at: string;
}

interface EntryDTO {
  id: string;
  title: string;
  body: string;
  visibility: "public" | "private";
  tags: string[];
  mood: string;
  entry_date: string;
  created_at: string;
  updated_at: string;
}

interface EntryInput {
  title: string;
  body: string;
  visibility: "public" | "private";
  tags: string[];
  mood: string;
  entry_date: string;
}

const SESSION_COOKIE_NAME = "diary_session";
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days
const MAX_TITLE_LEN = 200;
const MAX_BODY_LEN = 100_000;
const MAX_MOOD_LEN = 40;
const MAX_TAGS = 12;
const MAX_TAG_LEN = 32;
const DEFAULT_PAGE_LIMIT = 100;
const MAX_PAGE_LIMIT = 200;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const ID_RE = /^[a-zA-Z0-9_-]{1,80}$/;

function corsHeaders(request: Request, env: Env): Headers {
  const headers = new Headers();
  const origin = request.headers.get("Origin");
  const allowed = (env.ALLOWED_ORIGIN || "").trim();

  if (origin && allowed && origin === allowed) {
    headers.set("Access-Control-Allow-Origin", allowed);
    headers.set("Access-Control-Allow-Credentials", "true");
    headers.set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Content-Type, X-Diary-Request");
    headers.set("Access-Control-Max-Age", "86400");
    headers.set("Vary", "Origin");
  }

  return headers;
}

function isAllowedWriteOrigin(request: Request, env: Env): boolean {
  const allowed = (env.ALLOWED_ORIGIN || "").trim();
  const origin = (request.headers.get("Origin") || "").trim();
  return Boolean(allowed && origin && origin === allowed);
}

function jsonResponse(
  data: unknown,
  status: number,
  request: Request,
  env: Env,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = corsHeaders(request, env);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }
  return new Response(JSON.stringify(data), { status, headers });
}

function errorResponse(
  message: string,
  status: number,
  request: Request,
  env: Env,
): Response {
  return jsonResponse({ error: message }, status, request, env);
}

// --- Base64 & Constant-Time Helpers ---

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  return base64ToBytes(padded + "=".repeat(padLen));
}

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

// --- Password Verification (PBKDF2/SHA-256) ---

async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  if (!password || !storedHash) return false;
  const parts = storedHash.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") return false;

  const iterations = Number(parts[1]);
  // Cloudflare Workers Web Crypto PBKDF2 enforces a hard cap of 100,000 iterations.
  if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > 100_000) {
    return false;
  }

  let salt: Uint8Array;
  let expected: Uint8Array;
  try {
    salt = base64ToBytes(parts[2]);
    expected = base64ToBytes(parts[3]);
  } catch {
    return false;
  }
  if (salt.length < 8 || expected.length < 16) return false;

  const encoder = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );

  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations,
    },
    keyMaterial,
    expected.length * 8,
  );

  return timingSafeEqual(new Uint8Array(derivedBits), expected);
}

// --- Session Cookie (HMAC-SHA256) ---

async function importHmacKey(secret: string): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

async function createSessionToken(secret: string): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    sub: "admin",
    iat: nowSec,
    exp: nowSec + SESSION_TTL_SECONDS,
  };
  const payloadBytes = new TextEncoder().encode(JSON.stringify(payload));
  const payloadB64 = bytesToBase64Url(payloadBytes);
  const key = await importHmacKey(secret);
  const sigBuf = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(payloadB64),
  );
  const sigB64 = bytesToBase64Url(new Uint8Array(sigBuf));
  return `${payloadB64}.${sigB64}`;
}

function getCookie(request: Request, name: string): string | null {
  const header = request.headers.get("Cookie");
  if (!header) return null;
  const pairs = header.split(";");
  for (const pair of pairs) {
    const idx = pair.indexOf("=");
    if (idx === -1) continue;
    const key = pair.slice(0, idx).trim();
    if (key === name) {
      return pair.slice(idx + 1).trim();
    }
  }
  return null;
}

async function isAuthenticated(request: Request, env: Env): Promise<boolean> {
  if (!env.SESSION_SECRET) return false;
  const token = getCookie(request, SESSION_COOKIE_NAME);
  if (!token) return false;

  const dot = token.indexOf(".");
  if (dot <= 0 || dot === token.length - 1) return false;

  const payloadB64 = token.slice(0, dot);
  const sigB64 = token.slice(dot + 1);

  try {
    const key = await importHmacKey(env.SESSION_SECRET);
    const expectedSig = new Uint8Array(
      await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payloadB64)),
    );
    const actualSig = base64UrlToBytes(sigB64);
    if (!timingSafeEqual(expectedSig, actualSig)) return false;

    const payloadJson = new TextDecoder().decode(base64UrlToBytes(payloadB64));
    const payload = JSON.parse(payloadJson) as { sub?: string; exp?: number };
    const nowSec = Math.floor(Date.now() / 1000);
    return payload.sub === "admin" && typeof payload.exp === "number" && payload.exp > nowSec;
  } catch {
    return false;
  }
}

function buildSessionCookie(token: string, maxAge: number): string {
  return `${SESSION_COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

// --- Data Parsing & Validation ---

function parseTags(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((t): t is string => typeof t === "string").slice(0, MAX_TAGS);
  } catch {
    return [];
  }
}

function rowToDTO(row: EntryRow): EntryDTO {
  return {
    id: row.id,
    title: row.title,
    body: row.body,
    visibility: row.visibility === "private" ? "private" : "public",
    tags: parseTags(row.tags),
    mood: row.mood || "",
    entry_date: row.entry_date,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function todayShanghaiISO(): string {
  try {
    return new Intl.DateTimeFormat("en-CA", {
      timeZone: "Asia/Shanghai",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    }).format(new Date());
  } catch {
    return new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString().slice(0, 10);
  }
}

function isValidCalendarDate(dateStr: string): boolean {
  if (!DATE_RE.test(dateStr)) return false;
  const [y, m, d] = dateStr.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return (
    dt.getUTCFullYear() === y &&
    dt.getUTCMonth() === m - 1 &&
    dt.getUTCDate() === d
  );
}

function validateEntryInput(raw: unknown): { ok: true; value: EntryInput } | { ok: false; error: string } {
  if (!raw || typeof raw !== "object") {
    return { ok: false, error: "Invalid JSON payload." };
  }
  const obj = raw as Record<string, unknown>;

  const title = typeof obj.title === "string" ? obj.title.trim() : "";
  if (!title) return { ok: false, error: "title is required." };
  if (title.length > MAX_TITLE_LEN) return { ok: false, error: `title must be <= ${MAX_TITLE_LEN} chars.` };

  const body = typeof obj.body === "string" ? obj.body : "";
  if (body.length > MAX_BODY_LEN) return { ok: false, error: `body must be <= ${MAX_BODY_LEN} chars.` };

  const visibility = obj.visibility;
  if (visibility !== "public" && visibility !== "private") {
    return { ok: false, error: "visibility must be 'public' or 'private'." };
  }

  let tags: string[] = [];
  if (Array.isArray(obj.tags)) {
    const seen = new Set<string>();
    for (const item of obj.tags) {
      if (typeof item !== "string") continue;
      const clean = item.trim().toLowerCase().slice(0, MAX_TAG_LEN);
      if (clean && !seen.has(clean)) {
        seen.add(clean);
        tags.push(clean);
      }
      if (tags.length >= MAX_TAGS) break;
    }
  } else if (typeof obj.tags === "string" && obj.tags.trim()) {
    const seen = new Set<string>();
    for (const item of obj.tags.split(",")) {
      const clean = item.trim().toLowerCase().slice(0, MAX_TAG_LEN);
      if (clean && !seen.has(clean)) {
        seen.add(clean);
        tags.push(clean);
      }
      if (tags.length >= MAX_TAGS) break;
    }
  }

  const mood = typeof obj.mood === "string" ? obj.mood.trim().slice(0, MAX_MOOD_LEN) : "";

  const entryDate =
    typeof obj.entry_date === "string" && obj.entry_date.trim()
      ? obj.entry_date.trim()
      : todayShanghaiISO();
  if (!isValidCalendarDate(entryDate)) {
    return { ok: false, error: "entry_date must be a valid YYYY-MM-DD date." };
  }

  return {
    ok: true,
    value: { title, body, visibility, tags, mood, entry_date: entryDate },
  };
}

async function readJsonBody(request: Request): Promise<unknown | null> {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

// --- Main Router ---

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method.toUpperCase();

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    // Reject cross-origin and sibling-subdomain CSRF on all state-changing requests.
    if (method !== "GET" && method !== "HEAD" && !isAllowedWriteOrigin(request, env)) {
      return errorResponse("Forbidden origin.", 403, request, env);
    }

    try {
      // Health check
      if (method === "GET" && (path === "/" || path === "/api/health")) {
        return jsonResponse({ ok: true, service: "alexzhong233-diary-api" }, 200, request, env);
      }

      // Auth: login
      if (method === "POST" && path === "/api/auth/login") {
        if (!env.ADMIN_PASSWORD_HASH || !env.SESSION_SECRET) {
          return errorResponse("Server authentication is not configured.", 503, request, env);
        }
        const payload = await readJsonBody(request);
        const password =
          payload && typeof payload === "object" && typeof (payload as Record<string, unknown>).password === "string"
            ? ((payload as Record<string, unknown>).password as string)
            : "";

        const valid = await verifyPassword(password, env.ADMIN_PASSWORD_HASH);
        if (!valid) {
          return errorResponse("Invalid credentials.", 401, request, env);
        }

        const token = await createSessionToken(env.SESSION_SECRET);
        return jsonResponse(
          { authenticated: true },
          200,
          request,
          env,
          { "Set-Cookie": buildSessionCookie(token, SESSION_TTL_SECONDS) },
        );
      }

      // Auth: logout
      if (method === "POST" && path === "/api/auth/logout") {
        return jsonResponse(
          { authenticated: false },
          200,
          request,
          env,
          { "Set-Cookie": buildSessionCookie("", 0) },
        );
      }

      // Auth: me
      if (method === "GET" && path === "/api/auth/me") {
        const authed = await isAuthenticated(request, env);
        return jsonResponse({ authenticated: authed }, 200, request, env);
      }

      // Entries: list
      if (method === "GET" && path === "/api/entries") {
        const authed = await isAuthenticated(request, env);
        const visibilityParam = (url.searchParams.get("visibility") || "").trim().toLowerCase();
        const tagParam = (url.searchParams.get("tag") || "").trim().toLowerCase();

        // Strict server-side visibility isolation
        if (!authed && visibilityParam === "private") {
          return jsonResponse({ entries: [], authenticated: false }, 200, request, env);
        }

        const conditions: string[] = [];
        const binds: unknown[] = [];

        if (!authed) {
          conditions.push("visibility = ?");
          binds.push("public");
        } else if (visibilityParam === "public" || visibilityParam === "private") {
          conditions.push("visibility = ?");
          binds.push(visibilityParam);
        }

        if (tagParam) {
          conditions.push(
            "EXISTS (SELECT 1 FROM json_each(entries.tags) WHERE lower(json_each.value) = ?)",
          );
          binds.push(tagParam);
        }

        const rawLimit = Number(url.searchParams.get("limit"));
        const limit = Number.isInteger(rawLimit) && rawLimit > 0
          ? Math.min(rawLimit, MAX_PAGE_LIMIT)
          : DEFAULT_PAGE_LIMIT;
        const rawOffset = Number(url.searchParams.get("offset"));
        const offset = Number.isInteger(rawOffset) && rawOffset >= 0 ? rawOffset : 0;

        const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
        const sql = `
          SELECT id, title, body, visibility, tags, mood, entry_date, created_at, updated_at
          FROM entries
          ${whereClause}
          ORDER BY entry_date DESC, created_at DESC
          LIMIT ? OFFSET ?
        `;

        const result = await env.DB.prepare(sql).bind(...binds, limit, offset).all<EntryRow>();
        const entries = (result.results || []).map(rowToDTO);
        return jsonResponse({ entries, authenticated: authed, limit, offset }, 200, request, env);
      }

      // Entries: create (auth required)
      if (method === "POST" && path === "/api/entries") {
        const authed = await isAuthenticated(request, env);
        if (!authed) return errorResponse("Authentication required.", 401, request, env);

        const raw = await readJsonBody(request);
        const parsed = validateEntryInput(raw);
        if (!parsed.ok) return errorResponse(parsed.error, 400, request, env);

        const now = new Date().toISOString();
        const id = crypto.randomUUID();
        const v = parsed.value;

        await env.DB.prepare(
          `INSERT INTO entries (id, title, body, visibility, tags, mood, entry_date, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
          .bind(id, v.title, v.body, v.visibility, JSON.stringify(v.tags), v.mood, v.entry_date, now, now)
          .run();

        const created: EntryDTO = {
          id,
          title: v.title,
          body: v.body,
          visibility: v.visibility,
          tags: v.tags,
          mood: v.mood,
          entry_date: v.entry_date,
          created_at: now,
          updated_at: now,
        };
        return jsonResponse({ entry: created }, 201, request, env);
      }

      // Entries: single item routes (/api/entries/:id)
      const entryMatch = path.match(/^\/api\/entries\/([^/]+)$/);
      if (entryMatch) {
        let id: string;
        try {
          id = decodeURIComponent(entryMatch[1]);
        } catch {
          return errorResponse("Invalid entry id.", 400, request, env);
        }
        if (!ID_RE.test(id)) return errorResponse("Invalid entry id.", 400, request, env);

        // GET /api/entries/:id
        if (method === "GET") {
          const authed = await isAuthenticated(request, env);
          const sql = authed
            ? `SELECT id, title, body, visibility, tags, mood, entry_date, created_at, updated_at FROM entries WHERE id = ?`
            : `SELECT id, title, body, visibility, tags, mood, entry_date, created_at, updated_at FROM entries WHERE id = ? AND visibility = 'public'`;

          const row = await env.DB.prepare(sql).bind(id).first<EntryRow>();
          if (!row) return errorResponse("Entry not found.", 404, request, env);
          return jsonResponse({ entry: rowToDTO(row) }, 200, request, env);
        }

        // PUT /api/entries/:id (auth required)
        if (method === "PUT") {
          const authed = await isAuthenticated(request, env);
          if (!authed) return errorResponse("Authentication required.", 401, request, env);

          const raw = await readJsonBody(request);
          const parsed = validateEntryInput(raw);
          if (!parsed.ok) return errorResponse(parsed.error, 400, request, env);

          const existing = await env.DB.prepare(`SELECT id, created_at FROM entries WHERE id = ?`)
            .bind(id)
            .first<{ id: string; created_at: string }>();
          if (!existing) return errorResponse("Entry not found.", 404, request, env);

          const now = new Date().toISOString();
          const v = parsed.value;
          await env.DB.prepare(
            `UPDATE entries
             SET title = ?, body = ?, visibility = ?, tags = ?, mood = ?, entry_date = ?, updated_at = ?
             WHERE id = ?`,
          )
            .bind(v.title, v.body, v.visibility, JSON.stringify(v.tags), v.mood, v.entry_date, now, id)
            .run();

          const updated: EntryDTO = {
            id,
            title: v.title,
            body: v.body,
            visibility: v.visibility,
            tags: v.tags,
            mood: v.mood,
            entry_date: v.entry_date,
            created_at: existing.created_at,
            updated_at: now,
          };
          return jsonResponse({ entry: updated }, 200, request, env);
        }

        // DELETE /api/entries/:id (auth required)
        if (method === "DELETE") {
          const authed = await isAuthenticated(request, env);
          if (!authed) return errorResponse("Authentication required.", 401, request, env);

          const res = await env.DB.prepare(`DELETE FROM entries WHERE id = ?`).bind(id).run();
          const changes = res.meta?.changes ?? 0;
          if (changes === 0) return errorResponse("Entry not found.", 404, request, env);

          return jsonResponse({ deleted: true, id }, 200, request, env);
        }
      }

      return errorResponse("Not found.", 404, request, env);
    } catch (err) {
      console.error("Worker error:", err);
      return errorResponse("Internal server error.", 500, request, env);
    }
  },
};
