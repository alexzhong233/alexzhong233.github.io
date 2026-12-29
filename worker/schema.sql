-- D1 schema for alexzhong233 diary/journal API
-- Apply with:
--   npx wrangler d1 execute diary-db --remote --file=./schema.sql

CREATE TABLE IF NOT EXISTS entries (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  visibility TEXT NOT NULL CHECK (visibility IN ('public', 'private')) DEFAULT 'public',
  tags TEXT NOT NULL DEFAULT '[]',
  mood TEXT NOT NULL DEFAULT '',
  entry_date TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_entries_visibility_date
  ON entries (visibility, entry_date DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_entries_date
  ON entries (entry_date DESC, created_at DESC);
