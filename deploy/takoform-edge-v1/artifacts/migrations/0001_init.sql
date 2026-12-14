-- Takos RSS initial schema (Takoform Edge SQLiteDatabase 1.0.0 / Cloudflare D1)
CREATE TABLE IF NOT EXISTS feeds (
  id TEXT PRIMARY KEY,
  url TEXT NOT NULL UNIQUE,
  site_url TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  folder TEXT NOT NULL DEFAULT '',
  etag TEXT,
  last_modified TEXT,
  last_fetched_at TEXT,
  last_error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_feeds_folder_title ON feeds (folder ASC, title ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_feeds_last_fetched ON feeds (last_fetched_at ASC, id ASC);

CREATE TABLE IF NOT EXISTS entries (
  id TEXT PRIMARY KEY,
  feed_id TEXT NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
  guid TEXT NOT NULL,
  url TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  author TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  content_text TEXT NOT NULL DEFAULT '',
  content_blocks_json TEXT NOT NULL DEFAULT '[]',
  published_at TEXT NOT NULL,
  content_hash TEXT NOT NULL DEFAULT '',
  is_read INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1)),
  is_starred INTEGER NOT NULL DEFAULT 0 CHECK (is_starred IN (0, 1)),
  created_at TEXT NOT NULL,
  UNIQUE (feed_id, guid)
);

CREATE INDEX IF NOT EXISTS idx_entries_published ON entries (published_at DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_entries_feed_published ON entries (feed_id, published_at DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_entries_read_published ON entries (is_read, published_at DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_entries_starred_published ON entries (is_starred, published_at DESC, id ASC);

CREATE VIRTUAL TABLE IF NOT EXISTS entries_fts USING fts5(
  entry_id UNINDEXED,
  feed_id UNINDEXED,
  title,
  summary,
  content_text,
  author,
  tokenize = 'unicode61'
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
