/**
 * Transactional SQLite repository & AI Digest builder for Takos RSS.
 * Powered by `@takos-inc/edge-kit/sqlite` (dual Edge SQLiteDatabase/1.0.0 + Cloudflare D1).
 */

import {
  createEdgeSqliteClient,
  type AnySqliteBinding,
  type EdgeSqlValue,
  type SqlStatement,
} from "@takos-inc/edge-kit/sqlite";
import type { ParsedFeed, ParsedFeedEntry } from "../shared/feed-parser";
import { truncateCodePoints, type SafeBlock } from "../shared/sanitize";

export class ConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConflictError";
  }
}

export class ValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ValidationError";
  }
}

export interface FeedRecord {
  id: string;
  url: string;
  site_url: string;
  title: string;
  description: string;
  folder: string;
  etag: string | null;
  last_modified: string | null;
  last_fetched_at: string | null;
  last_error: string | null;
  unread_count: number;
  total_count: number;
  created_at: string;
  updated_at: string;
}

export interface EntrySummary {
  id: string;
  feed_id: string;
  feed_title: string;
  feed_folder: string;
  guid: string;
  url: string;
  title: string;
  author: string;
  summary: string;
  published_at: string;
  is_read: boolean;
  is_starred: boolean;
}

export interface EntryDetail extends EntrySummary {
  content_text: string;
  content_blocks: SafeBlock[];
}

export interface ReaderSettings {
  background_sync_enabled: boolean;
  cron_provisioned: boolean;
  effective_background_sync: boolean;
}

interface RawFeedRow {
  id: string;
  url: string;
  site_url: string;
  title: string;
  description: string;
  folder: string;
  etag: string | null;
  last_modified: string | null;
  last_fetched_at: string | null;
  last_error: string | null;
  unread_count: number;
  total_count: number;
  created_at: string;
  updated_at: string;
}

interface RawEntrySummaryRow {
  id: string;
  feed_id: string;
  feed_title: string;
  feed_folder: string;
  guid: string;
  url: string;
  title: string;
  author: string;
  summary: string;
  published_at: string;
  is_read: number;
  is_starred: number;
}

interface RawEntryDetailRow extends RawEntrySummaryRow {
  content_text: string;
  content_blocks_json: string;
}

const ENTRY_UPSERT_CHUNK_SIZE = 7; // 7 * 12 = 84 params (<= 100 D1/Edge SQLite limit)

function rowToFeed(r: RawFeedRow): FeedRecord {
  return {
    id: r.id,
    url: r.url,
    site_url: r.site_url ?? "",
    title: r.title,
    description: r.description ?? "",
    folder: r.folder ?? "",
    etag: r.etag ?? null,
    last_modified: r.last_modified ?? null,
    last_fetched_at: r.last_fetched_at ?? null,
    last_error: r.last_error ?? null,
    unread_count: Number(r.unread_count ?? 0),
    total_count: Number(r.total_count ?? 0),
    created_at: r.created_at,
    updated_at: r.updated_at,
  };
}

function rowToSummary(r: RawEntrySummaryRow): EntrySummary {
  return {
    id: r.id,
    feed_id: r.feed_id,
    feed_title: r.feed_title ?? "",
    feed_folder: r.feed_folder ?? "",
    guid: r.guid,
    url: r.url ?? "",
    title: r.title,
    author: r.author ?? "",
    summary: r.summary ?? "",
    published_at: r.published_at,
    is_read: Number(r.is_read) === 1,
    is_starred: Number(r.is_starred) === 1,
  };
}

function parseBlocksJson(raw: string): SafeBlock[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as SafeBlock[]) : [];
  } catch {
    return [];
  }
}

export function buildSafeFtsQuery(raw: string): string | null {
  const tokens = raw
    .normalize("NFKC")
    .trim()
    .split(/[^\p{L}\p{N}]+/u)
    .filter((tok) => tok.length > 0)
    .slice(0, 12);
  if (tokens.length === 0) return null;
  return tokens.map((tok) => `"${tok}"*`).join(" ");
}

export function clampLimit(raw: unknown, fallback = 50, max = 90): number {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : NaN;
  if (!Number.isFinite(n)) return fallback;
  return Math.max(1, Math.min(max, Math.floor(n)));
}

export function clampOffset(raw: unknown): number {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : NaN;
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(100_000, Math.floor(n));
}

export async function getReaderSettings(
  binding: AnySqliteBinding,
  cronProvisioned: boolean,
): Promise<ReaderSettings> {
  const db = createEdgeSqliteClient(binding);
  const row = await db.queryFirst<{ value: string }>(
    "SELECT value FROM settings WHERE key = 'background_sync_enabled' LIMIT 1",
  );
  const enabled = row ? row.value === "1" : cronProvisioned;
  return {
    background_sync_enabled: enabled,
    cron_provisioned: cronProvisioned,
    effective_background_sync: cronProvisioned && enabled,
  };
}

export async function updateReaderSettings(
  binding: AnySqliteBinding,
  cronProvisioned: boolean,
  input: { background_sync_enabled?: boolean },
): Promise<ReaderSettings> {
  const db = createEdgeSqliteClient(binding);
  const now = new Date().toISOString();
  if (typeof input.background_sync_enabled === "boolean") {
    await db.execute(
      `INSERT INTO settings (key, value, updated_at) VALUES ('background_sync_enabled', ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      [input.background_sync_enabled ? "1" : "0", now],
    );
  }
  return getReaderSettings(binding, cronProvisioned);
}

export async function listFeeds(
  binding: AnySqliteBinding,
  options: { limit?: number; offset?: number } = {},
): Promise<{ feeds: FeedRecord[]; total: number; limit: number; offset: number }> {
  const db = createEdgeSqliteClient(binding);
  const limit = clampLimit(options.limit, 200, 200);
  const offset = clampOffset(options.offset);
  const countRow = await db.queryFirst<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM feeds");
  const rows = await db.query<RawFeedRow>(
    `SELECT f.id, f.url, f.site_url, f.title, f.description, f.folder,
            f.etag, f.last_modified, f.last_fetched_at, f.last_error, f.created_at, f.updated_at,
            COUNT(e.id) AS total_count,
            SUM(CASE WHEN e.is_read = 0 THEN 1 ELSE 0 END) AS unread_count
     FROM feeds f
     LEFT JOIN entries e ON e.feed_id = f.id
     GROUP BY f.id
     ORDER BY f.folder ASC, f.title ASC, f.id ASC
     LIMIT ? OFFSET ?`,
    [limit, offset],
  );
  return {
    feeds: rows.map(rowToFeed),
    total: Number(countRow?.cnt ?? 0),
    limit,
    offset,
  };
}

/**
 * Selects the next batch of feeds for refresh ordered by oldest `last_fetched_at`
 * (never-fetched feeds first) with a stable `id ASC` tiebreaker so all subscriptions
 * rotate fairly even when total subscriptions exceed per-invocation D1 Free query budgets.
 */
export async function listFeedsForRefresh(
  binding: AnySqliteBinding,
  maxFeeds = 20,
): Promise<FeedRecord[]> {
  const db = createEdgeSqliteClient(binding);
  const safeMax = Math.max(1, Math.min(20, Math.floor(maxFeeds)));
  const rows = await db.query<RawFeedRow>(
    `SELECT f.id, f.url, f.site_url, f.title, f.description, f.folder,
            f.etag, f.last_modified, f.last_fetched_at, f.last_error, f.created_at, f.updated_at,
            0 AS total_count,
            0 AS unread_count
     FROM feeds f
     ORDER BY COALESCE(f.last_fetched_at, '') ASC, f.id ASC
     LIMIT ?`,
    [safeMax],
  );
  return rows.map(rowToFeed);
}

/**
 * Resolves exact ID first before falling back to URL lookup.
 */
export async function findFeedByIdOrUrl(
  binding: AnySqliteBinding,
  idOrUrl: string,
): Promise<FeedRecord | null> {
  const trimmed = idOrUrl.trim();
  if (!trimmed) return null;
  const db = createEdgeSqliteClient(binding);
  const selectBase = `SELECT f.id, f.url, f.site_url, f.title, f.description, f.folder,
            f.etag, f.last_modified, f.last_fetched_at, f.last_error, f.created_at, f.updated_at,
            COUNT(e.id) AS total_count,
            SUM(CASE WHEN e.is_read = 0 THEN 1 ELSE 0 END) AS unread_count
     FROM feeds f
     LEFT JOIN entries e ON e.feed_id = f.id`;
  const byId = await db.queryFirst<RawFeedRow>(
    `${selectBase} WHERE f.id = ? GROUP BY f.id LIMIT 1`,
    [trimmed],
  );
  if (byId) return rowToFeed(byId);

  const byUrl = await db.queryFirst<RawFeedRow>(
    `${selectBase} WHERE f.url = ? GROUP BY f.id LIMIT 1`,
    [trimmed],
  );
  return byUrl ? rowToFeed(byUrl) : null;
}

/**
 * Builds atomic multi-row `INSERT ... ON CONFLICT(feed_id, guid) DO UPDATE ... RETURNING id`
 * statements plus authoritative FTS5 sync statements (`SELECT ... FROM entries`) so:
 * - Concurrent refreshes NEVER create orphaned FTS5 rows
 * - Feed metadata + all entries + FTS5 commit or roll back in ONE single transaction
 * - Revised entries update content while preserving `is_read` and `is_starred`
 * - Each statement stays <= 84 params (< 100 D1/Edge limit) and <= 46 statements/tx (< 100 limit)
 */
function buildEntryUpsertBatchStatements(
  feedId: string,
  entries: readonly ParsedFeedEntry[],
  now: string,
): {
  stmts: SqlStatement[];
  upsertIndices: number[];
  generatedIds: Set<string>;
} {
  const deduped: ParsedFeedEntry[] = [];
  const seen = new Set<string>();
  for (const e of entries) {
    if (seen.has(e.guid)) continue;
    seen.add(e.guid);
    deduped.push(e);
  }

  const stmts: SqlStatement[] = [];
  const upsertIndices: number[] = [];
  const generatedIds = new Set<string>();

  for (let i = 0; i < deduped.length; i += ENTRY_UPSERT_CHUNK_SIZE) {
    const chunk = deduped.slice(i, i + ENTRY_UPSERT_CHUNK_SIZE);
    const valuesSql: string[] = [];
    const params: EdgeSqlValue[] = [];
    const guids: string[] = [];

    for (const entry of chunk) {
      const id = crypto.randomUUID();
      generatedIds.add(id);
      guids.push(entry.guid);
      valuesSql.push("(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)");
      params.push(
        id,
        feedId,
        entry.guid,
        entry.url,
        truncateCodePoints(entry.title, 400),
        truncateCodePoints(entry.author, 160),
        truncateCodePoints(entry.summary, 400),
        truncateCodePoints(entry.content_text, 32 * 1024),
        JSON.stringify(entry.content_blocks),
        entry.published_at,
        entry.content_hash,
        now,
      );
    }

    upsertIndices.push(stmts.length);
    stmts.push({
      sql: `INSERT INTO entries (
              id, feed_id, guid, url, title, author, summary, content_text,
              content_blocks_json, published_at, content_hash, is_read, is_starred, created_at
            ) VALUES ${valuesSql.join(", ")}
            ON CONFLICT(feed_id, guid) DO UPDATE SET
              url = excluded.url,
              title = excluded.title,
              author = excluded.author,
              summary = excluded.summary,
              content_text = excluded.content_text,
              content_blocks_json = excluded.content_blocks_json,
              published_at = excluded.published_at,
              content_hash = excluded.content_hash
            WHERE entries.content_hash != excluded.content_hash
            RETURNING id`,
      params,
    });

    const guidPlaceholders = guids.map(() => "?").join(", ");
    stmts.push({
      sql: `DELETE FROM entries_fts
            WHERE entry_id IN (SELECT id FROM entries WHERE feed_id = ? AND guid IN (${guidPlaceholders}))`,
      params: [feedId, ...guids],
    });
    stmts.push({
      sql: `INSERT INTO entries_fts (entry_id, feed_id, title, summary, content_text, author)
            SELECT id, feed_id, title, summary, content_text, author
            FROM entries
            WHERE feed_id = ? AND guid IN (${guidPlaceholders})`,
      params: [feedId, ...guids],
    });
  }

  return { stmts, upsertIndices, generatedIds };
}

function countUpsertResults(
  txResults: readonly { rows: readonly Record<string, unknown>[] }[],
  offset: number,
  upsertIndices: readonly number[],
  generatedIds: ReadonlySet<string>,
): { added: number; updated: number } {
  let added = 0;
  let updated = 0;
  for (const idx of upsertIndices) {
    const rows = txResults[offset + idx]?.rows ?? [];
    for (const r of rows) {
      const id = typeof r.id === "string" ? r.id : "";
      if (!id) continue;
      if (generatedIds.has(id)) added++;
      else updated++;
    }
  }
  return { added, updated };
}

/**
 * Atomically subscribes to a feed and inserts all initial entries + FTS5 rows
 * in ONE single transaction (rolls back completely if any entry fails).
 */
export async function insertFeedWithEntries(
  binding: AnySqliteBinding,
  input: {
    url: string;
    parsed: ParsedFeed;
    titleOverride?: string;
    folder?: string;
    etag: string | null;
    lastModified: string | null;
  },
): Promise<{ feed: FeedRecord; addedEntries: number }> {
  const db = createEdgeSqliteClient(binding);
  const now = new Date().toISOString();
  const feedId = crypto.randomUUID();
  const title = truncateCodePoints(
    input.titleOverride?.trim() || input.parsed.title || input.url,
    240,
  );
  const folder = truncateCodePoints(input.folder?.trim() ?? "", 80);

  const existing = await findFeedByIdOrUrl(binding, input.url);
  if (existing) {
    throw new ConflictError(`Already subscribed to feed: ${input.url}`);
  }

  const entryBatch = buildEntryUpsertBatchStatements(feedId, input.parsed.entries, now);
  const feedInsertStmt: SqlStatement = {
    sql: `INSERT INTO feeds (
            id, url, site_url, title, description, folder, etag, last_modified,
            last_fetched_at, last_error, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
    params: [
      feedId,
      input.url,
      input.parsed.site_url,
      title,
      truncateCodePoints(input.parsed.description, 400),
      folder,
      input.etag,
      input.lastModified,
      now,
      now,
      now,
    ],
  };

  let txResults: { rows: Record<string, unknown>[] }[];
  try {
    txResults = await db.transaction([feedInsertStmt, ...entryBatch.stmts]);
  } catch (err) {
    const raced = await findFeedByIdOrUrl(binding, input.url);
    if (raced) {
      throw new ConflictError(`Already subscribed to feed: ${input.url}`);
    }
    throw err;
  }

  const { added } = countUpsertResults(txResults, 1, entryBatch.upsertIndices, entryBatch.generatedIds);
  return { feed: (await findFeedByIdOrUrl(binding, feedId))!, addedEntries: added };
}

/**
 * Atomically upserts refreshed entries, refreshes FTS5 from authoritative `entries` rows,
 * AND updates feed validators (`etag`, `last_modified`, `last_fetched_at`, clearing `last_error`)
 * in ONE single transaction (1 D1 query per refreshed feed!).
 */
export async function commitFeedRefresh200(
  binding: AnySqliteBinding,
  feedId: string,
  parsed: ParsedFeed,
  meta: { etag: string | null; lastModified: string | null },
): Promise<{ added: number; updated: number }> {
  const db = createEdgeSqliteClient(binding);
  const now = new Date().toISOString();
  const entryBatch = buildEntryUpsertBatchStatements(feedId, parsed.entries, now);

  // On a replacement 200 response, replace etag and last_modified directly (clearing stale validators to NULL)
  const updateFeedStmt: SqlStatement = {
    sql: `UPDATE feeds
          SET site_url = COALESCE(NULLIF(?, ''), site_url),
              description = COALESCE(NULLIF(?, ''), description),
              etag = ?,
              last_modified = ?,
              last_fetched_at = ?,
              last_error = NULL,
              updated_at = ?
          WHERE id = ?`,
    params: [
      parsed.site_url,
      truncateCodePoints(parsed.description, 400),
      meta.etag,
      meta.lastModified,
      now,
      now,
      feedId,
    ],
  };

  const txResults = await db.transaction([updateFeedStmt, ...entryBatch.stmts]);
  return countUpsertResults(txResults, 1, entryBatch.upsertIndices, entryBatch.generatedIds);
}

/**
 * Standalone entry upsert helper (used in tests and direct batch updates).
 */
export async function upsertFeedEntries(
  binding: AnySqliteBinding,
  feedId: string,
  entries: readonly ParsedFeedEntry[],
): Promise<{ added: number; updated: number }> {
  if (entries.length === 0) return { added: 0, updated: 0 };
  const db = createEdgeSqliteClient(binding);
  const now = new Date().toISOString();
  const entryBatch = buildEntryUpsertBatchStatements(feedId, entries, now);
  const txResults = await db.transaction(entryBatch.stmts);
  return countUpsertResults(txResults, 0, entryBatch.upsertIndices, entryBatch.generatedIds);
}

export async function recordFeedRefreshNotModified(
  binding: AnySqliteBinding,
  feedId: string,
  meta: { etag: string | null; lastModified: string | null },
): Promise<void> {
  const db = createEdgeSqliteClient(binding);
  const now = new Date().toISOString();
  await db.execute(
    `UPDATE feeds
     SET etag = ?,
         last_modified = ?,
         last_fetched_at = ?,
         last_error = NULL,
         updated_at = ?
     WHERE id = ?`,
    [meta.etag, meta.lastModified, now, now, feedId],
  );
}

export async function recordFeedRefreshError(
  binding: AnySqliteBinding,
  feedId: string,
  error: string,
): Promise<void> {
  const db = createEdgeSqliteClient(binding);
  const now = new Date().toISOString();
  await db.execute(
    "UPDATE feeds SET last_fetched_at = ?, last_error = ?, updated_at = ? WHERE id = ?",
    [now, truncateCodePoints(error, 300), now, feedId],
  );
}

export async function removeFeed(
  binding: AnySqliteBinding,
  idOrUrl: string,
): Promise<FeedRecord | null> {
  const existing = await findFeedByIdOrUrl(binding, idOrUrl);
  if (!existing) return null;
  const db = createEdgeSqliteClient(binding);
  await db.transaction([
    { sql: "DELETE FROM entries_fts WHERE feed_id = ?", params: [existing.id] },
    { sql: "DELETE FROM entries WHERE feed_id = ?", params: [existing.id] },
    { sql: "DELETE FROM feeds WHERE id = ?", params: [existing.id] },
  ]);
  return existing;
}

export async function getEntryById(
  binding: AnySqliteBinding,
  entryId: string,
): Promise<EntryDetail | null> {
  const db = createEdgeSqliteClient(binding);
  const row = await db.queryFirst<RawEntryDetailRow>(
    `SELECT e.id, e.feed_id, f.title AS feed_title, f.folder AS feed_folder,
            e.guid, e.url, e.title, e.author, e.summary, e.content_text,
            e.content_blocks_json, e.published_at, e.is_read, e.is_starred
     FROM entries e
     JOIN feeds f ON f.id = e.feed_id
     WHERE e.id = ?
     LIMIT 1`,
    [entryId.trim()],
  );
  if (!row) return null;
  return {
    ...rowToSummary(row),
    content_text: row.content_text ?? "",
    content_blocks: parseBlocksJson(row.content_blocks_json),
  };
}

export interface ListEntriesOptions {
  feed_id?: string;
  folder?: string;
  query?: string;
  unread_only?: boolean;
  starred_only?: boolean;
  limit?: number;
  offset?: number;
}

export async function listEntries(
  binding: AnySqliteBinding,
  options: ListEntriesOptions = {},
): Promise<{
  entries: EntrySummary[];
  total: number;
  unread_total: number;
  starred_total: number;
  limit: number;
  offset: number;
}> {
  const db = createEdgeSqliteClient(binding);
  const limit = clampLimit(options.limit, 50, 90);
  const offset = clampOffset(options.offset);
  const rawQuery = options.query?.trim() ?? "";
  const ftsQuery = rawQuery ? buildSafeFtsQuery(rawQuery) : null;

  const globalCounts = await db.queryFirst<{ unread_total: number; starred_total: number }>(
    `SELECT
       SUM(CASE WHEN is_read = 0 THEN 1 ELSE 0 END) AS unread_total,
       SUM(CASE WHEN is_starred = 1 THEN 1 ELSE 0 END) AS starred_total
     FROM entries`,
  );

  // Non-empty query containing no searchable tokens returns 0 entries cleanly
  if (rawQuery.length > 0 && !ftsQuery) {
    return {
      entries: [],
      total: 0,
      unread_total: Number(globalCounts?.unread_total ?? 0),
      starred_total: Number(globalCounts?.starred_total ?? 0),
      limit,
      offset,
    };
  }

  const whereParts: string[] = [];
  const params: EdgeSqlValue[] = [];

  if (ftsQuery) {
    whereParts.push("entries_fts MATCH ?");
    params.push(ftsQuery);
  }
  if (options.feed_id) {
    whereParts.push("e.feed_id = ?");
    params.push(options.feed_id);
  }
  if (options.folder) {
    whereParts.push("f.folder = ?");
    params.push(options.folder);
  }
  if (options.unread_only) {
    whereParts.push("e.is_read = 0");
  }
  if (options.starred_only) {
    whereParts.push("e.is_starred = 1");
  }

  const fromSql = ftsQuery
    ? "FROM entries_fts ft JOIN entries e ON e.id = ft.entry_id JOIN feeds f ON f.id = e.feed_id"
    : "FROM entries e JOIN feeds f ON f.id = e.feed_id";
  const whereSql = whereParts.length > 0 ? `WHERE ${whereParts.join(" AND ")}` : "";
  const orderSql = ftsQuery
    ? "ORDER BY bm25(entries_fts), e.published_at DESC, e.id ASC"
    : "ORDER BY e.published_at DESC, e.created_at DESC, e.id ASC";

  const countRow = await db.queryFirst<{ cnt: number }>(
    `SELECT COUNT(*) AS cnt ${fromSql} ${whereSql}`,
    params,
  );

  const rows = await db.query<RawEntrySummaryRow>(
    `SELECT e.id, e.feed_id, f.title AS feed_title, f.folder AS feed_folder,
            e.guid, e.url, e.title, e.author, e.summary, e.published_at, e.is_read, e.is_starred
     ${fromSql}
     ${whereSql}
     ${orderSql}
     LIMIT ? OFFSET ?`,
    [...params, limit, offset],
  );

  return {
    entries: rows.map(rowToSummary),
    total: Number(countRow?.cnt ?? 0),
    unread_total: Number(globalCounts?.unread_total ?? 0),
    starred_total: Number(globalCounts?.starred_total ?? 0),
    limit,
    offset,
  };
}

export async function markEntriesRead(
  binding: AnySqliteBinding,
  options: {
    entry_id?: string;
    entry_ids?: readonly string[];
    feed_id?: string;
    all?: boolean;
    read?: boolean;
  },
): Promise<{ updated: number; read: boolean }> {
  const db = createEdgeSqliteClient(binding);
  const read = options.read !== false;
  const flag = read ? 1 : 0;

  if (options.all) {
    const res = await db.execute("UPDATE entries SET is_read = ? WHERE is_read != ?", [flag, flag]);
    return { updated: res.rowsWritten, read };
  }
  if (options.feed_id) {
    const res = await db.execute(
      "UPDATE entries SET is_read = ? WHERE feed_id = ? AND is_read != ?",
      [flag, options.feed_id, flag],
    );
    return { updated: res.rowsWritten, read };
  }

  const ids = Array.from(
    new Set(
      [...(options.entry_id ? [options.entry_id] : []), ...(options.entry_ids ?? [])]
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  );
  if (ids.length === 0) {
    throw new ValidationError("Provide entry_id, entry_ids, feed_id, or all=true");
  }

  let updated = 0;
  for (let i = 0; i < ids.length; i += 50) {
    const chunk = ids.slice(i, i + 50);
    const placeholders = chunk.map(() => "?").join(", ");
    const res = await db.execute(
      `UPDATE entries SET is_read = ? WHERE id IN (${placeholders}) AND is_read != ?`,
      [flag, ...chunk, flag],
    );
    updated += res.rowsWritten;
  }
  return { updated, read };
}

export async function toggleEntryStar(
  binding: AnySqliteBinding,
  entryId: string,
  starred: boolean,
): Promise<EntryDetail | null> {
  const db = createEdgeSqliteClient(binding);
  const res = await db.execute("UPDATE entries SET is_starred = ? WHERE id = ?", [
    starred ? 1 : 0,
    entryId.trim(),
  ]);
  if (res.rowsWritten === 0) return null;
  return getEntryById(binding, entryId);
}

/**
 * Generates a structured AI-ready digest grouped by feed over the requested bounded time window
 * `[since, generated_at]` with strict hours validation (`1..168` integer).
 */
export async function buildDigest(
  binding: AnySqliteBinding,
  options: {
    hours?: number;
    feed_id?: string;
    folder?: string;
    unread_only?: boolean;
    limit?: number;
    nowMs?: number;
  } = {},
): Promise<{
  generated_at: string;
  window_hours: number;
  since: string;
  unread_only: boolean;
  total_entries: number;
  feeds: {
    feed_id: string;
    feed_title: string;
    folder: string;
    items: {
      id: string;
      title: string;
      url: string;
      author: string;
      published_at: string;
      is_read: boolean;
      summary: string;
    }[];
  }[];
}> {
  const rawHours = options.hours ?? 24;
  if (typeof rawHours !== "number" || !Number.isInteger(rawHours) || rawHours < 1 || rawHours > 168) {
    throw new ValidationError("hours must be an integer between 1 and 168");
  }
  const nowMs = options.nowMs ?? Date.now();
  if (!Number.isFinite(nowMs)) {
    throw new ValidationError("Invalid digest reference timestamp");
  }

  const db = createEdgeSqliteClient(binding);
  const limit = clampLimit(options.limit, 40, 90);
  const unreadOnly = options.unread_only !== false;
  const generatedAt = new Date(nowMs).toISOString();
  const sinceIso = new Date(nowMs - rawHours * 3600 * 1000).toISOString();

  const whereParts: string[] = ["e.published_at >= ?", "e.published_at <= ?"];
  const params: EdgeSqlValue[] = [sinceIso, generatedAt];
  if (unreadOnly) whereParts.push("e.is_read = 0");
  if (options.feed_id) {
    whereParts.push("e.feed_id = ?");
    params.push(options.feed_id);
  }
  if (options.folder) {
    whereParts.push("f.folder = ?");
    params.push(options.folder);
  }

  const rows = await db.query<RawEntrySummaryRow>(
    `SELECT e.id, e.feed_id, f.title AS feed_title, f.folder AS feed_folder,
            e.guid, e.url, e.title, e.author, e.summary, e.published_at, e.is_read, e.is_starred
     FROM entries e
     JOIN feeds f ON f.id = e.feed_id
     WHERE ${whereParts.join(" AND ")}
     ORDER BY e.published_at DESC, e.id ASC
     LIMIT ?`,
    [...params, limit],
  );

  const byFeed = new Map<
    string,
    {
      feed_id: string;
      feed_title: string;
      folder: string;
      items: {
        id: string;
        title: string;
        url: string;
        author: string;
        published_at: string;
        is_read: boolean;
        summary: string;
      }[];
    }
  >();

  for (const r of rows) {
    let grp = byFeed.get(r.feed_id);
    if (!grp) {
      grp = { feed_id: r.feed_id, feed_title: r.feed_title, folder: r.feed_folder ?? "", items: [] };
      byFeed.set(r.feed_id, grp);
    }
    grp.items.push({
      id: r.id,
      title: r.title,
      url: r.url,
      author: r.author,
      published_at: r.published_at,
      is_read: Number(r.is_read) === 1,
      summary: r.summary,
    });
  }

  return {
    generated_at: generatedAt,
    window_hours: rawHours,
    since: sinceIso,
    unread_only: unreadOnly,
    total_entries: rows.length,
    feeds: Array.from(byFeed.values()),
  };
}
