/**
 * Takos RSS — Pure Web-Standard Edge Worker entrypoint (fetch + opt-in scheduled).
 * Powered by `@takos-inc/edge-kit` (SQLite, Auth, Streamable-HTTP MCP 2025-11-25, HTTP security).
 */

import {
  jsonResponse,
  readBoundedJson,
  safeDecodePathParam,
  withSecurityHeaders,
} from "@takos-inc/edge-kit/http";
import {
  createMcpHandler,
  MCP_PROTOCOL_VERSION,
  toolError,
  toolJson,
  type McpToolDefinition,
} from "@takos-inc/edge-kit/mcp";
import { parseFeedXml } from "../shared/feed-parser";
import {
  authorizeMcpRequest,
  checkAppAuth,
  handleAuthRoute,
  handleProtectedResourceMetadata,
  verifySameOriginCsrf,
} from "./auth";
import {
  buildDigest,
  commitFeedRefresh200,
  ConflictError,
  findFeedByIdOrUrl,
  getEntryById,
  getReaderSettings,
  insertFeedWithEntries,
  listEntries,
  listFeeds,
  listFeedsForRefresh,
  markEntriesRead,
  recordFeedRefreshError,
  recordFeedRefreshNotModified,
  removeFeed,
  toggleEntryStar,
  updateReaderSettings,
  ValidationError,
  type FeedRecord,
} from "./db";
import { fetchFeedSafely, validateFeedUrl } from "./ssrf";
import type { ExecutionContextLike, RssEnv, ScheduledControllerLike } from "./types";

const MAX_FEEDS_PER_REFRESH_BATCH = 20; // Stays <= 22 D1 queries/invocation (D1 Free cap = 50)

const SPA_SHELL_HTML = `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Takos RSS — Feed Reader &amp; AI Digest</title>
    <link rel="icon" type="image/svg+xml" href="/icon.svg" />
    <link rel="stylesheet" href="/styles.css" />
  </head>
  <body>
    <div id="app" class="app-root"></div>
    <script type="module" src="/app.js"></script>
  </body>
</html>
`;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export interface FeedRefreshItemResult {
  feed_id: string;
  title: string;
  ok: boolean;
  added: number;
  updated: number;
  not_modified: boolean;
  error?: string;
}

export interface FeedRefreshBatchResult {
  attempted: number;
  succeeded: number;
  unchanged: number;
  failed: number;
  added_total: number;
  updated_total: number;
  results: FeedRefreshItemResult[];
}

async function subscribeFeed(
  env: RssEnv,
  rawUrl: string,
  options: { title?: string; folder?: string } = {},
): Promise<{ feed: FeedRecord; addedEntries: number }> {
  const checked = validateFeedUrl(rawUrl);
  if (!checked.ok) {
    throw new ValidationError(checked.reason);
  }
  const existing = await findFeedByIdOrUrl(env.DB, checked.url);
  if (existing) {
    throw new ConflictError(`Already subscribed to ${checked.url}`);
  }

  const fetched = await fetchFeedSafely(checked.url, { fetchFn: env.__FEED_FETCH__ });
  if (!fetched.ok) {
    throw new ValidationError(`Could not fetch feed: ${fetched.error}`);
  }
  if (fetched.notModified) {
    throw new ValidationError("Feed server returned 304 on initial fetch");
  }

  let parsed;
  try {
    parsed = parseFeedXml(fetched.xml, { feedUrl: fetched.finalUrl });
  } catch (err) {
    throw new ValidationError(err instanceof Error ? err.message : "Invalid RSS/Atom XML");
  }

  return insertFeedWithEntries(env.DB, {
    url: checked.url,
    parsed,
    titleOverride: options.title,
    folder: options.folder,
    etag: fetched.etag,
    lastModified: fetched.lastModified,
  });
}

async function refreshSingleFeed(
  env: RssEnv,
  feed: FeedRecord,
): Promise<FeedRefreshItemResult> {
  const fetched = await fetchFeedSafely(feed.url, {
    etag: feed.etag,
    lastModified: feed.last_modified,
    fetchFn: env.__FEED_FETCH__,
  });

  if (!fetched.ok) {
    await recordFeedRefreshError(env.DB, feed.id, fetched.error);
    return {
      feed_id: feed.id,
      title: feed.title,
      ok: false,
      added: 0,
      updated: 0,
      not_modified: false,
      error: fetched.error,
    };
  }

  if (fetched.notModified) {
    await recordFeedRefreshNotModified(env.DB, feed.id, {
      etag: fetched.etag,
      lastModified: fetched.lastModified,
    });
    return {
      feed_id: feed.id,
      title: feed.title,
      ok: true,
      added: 0,
      updated: 0,
      not_modified: true,
    };
  }

  try {
    const parsed = parseFeedXml(fetched.xml, { feedUrl: fetched.finalUrl });
    const { added, updated } = await commitFeedRefresh200(env.DB, feed.id, parsed, {
      etag: fetched.etag,
      lastModified: fetched.lastModified,
    });
    return {
      feed_id: feed.id,
      title: feed.title,
      ok: true,
      added,
      updated,
      not_modified: false,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to parse feed XML";
    await recordFeedRefreshError(env.DB, feed.id, msg);
    return {
      feed_id: feed.id,
      title: feed.title,
      ok: false,
      added: 0,
      updated: 0,
      not_modified: false,
      error: msg,
    };
  }
}

async function refreshFeedsBatch(
  env: RssEnv,
  feedId?: string,
  maxFeeds = MAX_FEEDS_PER_REFRESH_BATCH,
): Promise<FeedRefreshBatchResult> {
  const feeds = feedId
    ? await findFeedByIdOrUrl(env.DB, feedId).then((f) => (f ? [f] : []))
    : await listFeedsForRefresh(env.DB, maxFeeds);

  const results: FeedRefreshItemResult[] = [];
  const concurrency = 4;
  let cursor = 0;
  await Promise.all(
    Array.from({ length: Math.min(concurrency, feeds.length) }, async () => {
      while (cursor < feeds.length) {
        const feed = feeds[cursor++]!;
        results.push(await refreshSingleFeed(env, feed));
      }
    }),
  );

  let succeeded = 0;
  let unchanged = 0;
  let failed = 0;
  let addedTotal = 0;
  let updatedTotal = 0;
  for (const r of results) {
    if (r.ok) {
      succeeded++;
      if (r.not_modified) unchanged++;
      addedTotal += r.added;
      updatedTotal += r.updated;
    } else {
      failed++;
    }
  }

  return {
    attempted: results.length,
    succeeded,
    unchanged,
    failed,
    added_total: addedTotal,
    updated_total: updatedTotal,
    results,
  };
}

function buildMcpTools(env: RssEnv): McpToolDefinition[] {
  return [
    {
      name: "list_feeds",
      description: "List subscribed RSS/Atom feeds with unread counts and last fetch status.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          limit: { type: "integer", minimum: 1, maximum: 200 },
          offset: { type: "integer", minimum: 0, maximum: 100000 },
        },
      },
      handler: async (args) => {
        const listRes = await listFeeds(env.DB, {
          limit: typeof args.limit === "number" ? args.limit : undefined,
          offset: typeof args.offset === "number" ? args.offset : undefined,
        });
        const settings = await getReaderSettings(env.DB, env.ENABLE_BACKGROUND_SYNC === "1");
        return toolJson({ ...listRes, settings });
      },
    },
    {
      name: "add_feed",
      description:
        "Subscribe to an RSS 2.0 or Atom 1.0 feed URL (SSRF-validated), fetching initial entries atomically.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["url"],
        properties: {
          url: { type: "string", minLength: 8, maxLength: 2048, description: "Public HTTP/HTTPS feed URL." },
          title: { type: "string", maxLength: 240, description: "Optional custom feed title." },
          folder: { type: "string", maxLength: 80, description: "Optional folder name." },
        },
      },
      handler: async (args) => {
        try {
          const result = await subscribeFeed(env, args.url as string, {
            title: typeof args.title === "string" ? args.title : undefined,
            folder: typeof args.folder === "string" ? args.folder : undefined,
          });
          return toolJson({ feed: result.feed, added_entries: result.addedEntries });
        } catch (err) {
          return toolError(err instanceof Error ? err.message : "Failed to add feed");
        }
      },
    },
    {
      name: "remove_feed",
      description: "Unsubscribe from a feed and delete its stored entries by feed ID or URL.",
      annotations: { destructiveHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["id_or_url"],
        properties: {
          id_or_url: { type: "string", minLength: 1, maxLength: 2048 },
        },
      },
      handler: async (args) => {
        const deleted = await removeFeed(env.DB, args.id_or_url as string);
        if (!deleted) return toolError(`Feed not found: ${String(args.id_or_url)}`);
        return toolJson({ deleted: true, id: deleted.id, title: deleted.title });
      },
    },
    {
      name: "refresh_feeds",
      description:
        "Manually refresh one feed (by feed_id) or the oldest-refreshed batch of subscribed feeds.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          feed_id: { type: "string", maxLength: 128, description: "Optional feed ID to refresh." },
          max_feeds: {
            type: "integer",
            minimum: 1,
            maximum: 20,
            description: "Maximum feeds to refresh per call (default 20, oldest-refreshed first).",
          },
        },
      },
      handler: async (args) => {
        const res = await refreshFeedsBatch(
          env,
          typeof args.feed_id === "string" ? args.feed_id : undefined,
          typeof args.max_feeds === "number" ? args.max_feeds : MAX_FEEDS_PER_REFRESH_BATCH,
        );
        return toolJson(res);
      },
    },
    {
      name: "list_entries",
      description:
        "List or FTS5-search feed entries with optional feed, folder, unread_only, and starred_only filters.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          feed_id: { type: "string", maxLength: 128 },
          folder: { type: "string", maxLength: 80 },
          query: { type: "string", maxLength: 200, description: "Optional FTS5 search query." },
          unread_only: { type: "boolean" },
          starred_only: { type: "boolean" },
          limit: { type: "integer", minimum: 1, maximum: 90 },
          offset: { type: "integer", minimum: 0, maximum: 100000 },
        },
      },
      handler: async (args) => {
        const res = await listEntries(env.DB, {
          feed_id: typeof args.feed_id === "string" ? args.feed_id : undefined,
          folder: typeof args.folder === "string" ? args.folder : undefined,
          query: typeof args.query === "string" ? args.query : undefined,
          unread_only: typeof args.unread_only === "boolean" ? args.unread_only : undefined,
          starred_only: typeof args.starred_only === "boolean" ? args.starred_only : undefined,
          limit: typeof args.limit === "number" ? args.limit : undefined,
          offset: typeof args.offset === "number" ? args.offset : undefined,
        });
        return toolJson(res);
      },
    },
    {
      name: "mark_read",
      description:
        "Mark a single entry, list of entries, an entire feed, or all entries as read (or unread with read=false).",
      annotations: { idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          entry_id: { type: "string", maxLength: 128 },
          entry_ids: {
            type: "array",
            maxItems: 100,
            items: { type: "string", maxLength: 128 },
          },
          feed_id: { type: "string", maxLength: 128 },
          all: { type: "boolean" },
          read: { type: "boolean", description: "true to mark read (default), false to mark unread." },
        },
      },
      handler: async (args) => {
        try {
          const res = await markEntriesRead(env.DB, {
            entry_id: typeof args.entry_id === "string" ? args.entry_id : undefined,
            entry_ids: Array.isArray(args.entry_ids) ? (args.entry_ids as string[]) : undefined,
            feed_id: typeof args.feed_id === "string" ? args.feed_id : undefined,
            all: typeof args.all === "boolean" ? args.all : undefined,
            read: typeof args.read === "boolean" ? args.read : true,
          });
          return toolJson(res);
        } catch (err) {
          return toolError(err instanceof Error ? err.message : "Failed to update read state");
        }
      },
    },
    {
      name: "get_digest",
      description:
        "Return a structured AI digest of recent unread (or all) entries grouped by feed over the past 1..168 hours.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          hours: { type: "integer", minimum: 1, maximum: 168, description: "Lookback window in hours (default 24)." },
          feed_id: { type: "string", maxLength: 128 },
          folder: { type: "string", maxLength: 80 },
          unread_only: { type: "boolean", description: "Only include unread entries (default true)." },
          limit: { type: "integer", minimum: 1, maximum: 90, description: "Maximum entries included (default 40)." },
        },
      },
      handler: async (args) => {
        try {
          const digest = await buildDigest(env.DB, {
            hours: typeof args.hours === "number" ? args.hours : undefined,
            feed_id: typeof args.feed_id === "string" ? args.feed_id : undefined,
            folder: typeof args.folder === "string" ? args.folder : undefined,
            unread_only: typeof args.unread_only === "boolean" ? args.unread_only : true,
            limit: typeof args.limit === "number" ? args.limit : undefined,
          });
          return toolJson(digest);
        } catch (err) {
          return toolError(err instanceof Error ? err.message : "Failed to build digest");
        }
      },
    },
  ];
}

/**
 * Diagnostics-returning scheduled refresh runner used internally and in tests.
 * Returns early BEFORE touching the database when `ENABLE_BACKGROUND_SYNC !== "1"`.
 */
export async function runScheduledSync(
  _controller: ScheduledControllerLike,
  env: RssEnv,
  _ctx?: ExecutionContextLike,
): Promise<{
  skipped: boolean;
  attempted: number;
  succeeded: number;
  unchanged: number;
  failed: number;
  added_total: number;
}> {
  if (env.ENABLE_BACKGROUND_SYNC !== "1") {
    return { skipped: true, attempted: 0, succeeded: 0, unchanged: 0, failed: 0, added_total: 0 };
  }
  const settings = await getReaderSettings(env.DB, true);
  if (!settings.background_sync_enabled) {
    return { skipped: true, attempted: 0, succeeded: 0, unchanged: 0, failed: 0, added_total: 0 };
  }
  const res = await refreshFeedsBatch(env, undefined, MAX_FEEDS_PER_REFRESH_BATCH);
  return {
    skipped: false,
    attempted: res.attempted,
    succeeded: res.succeeded,
    unchanged: res.unchanged,
    failed: res.failed,
    added_total: res.added_total,
  };
}

/**
 * ModuleWorker/1.0.0 compliant `scheduled` entrypoint strictly returning `Promise<void>`.
 */
export async function handleScheduled(
  controller: ScheduledControllerLike,
  env: RssEnv,
  ctx?: ExecutionContextLike,
): Promise<void> {
  await runScheduledSync(controller, env, ctx);
}

export async function handleFetch(
  request: Request,
  env: RssEnv,
  _ctx?: ExecutionContextLike,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const cronProvisioned = env.ENABLE_BACKGROUND_SYNC === "1";

  if (path === "/healthz" && request.method === "GET") {
    return jsonResponse({
      ok: true,
      service: "takos-rss",
      version: "0.1.0",
      protocolVersion: MCP_PROTOCOL_VERSION,
      backgroundSyncProvisioned: cronProvisioned,
    });
  }

  // RFC 9728 OAuth Protected Resource Metadata
  const prm = handleProtectedResourceMetadata(request, url, env);
  if (prm) return prm;

  // Streamable-HTTP MCP (2025-11-25)
  if (path === "/mcp") {
    const mcpHandler = createMcpHandler({
      serverInfo: { name: "takos-rss", version: "0.1.0", title: "Takos RSS" },
      instructions:
        "Manage RSS/Atom subscriptions, refresh feeds, search entries via FTS5, mark items read, and generate structured AI digests.",
      tools: buildMcpTools(env),
      canonicalAppUrl: env.APP_URL,
      authorize: async (req) => authorizeMcpRequest(req, env),
    });
    return mcpHandler(request);
  }

  // Auth routes
  if (path.startsWith("/api/auth/")) {
    const authRes = await handleAuthRoute(request, url, env);
    if (authRes) return authRes;
    return jsonResponse({ error: "Not Found" }, 404);
  }

  // Protected REST API
  if (path.startsWith("/api/")) {
    const auth = await checkAppAuth(request, env);
    if (!auth.authenticated) {
      return jsonResponse({ error: "Unauthorized", authMode: auth.authMode }, 401);
    }

    const isMutation =
      request.method === "POST" ||
      request.method === "PUT" ||
      request.method === "PATCH" ||
      request.method === "DELETE";
    if (isMutation && auth.viaCookie && !verifySameOriginCsrf(request, env.APP_URL)) {
      return jsonResponse({ error: "Cross-origin mutation rejected" }, 403);
    }

    // Settings
    if (path === "/api/settings" && request.method === "GET") {
      return jsonResponse({ settings: await getReaderSettings(env.DB, cronProvisioned) });
    }
    if (path === "/api/settings" && (request.method === "PATCH" || request.method === "PUT")) {
      const parsed = await readBoundedJson(request, 16 * 1024);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
      if (!isRecord(parsed.data)) return jsonResponse({ error: "Expected JSON object" }, 400);
      const settings = await updateReaderSettings(env.DB, cronProvisioned, {
        background_sync_enabled:
          typeof parsed.data.background_sync_enabled === "boolean"
            ? parsed.data.background_sync_enabled
            : undefined,
      });
      return jsonResponse({ settings });
    }

    // Digest (strict hours integer validation 1..168)
    if (path === "/api/digest" && request.method === "GET") {
      const hoursParam = url.searchParams.get("hours");
      let hours = 24;
      if (hoursParam !== null && hoursParam.trim() !== "") {
        if (!/^\d+$/u.test(hoursParam.trim())) {
          return jsonResponse({ error: "hours must be an integer between 1 and 168" }, 400);
        }
        hours = Number(hoursParam.trim());
      }
      const unreadOnly = url.searchParams.get("unread_only") !== "0";
      const feedId = url.searchParams.get("feed_id")?.trim() || undefined;
      try {
        return jsonResponse(
          await buildDigest(env.DB, { hours, unread_only: unreadOnly, feed_id: feedId }),
        );
      } catch (err) {
        if (err instanceof ValidationError) return jsonResponse({ error: err.message }, 400);
        return jsonResponse({ error: "Failed to build digest" }, 500);
      }
    }

    // Feeds
    if (path === "/api/feeds" && request.method === "GET") {
      const limit = url.searchParams.get("limit") ? Number(url.searchParams.get("limit")) : undefined;
      const offset = url.searchParams.get("offset") ? Number(url.searchParams.get("offset")) : undefined;
      const listRes = await listFeeds(env.DB, { limit, offset });
      return jsonResponse({
        ...listRes,
        settings: await getReaderSettings(env.DB, cronProvisioned),
      });
    }

    if (path === "/api/feeds" && request.method === "POST") {
      const parsed = await readBoundedJson(request, 32 * 1024);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
      if (!isRecord(parsed.data)) return jsonResponse({ error: "Expected JSON object" }, 400);
      try {
        const res = await subscribeFeed(
          env,
          typeof parsed.data.url === "string" ? parsed.data.url : "",
          {
            title: typeof parsed.data.title === "string" ? parsed.data.title : undefined,
            folder: typeof parsed.data.folder === "string" ? parsed.data.folder : undefined,
          },
        );
        return jsonResponse({ feed: res.feed, added_entries: res.addedEntries }, 201);
      } catch (err) {
        if (err instanceof ConflictError) return jsonResponse({ error: err.message }, 409);
        if (err instanceof ValidationError) return jsonResponse({ error: err.message }, 400);
        return jsonResponse({ error: "Failed to add feed" }, 500);
      }
    }

    // Refresh: reject malformed JSON immediately instead of silently refreshing all feeds (P2-08)
    if (path === "/api/feeds/refresh" && request.method === "POST") {
      let feedId: string | undefined;
      let maxFeeds = MAX_FEEDS_PER_REFRESH_BATCH;
      const ct = (request.headers.get("Content-Type") ?? "").toLowerCase();
      const cl = request.headers.get("Content-Length");
      const hasBody =
        ct.includes("application/json") ||
        (cl !== null && Number(cl) > 0) ||
        request.body !== null;

      if (hasBody) {
        // Clone/check empty body cleanly for empty POST with no JSON payload
        const parsed = await readBoundedJson(request, 8 * 1024);
        if (!parsed.ok) {
          // Only allow truly empty body when Content-Type is NOT application/json
          if (!ct.includes("application/json") && cl === "0") {
            // Valid empty request -> refresh batch
          } else {
            return jsonResponse({ error: parsed.error }, parsed.status);
          }
        } else {
          if (!isRecord(parsed.data)) {
            return jsonResponse({ error: "Expected JSON object" }, 400);
          }
          if (parsed.data.feed_id !== undefined) {
            if (typeof parsed.data.feed_id !== "string") {
              return jsonResponse({ error: "feed_id must be a string" }, 400);
            }
            feedId = parsed.data.feed_id.trim() || undefined;
          }
          if (parsed.data.max_feeds !== undefined) {
            if (
              typeof parsed.data.max_feeds !== "number" ||
              !Number.isInteger(parsed.data.max_feeds) ||
              parsed.data.max_feeds < 1 ||
              parsed.data.max_feeds > MAX_FEEDS_PER_REFRESH_BATCH
            ) {
              return jsonResponse(
                { error: `max_feeds must be an integer in 1..${MAX_FEEDS_PER_REFRESH_BATCH}` },
                400,
              );
            }
            maxFeeds = parsed.data.max_feeds;
          }
        }
      }
      return jsonResponse(await refreshFeedsBatch(env, feedId, maxFeeds));
    }

    const feedMatch = /^\/api\/feeds\/([^/]+)$/u.exec(path);
    if (feedMatch && request.method === "DELETE") {
      const decoded = safeDecodePathParam(feedMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);
      const deleted = await removeFeed(env.DB, decoded.value);
      if (!deleted) return jsonResponse({ error: "Feed not found" }, 404);
      return jsonResponse({ deleted: true, id: deleted.id });
    }

    // Entries
    if (path === "/api/entries" && request.method === "GET") {
      const feed_id = url.searchParams.get("feed_id")?.trim() || undefined;
      const folder = url.searchParams.get("folder")?.trim() || undefined;
      const query = url.searchParams.get("q")?.trim() || undefined;
      const unread_only = url.searchParams.get("unread") === "1";
      const starred_only = url.searchParams.get("starred") === "1";
      const limit = url.searchParams.get("limit") ? Number(url.searchParams.get("limit")) : undefined;
      const offset = url.searchParams.get("offset") ? Number(url.searchParams.get("offset")) : undefined;
      return jsonResponse(
        await listEntries(env.DB, {
          feed_id,
          folder,
          query,
          unread_only,
          starred_only,
          limit,
          offset,
        }),
      );
    }

    if (path === "/api/entries/mark-read" && request.method === "POST") {
      const parsed = await readBoundedJson(request, 32 * 1024);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
      if (!isRecord(parsed.data)) return jsonResponse({ error: "Expected JSON object" }, 400);
      try {
        const res = await markEntriesRead(env.DB, {
          entry_id: typeof parsed.data.entry_id === "string" ? parsed.data.entry_id : undefined,
          entry_ids: Array.isArray(parsed.data.entry_ids)
            ? parsed.data.entry_ids.filter((x): x is string => typeof x === "string")
            : undefined,
          feed_id: typeof parsed.data.feed_id === "string" ? parsed.data.feed_id : undefined,
          all: typeof parsed.data.all === "boolean" ? parsed.data.all : undefined,
          read: typeof parsed.data.read === "boolean" ? parsed.data.read : true,
        });
        return jsonResponse(res);
      } catch (err) {
        if (err instanceof ValidationError) return jsonResponse({ error: err.message }, 400);
        return jsonResponse({ error: "Failed to update read status" }, 500);
      }
    }

    const entryStarMatch = /^\/api\/entries\/([^/]+)\/star$/u.exec(path);
    if (entryStarMatch && request.method === "POST") {
      const decoded = safeDecodePathParam(entryStarMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);
      const parsed = await readBoundedJson(request, 8 * 1024);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
      const starred = isRecord(parsed.data) && parsed.data.starred === false ? false : true;
      const entry = await toggleEntryStar(env.DB, decoded.value, starred);
      if (!entry) return jsonResponse({ error: "Entry not found" }, 404);
      return jsonResponse({ entry });
    }

    const entryMatch = /^\/api\/entries\/([^/]+)$/u.exec(path);
    if (entryMatch && request.method === "GET") {
      const decoded = safeDecodePathParam(entryMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);
      const entry = await getEntryById(env.DB, decoded.value);
      if (!entry) return jsonResponse({ error: "Entry not found" }, 404);
      return jsonResponse({ entry });
    }

    return jsonResponse({ error: "Not Found" }, 404);
  }

  // Serve SPA shell with strict CSP headers
  if (
    (path === "/" || path === "/index.html") &&
    (request.method === "GET" || request.method === "HEAD")
  ) {
    return withSecurityHeaders(
      new Response(request.method === "HEAD" ? null : SPA_SHELL_HTML, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
        },
      }),
    );
  }

  if (env.ASSETS) {
    const assetRes = await env.ASSETS.fetch(request);
    return withSecurityHeaders(assetRes);
  }

  return withSecurityHeaders(new Response("Not Found", { status: 404 }));
}

export default {
  fetch: handleFetch,
  scheduled: handleScheduled,
};
