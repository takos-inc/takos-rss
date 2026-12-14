import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createEdgeSqliteClient } from "@takos-inc/edge-kit/sqlite";
import {
  createMockD1Database,
  createMockEdgeSqlite,
  createMockInterfaceOAuthFetch,
} from "@takos-inc/edge-kit/testing";
import { MAX_FEED_XML_BYTES, parseFeedXml } from "../src/shared/feed-parser";
import { sanitizeFeedHtml } from "../src/shared/sanitize";
import { buildDigest, commitFeedRefresh200, insertFeedWithEntries, markEntriesRead, toggleEntryStar } from "../src/worker/db";
import workerDefault, { handleFetch, runScheduledSync } from "../src/worker/index";
import { fetchFeedSafely, validateFeedUrl } from "../src/worker/ssrf";
import type { RssEnv } from "../src/worker/types";

const schemaSql = readFileSync(resolve(import.meta.dir, "../migrations/0001_init.sql"), "utf8");

const cleanups: (() => void)[] = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()?.();
});

const SAMPLE_RSS = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel>
    <title>Edge Engineering Blog</title>
    <link>https://blog.acme.org</link>
    <description>Notes on pure-edge systems</description>
    <item>
      <guid>post-1</guid>
      <title>Zero-Idle SQLite Workers</title>
      <link>https://blog.acme.org/posts/zero-idle</link>
      <dc:creator>Ada</dc:creator>
      <pubDate>${new Date().toUTCString()}</pubDate>
      <description><![CDATA[<p>Read about <strong>SQLite</strong> on the edge.</p><script>alert(1)</script><a href="javascript:alert(2)">bad link</a><a href="https://blog.acme.org/docs">good link</a>]]></description>
    </item>
  </channel>
</rss>`;

const SAMPLE_ATOM = `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Security Dispatch</title>
  <link rel="alternate" href="https://sec.acme.org"/>
  <subtitle>Weekly advisories</subtitle>
  <entry>
    <id>tag:sec.acme.org,2026:advisory-9</id>
    <title>Hardening SSRF Guards</title>
    <link rel="alternate" href="https://sec.acme.org/advisories/9"/>
    <author><name>Grace</name></author>
    <updated>${new Date().toISOString()}</updated>
    <summary type="html">&lt;p&gt;Always validate redirects.&lt;/p&gt;&lt;iframe src="https://evil.org"&gt;&lt;/iframe&gt;</summary>
  </entry>
</feed>`;

async function makeEdgeEnv(overrides: Partial<RssEnv> = {}): Promise<RssEnv> {
  const mock = await createMockEdgeSqlite({ schemaSql });
  cleanups.push(mock.close);
  return {
    DB: mock.db,
    ALLOW_UNAUTHENTICATED_ACCESS: "1",
    MCP_AUTH_TOKEN: "rss-mcp-secret",
    ENABLE_BACKGROUND_SYNC: "0",
    APP_URL: "https://rss.example.test",
    ...overrides,
  };
}

async function makeD1Env(overrides: Partial<RssEnv> = {}): Promise<RssEnv> {
  const mock = await createMockD1Database({ schemaSql });
  cleanups.push(mock.close);
  return {
    DB: mock.db,
    ALLOW_UNAUTHENTICATED_ACCESS: "1",
    MCP_AUTH_TOKEN: "rss-mcp-secret",
    ENABLE_BACKGROUND_SYNC: "0",
    APP_URL: "https://rss.example.test",
    ...overrides,
  };
}

async function callMcp(
  env: RssEnv,
  body: unknown,
  headers: Record<string, string> = {},
): Promise<Response> {
  return handleFetch(
    new Request("https://rss.example.test/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer rss-mcp-secret",
        "MCP-Protocol-Version": "2025-11-25",
        ...headers,
      },
      body: JSON.stringify(body),
    }),
    env,
  );
}

describe("Takos RSS — XXE-safe XML parser & XSS-free HTML sanitizer", () => {
  test("parses RSS 2.0 and Atom 1.0 feeds cleanly and strips dangerous HTML", () => {
    const rss = parseFeedXml(SAMPLE_RSS, { feedUrl: "https://blog.acme.org/rss.xml" });
    expect(rss.format).toBe("rss");
    expect(rss.title).toBe("Edge Engineering Blog");
    expect(rss.entries.length).toBe(1);
    const e = rss.entries[0]!;
    expect(e.title).toBe("Zero-Idle SQLite Workers");
    expect(e.author).toBe("Ada");
    expect(e.content_text).not.toContain("alert(1)");
    const links = e.content_blocks.flatMap((b) =>
      b.kind === "paragraph" ? b.spans.filter((s) => s.kind === "link") : [],
    );
    expect(links.length).toBe(1);
    expect(links[0]!.href).toBe("https://blog.acme.org/docs");

    const atom = parseFeedXml(SAMPLE_ATOM, { feedUrl: "https://sec.acme.org/atom.xml" });
    expect(atom.format).toBe("atom");
    expect(atom.title).toBe("Security Dispatch");
    expect(atom.entries[0]!.author).toBe("Grace");
    expect(atom.entries[0]!.content_text).toContain("Always validate redirects.");
    expect(atom.entries[0]!.content_text).not.toContain("iframe");
  });

  test("Atom XHTML mixed content, inherited author, xml:base, plain-text comparisons, and unprefixed title precedence (P2-02, P2-03)", () => {
    const atomXml = `<?xml version="1.0" encoding="utf-8"?>
      <feed xmlns="http://www.w3.org/2005/Atom" xml:base="https://weather.acme.org/news/">
        <title>Weather</title>
        <author><name>Sky</name></author>
        <entry>
          <id>entry-1</id>
          <title type="text">1 &lt; 2 and 3 &gt; 0</title>
          <link href="forecast"/>
          <updated>2026-06-01T00:00:00Z</updated>
          <content type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml">One <b>two</b> three</div></content>
        </entry>
      </feed>`;
    const parsed = parseFeedXml(atomXml, { feedUrl: "https://weather.acme.org/atom.xml" });
    const entry = parsed.entries[0]!;
    expect(entry.title).toBe("1 < 2 and 3 > 0");
    expect(entry.author).toBe("Sky");
    expect(entry.url).toBe("https://weather.acme.org/news/forecast");
    expect(entry.content_text).toBe("One two three");

    // RSS media:title appearing before <title> must not replace <title>, and CDATA title preserves `<` / `>`
    const rssXml = `<?xml version="1.0" encoding="UTF-8"?>
      <rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/">
        <channel>
          <title>Math</title>
          <item>
            <media:title>Thumbnail Caption</media:title>
            <title><![CDATA[4 < 5 and 6 > 3]]></title>
            <description>Line A&#10;Line B</description>
            <pubDate>Mon, 01 Jun 2026 00:00:00 GMT</pubDate>
          </item>
        </channel>
      </rss>`;
    const rss = parseFeedXml(rssXml);
    expect(rss.entries[0]!.title).toBe("4 < 5 and 6 > 3");
    expect(rss.entries[0]!.content_text).toBe("Line A Line B");
  });

  test("rejects malformed/truncated XML, mismatched closing tags, XXE <!ENTITY, and >2 MiB feeds (P2-01)", () => {
    const xxe = `<?xml version="1.0"?>
      <!DOCTYPE lolz [
        <!ENTITY xxe SYSTEM "file:///etc/passwd">
      ]>
      <rss version="2.0"><channel><title>&xxe;</title></channel></rss>`;
    expect(() => parseFeedXml(xxe)).toThrow(/ENTITY/i);

    const truncated = `<rss version="2.0"><channel><title>Cut</title><item><title>Half`;
    expect(() => parseFeedXml(truncated)).toThrow(/Malformed XML/i);

    const mismatched = `<rss version="2.0"><channel><title>Bad</item></channel></rss>`;
    expect(() => parseFeedXml(mismatched)).toThrow(/mismatched/i);

    const huge = `<rss version="2.0"><channel><title>${"a".repeat(MAX_FEED_XML_BYTES + 100)}</title></channel></rss>`;
    expect(() => parseFeedXml(huge)).toThrow(/limit/i);
  });

  test("HTML sanitizer preserves content after void <input>, selects exact href attribute, and strips XSS (P2-04)", () => {
    const res = sanitizeFeedHtml(
      `<p>First paragraph</p><input type="checkbox" checked><p>Second paragraph with <a data-href="https://preview.acme.org" title='href="https://decoy.acme.org"' href="https://real.acme.org/post">link</a></p><script>alert(1)</script><svg onload="alert(2)"></svg>`,
    );
    expect(res.plainText).toContain("First paragraph");
    expect(res.plainText).toContain("Second paragraph");
    expect(res.plainText).not.toContain("alert");
    const links = res.blocks.flatMap((b) =>
      b.kind === "paragraph" ? b.spans.filter((s) => s.kind === "link") : [],
    );
    expect(links.length).toBe(1);
    expect(links[0]!.href).toBe("https://real.acme.org/post");
  });

  test("full-identity GUID hashing, stable GUID-less fallback, newest-first windowing, and surrogate-safe truncation (P1-06, P1-07)", () => {
    const prefix = "g".repeat(515);
    const items: string[] = [];
    // 105 items in oldest-first order (items 0..104)
    for (let i = 0; i < 105; i++) {
      const ts = new Date(Date.UTC(2026, 0, 1, 0, i)).toUTCString();
      items.push(
        `<item><guid>${prefix}-${i}</guid><title>Article ${i}</title><pubDate>${ts}</pubDate></item>`,
      );
    }
    const rss = `<rss version="2.0"><channel><title>Archive</title>${items.join("")}</channel></rss>`;
    const parsed = parseFeedXml(rss);
    // Selects newest 100 entries (104 down to 5), never dropping newest item 104!
    expect(parsed.entries.length).toBe(100);
    expect(parsed.entries[0]!.title).toBe("Article 104");
    expect(new Set(parsed.entries.map((e) => e.guid)).size).toBe(100);

    // GUID-less article retains identical GUID when a newer article is prepended
    const feedV1 = `<rss version="2.0"><channel><title>NoGuid</title>
      <item><title>Original</title><pubDate>Mon, 01 Jun 2026 00:00:00 GMT</pubDate></item>
    </channel></rss>`;
    const feedV2 = `<rss version="2.0"><channel><title>NoGuid</title>
      <item><title>New Top</title><pubDate>Tue, 02 Jun 2026 00:00:00 GMT</pubDate></item>
      <item><title>Original</title><pubDate>Mon, 01 Jun 2026 00:00:00 GMT</pubDate></item>
    </channel></rss>`;
    const g1 = parseFeedXml(feedV1).entries[0]!.guid;
    const g2 = parseFeedXml(feedV2).entries.find((e) => e.title === "Original")!.guid;
    expect(g1).toBe(g2);

    // 399 ASCII chars + supplementary newspaper emoji truncates safely without lone surrogate
    const emojiTitle = `${"a".repeat(399)}📰extra`;
    const emojiFeed = `<rss version="2.0"><channel><title>Emoji</title><item><guid>e1</guid><title>${emojiTitle}</title></item></channel></rss>`;
    const parsedEmoji = parseFeedXml(emojiFeed);
    expect(parsedEmoji.entries[0]!.title.endsWith("📰")).toBe(true);
  });
});

describe("Takos RSS — SSRF feed fetcher, HTTP 304, redirect validation & overall deadline", () => {
  test("blocks private/loopback/metadata/ULA/IPv4-mapped/non-standard-port URLs", () => {
    const blocked = [
      "http://localhost/feed.xml",
      "https://localhost./feed.xml",
      "http://127.0.0.1/feed.xml",
      "http://10.0.0.1/feed.xml",
      "http://172.16.0.1/feed.xml",
      "http://192.168.1.1/feed.xml",
      "http://169.254.169.254/latest/meta-data/",
      "http://100.64.0.1/feed.xml",
      "http://[::1]/feed.xml",
      "http://[::ffff:127.0.0.1]/feed.xml",
      "http://[fe80::1]/feed.xml",
      "http://[fd00:ec2::254]/feed.xml",
      "https://metadata.google.internal/feed.xml",
      "https://blog.acme.org:8080/feed.xml",
      "https://user:pass@blog.acme.org/feed.xml",
      "file:///etc/passwd",
    ];
    for (const u of blocked) {
      expect(validateFeedUrl(u).ok).toBe(false);
    }
    expect(validateFeedUrl("https://blog.acme.org/rss.xml").ok).toBe(true);
    expect(validateFeedUrl("http://blog.acme.org/rss.xml").ok).toBe(true);
  });

  test("handles HTTP 304 Not Modified properly before redirects (P1-01) and distinguishes stream error vs size limit (P2-05)", async () => {
    const res304 = await fetchFeedSafely("https://blog.acme.org/rss.xml", {
      etag: '"v1"',
      fetchFn: async () => new Response(null, { status: 304, headers: { ETag: '"v1-refreshed"' } }),
    });
    expect(res304.ok).toBe(true);
    if (res304.ok && res304.notModified) {
      expect(res304.etag).toBe('"v1-refreshed"');
    } else {
      throw new Error("Expected notModified=true");
    }

    // Redirect to metadata blocked
    const redirRes = await fetchFeedSafely("https://blog.acme.org/rss.xml", {
      fetchFn: async () =>
        new Response(null, {
          status: 302,
          headers: { Location: "http://169.254.169.254/latest/meta-data/" },
        }),
    });
    expect(redirRes.ok).toBe(false);
    if (!redirRes.ok) expect(redirRes.error).toContain("Blocked redirect");

    // 2 MiB streaming cap
    const hugeRes = await fetchFeedSafely("https://blog.acme.org/huge.xml", {
      fetchFn: async () => new Response(new Uint8Array(MAX_FEED_XML_BYTES + 16), { status: 200 }),
    });
    expect(hugeRes.ok).toBe(false);
    if (!hugeRes.ok) expect(hugeRes.error).toContain("byte limit");

    // Interrupted body stream reported distinctly from size limit
    const brokenStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("<rss>"));
        controller.error(new Error("connection reset"));
      },
    });
    const interruptedRes = await fetchFeedSafely("https://blog.acme.org/broken.xml", {
      fetchFn: async () => new Response(brokenStream, { status: 200 }),
    });
    expect(interruptedRes.ok).toBe(false);
    if (!interruptedRes.ok) expect(interruptedRes.error).toContain("interrupted");

    // Overall deadline spans multiple slow redirect hops (60ms total across 3x35ms hops -> times out!)
    const slowRes = await fetchFeedSafely("https://blog.acme.org/r0.xml", {
      timeoutMs: 60,
      fetchFn: async (input) => {
        await new Promise((r) => setTimeout(r, 35));
        const u = String(input);
        const hop = Number(u.match(/r(\d)/u)?.[1] ?? 0);
        return new Response(null, {
          status: 302,
          headers: { Location: `https://blog.acme.org/r${hop + 1}.xml` },
        });
      },
    });
    expect(slowRes.ok).toBe(false);
    if (!slowRes.ok) expect(slowRes.error).toContain("timed out");
  });
});

describe("Takos RSS — Atomic SQLite/FTS5, Refresh Rotation, Digest, MCP (2025-11-25)", () => {
  test("concurrent refreshes create zero orphan FTS5 rows (P1-02), revisions update content preserving read/star (P1-07), and mark_read counts accurately (P3-03)", async () => {
    for (const makeEnv of [makeEdgeEnv, makeD1Env]) {
      const env = await makeEnv();
      const parsed1 = parseFeedXml(SAMPLE_RSS, { feedUrl: "https://blog.acme.org/rss.xml" });
      const { feed, addedEntries } = await insertFeedWithEntries(env.DB, {
        url: "https://blog.acme.org/rss.xml",
        parsed: parsed1,
        etag: '"v1"',
        lastModified: null,
      });
      expect(addedEntries).toBe(1);

      // Mark the initial entry read & starred
      const db = createEdgeSqliteClient(env.DB);
      const entryRow = await db.queryFirst<{ id: string }>("SELECT id FROM entries LIMIT 1");
      const mr1 = await markEntriesRead(env.DB, { entry_id: entryRow!.id, read: true });
      expect(mr1.updated).toBe(1);
      // Repeating mark_read on already-read entry returns updated: 0 (P3-03)
      const mr2 = await markEntriesRead(env.DB, { entry_id: entryRow!.id, read: true });
      expect(mr2.updated).toBe(0);
      await toggleEntryStar(env.DB, entryRow!.id, true);

      // Concurrent refreshes adding post-2 AND revising post-1
      const updatedRss = `<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0"><channel><title>Edge Engineering Blog</title>
          <item><guid>post-1</guid><title>Zero-Idle SQLite Workers (Revised)</title><description>Updated body</description></item>
          <item><guid>post-2</guid><title>Second Article</title><description>Brand new</description></item>
        </channel></rss>`;
      const parsed2 = parseFeedXml(updatedRss, { feedUrl: "https://blog.acme.org/rss.xml" });

      const [r1, r2] = await Promise.all([
        commitFeedRefresh200(env.DB, feed.id, parsed2, { etag: null, lastModified: null }),
        commitFeedRefresh200(env.DB, feed.id, parsed2, { etag: null, lastModified: null }),
      ]);
      expect(r1.added + r2.added).toBe(1);

      const entryCount = await db.queryFirst<{ c: number }>("SELECT COUNT(*) AS c FROM entries");
      const ftsCount = await db.queryFirst<{ c: number }>("SELECT COUNT(*) AS c FROM entries_fts");
      expect(Number(entryCount?.c)).toBe(2);
      expect(Number(ftsCount?.c)).toBe(2); // Zero orphan FTS rows!

      // Post-1 retained is_read=1 and is_starred=1 while getting revised title, and ETag cleared to NULL on 200
      const p1 = await db.queryFirst<{ title: string; is_read: number; is_starred: number }>(
        "SELECT title, is_read, is_starred FROM entries WHERE guid = 'post-1'",
      );
      expect(p1?.title).toBe("Zero-Idle SQLite Workers (Revised)");
      expect(Number(p1?.is_read)).toBe(1);
      expect(Number(p1?.is_starred)).toBe(1);

      const feedAfter = await db.queryFirst<{ etag: string | null }>(
        "SELECT etag FROM feeds WHERE id = ?",
        [feed.id],
      );
      expect(feedAfter?.etag).toBeNull();
    }
  });

  test("refresh rotates across >20 subscriptions (P1-04), rejects malformed refresh JSON (P2-08), validates digest bounds (P2-07), and scheduled returns void (P0-02)", async () => {
    const fetchedUrls: string[] = [];
    const env = await makeEdgeEnv({
      ENABLE_BACKGROUND_SYNC: "1",
      __FEED_FETCH__: async (input) => {
        const u = String(input);
        fetchedUrls.push(u);
        if (u.includes("fail-feed")) {
          return new Response("Server Error", { status: 500 });
        }
        return new Response(
          `<rss version="2.0"><channel><title>${u}</title><item><guid>${u}-1</guid><title>Item</title><pubDate>${new Date().toUTCString()}</pubDate></item></channel></rss>`,
          { status: 200 },
        );
      },
    });

    // Subscribe 25 feeds directly
    const db = createEdgeSqliteClient(env.DB);
    for (let i = 0; i < 25; i++) {
      await db.execute(
        `INSERT INTO feeds (id, url, title, created_at, updated_at)
         VALUES (?, ?, ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
        [`feed-${String(i).padStart(2, "0")}`, `https://f${i}.acme.org/rss.xml`, `Feed ${i}`],
      );
    }

    // Two scheduled runs cover all 25 unique subscriptions (oldest-refreshed rotation!)
    const run1 = await runScheduledSync({}, env);
    expect(run1.attempted).toBe(20);
    expect(run1.succeeded).toBe(20);
    const run2 = await runScheduledSync({}, env);
    expect(run2.attempted).toBe(20);
    expect(new Set(fetchedUrls).size).toBe(25);

    // ModuleWorker/1.0.0 default.scheduled resolves to undefined (void)
    const voidRet = await workerDefault.scheduled({}, { ...env, ENABLE_BACKGROUND_SYNC: "0" });
    expect(voidRet).toBeUndefined();

    // Malformed JSON to /api/feeds/refresh returns 400 (never silently refreshes all!)
    const badRefresh = await handleFetch(
      new Request("https://rss.example.test/api/feeds/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: '{"feed_id": "cut',
      }),
      env,
    );
    expect(badRefresh.status).toBe(400);

    // Invalid digest hours returns 400
    const badDigest = await handleFetch(
      new Request("https://rss.example.test/api/digest?hours=abc"),
      env,
    );
    expect(badDigest.status).toBe(400);

    // Future-dated entries excluded from digest upper bound
    const nowMs = Date.parse("2026-06-01T12:00:00Z");
    await db.execute(
      `INSERT INTO entries (id, feed_id, guid, title, published_at, created_at)
       VALUES ('e-future', 'feed-00', 'future-1', 'Future Item', '2026-06-02T00:00:00Z', '2026-06-01T12:00:00Z')`,
    );
    const pastDigest = await buildDigest(env.DB, { hours: 24, nowMs, unread_only: false });
    const allIds = pastDigest.feeds.flatMap((f) => f.items.map((i) => i.id));
    expect(allIds).not.toContain("e-future");
  });

  test("all 7 MCP tools + Takosumi Interface OAuth with distinct browser OIDC_OWNER_SUB + fail-closed auth", async () => {
    const oauthMock = createMockInterfaceOAuthFetch({
      issuerUrl: "https://accounts.example.test",
      tokens: {
        taksrv_rss_ok: {
          sub: "wp_workspace_principal_77",
          aud: "https://rss.example.test/mcp",
          scope: "mcp.invoke",
          takosumi: {
            workspace_id: "ws_1",
            capsule_id: "cap_1",
            interface_id: "if_1",
            interface_binding_id: "b_1",
            interface_resolved_revision: 1,
          },
        },
      },
    });
    const env = await makeEdgeEnv({
      MCP_AUTH_TOKEN: undefined,
      ALLOW_UNAUTHENTICATED_ACCESS: undefined,
      OIDC_ISSUER_URL: "https://accounts.example.test",
      APP_WORKSPACE_ID: "ws_1",
      APP_CAPSULE_ID: "cap_1",
      OIDC_OWNER_SUB: "pairwise_browser_owner_sub_999",
      __OIDC_FETCH__: oauthMock.fetch,
      __FEED_FETCH__: async () => new Response(SAMPLE_RSS, { status: 200 }),
    });

    expect((await handleFetch(new Request("https://rss.example.test/api/feeds"), env)).status).toBe(401);
    expect(
      (await callMcp(env, { jsonrpc: "2.0", id: 0, method: "ping" }, { Authorization: "" })).status,
    ).toBe(401);

    const authHdr = { Authorization: "Bearer taksrv_rss_ok" };

    const lt = await callMcp(env, { jsonrpc: "2.0", id: 1, method: "tools/list" }, authHdr);
    const ltJson = (await lt.json()) as { result: { tools: { name: string }[] } };
    expect(ltJson.result.tools.map((t) => t.name)).toEqual([
      "list_feeds",
      "add_feed",
      "remove_feed",
      "refresh_feeds",
      "list_entries",
      "mark_read",
      "get_digest",
    ]);

    const af = await callMcp(
      env,
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "add_feed", arguments: { url: "https://blog.acme.org/rss.xml" } },
      },
      authHdr,
    );
    const afJson = (await af.json()) as {
      result: { structuredContent: { feed: { id: string }; added_entries: number } };
    };
    expect(afJson.result.structuredContent.added_entries).toBe(1);
    const feedId = afJson.result.structuredContent.feed.id;

    const lf = await callMcp(
      env,
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "list_feeds", arguments: {} } },
      authHdr,
    );
    expect(
      ((await lf.json()) as { result: { structuredContent: { feeds: unknown[] } } }).result
        .structuredContent.feeds.length,
    ).toBe(1);

    const rf = await callMcp(
      env,
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "refresh_feeds", arguments: { feed_id: feedId } },
      },
      authHdr,
    );
    const rfData = ((await rf.json()) as {
      result: { structuredContent: { attempted: number; succeeded: number; failed: number } };
    }).result.structuredContent;
    expect(rfData.attempted).toBe(1);
    expect(rfData.succeeded).toBe(1);
    expect(rfData.failed).toBe(0);

    const le = await callMcp(
      env,
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "list_entries", arguments: { unread_only: true } },
      },
      authHdr,
    );
    const entryId = (
      (await le.json()) as { result: { structuredContent: { entries: { id: string }[] } } }
    ).result.structuredContent.entries[0]!.id;

    const dg = await callMcp(
      env,
      { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "get_digest", arguments: { hours: 48 } } },
      authHdr,
    );
    const dgJson = (await dg.json()) as {
      result: { structuredContent: { total_entries: number; feeds: { feed_title: string }[] } };
    };
    expect(dgJson.result.structuredContent.total_entries).toBe(1);
    expect(dgJson.result.structuredContent.feeds[0]!.feed_title).toBe("Edge Engineering Blog");

    const mr = await callMcp(
      env,
      { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "mark_read", arguments: { entry_id: entryId } } },
      authHdr,
    );
    expect(
      ((await mr.json()) as { result: { structuredContent: { updated: number } } }).result
        .structuredContent.updated,
    ).toBe(1);

    const rm = await callMcp(
      env,
      { jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "remove_feed", arguments: { id_or_url: feedId } } },
      authHdr,
    );
    expect(
      ((await rm.json()) as { result: { structuredContent: { deleted: boolean } } }).result
        .structuredContent.deleted,
    ).toBe(true);
  });

  test("dual runtime parity on Cloudflare D1 + strict CSP headers", async () => {
    const env = await makeD1Env({
      __FEED_FETCH__: async () => new Response(SAMPLE_ATOM, { status: 200 }),
    });
    const html = await handleFetch(new Request("https://rss.example.test/"), env);
    expect(html.status).toBe(200);
    expect(html.headers.get("content-security-policy")).toContain("script-src 'self'");
    expect(html.headers.get("content-security-policy")).toContain("img-src 'self' data:");

    const addRes = await handleFetch(
      new Request("https://rss.example.test/api/feeds", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://sec.acme.org/atom.xml" }),
      }),
      env,
    );
    expect(addRes.status).toBe(201);
  });
});
