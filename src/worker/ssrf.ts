/**
 * Strict Pure Web-Standard SSRF-safe feed URL validator and redirect-validating
 * bounded HTTP fetcher for Takos RSS:
 * - Allows ONLY public `http://` and `https://` URLs on standard ports (80/443)
 * - Rejects credentials, trailing dots, dotless hosts, internal/metadata hosts,
 *   canonical URLs > 2048 chars, and ALL non-global IPv4/IPv6 ranges
 * - Handles HTTP 304 Not Modified per RFC 9110 §15.4.5 BEFORE redirects
 * - Restricts redirects strictly to 301/302/303/307/308 with SSRF validation on every hop
 * - Enforces ONE overall deadline (default 8,000 ms) across ALL redirect hops AND body reading
 * - Enforces streaming response byte cap (<= 2 MiB) and distinguishes timeout/stream/size errors
 */

import { MAX_FEED_XML_BYTES } from "../shared/feed-parser";
import { truncateCodePoints } from "../shared/sanitize";
import type { FetchLike } from "./types";

const MAX_REDIRECTS = 3;
const DEFAULT_FETCH_TIMEOUT_MS = 8_000;
const ASCII_CONTROL_OR_SPACE = /[\x00-\x1f\x7f\s]/u;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

const BLOCKED_EXACT_HOSTS = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "instance-data.ec2.internal",
]);

const BLOCKED_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".localdomain",
  ".internal",
  ".lan",
  ".home.arpa",
  ".arpa",
  ".test",
  ".invalid",
  ".example",
  ".corp",
  ".intranet",
] as const;

function parseDottedIPv4(host: string): [number, number, number, number] | null {
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/u.test(host)) return null;
  const parts = host.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return [parts[0]!, parts[1]!, parts[2]!, parts[3]!];
}

function isNonGlobalIPv4(octets: readonly [number, number, number, number]): boolean {
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function expandIPv6(rawHost: string): number[] | null {
  let s = rawHost.toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  if (s.includes("%") || s.length === 0) return null;

  if (s.includes(".")) {
    const m = /^(.*:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/u.exec(s);
    if (!m) return null;
    const v4 = parseDottedIPv4(m[2]!);
    if (!v4) return null;
    s = `${m[1]}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }

  const dbl = s.indexOf("::");
  if (dbl !== s.lastIndexOf("::")) return null;

  const parseGroups = (part: string): number[] | null => {
    if (part === "") return [];
    const out: number[] = [];
    for (const grp of part.split(":")) {
      if (!/^[0-9a-f]{1,4}$/u.test(grp)) return null;
      out.push(Number.parseInt(grp, 16));
    }
    return out;
  };

  let groups: number[];
  if (dbl !== -1) {
    const head = parseGroups(s.slice(0, dbl));
    const tail = parseGroups(s.slice(dbl + 2));
    if (!head || !tail) return null;
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    groups = [...head, ...new Array<number>(missing).fill(0), ...tail];
  } else {
    const all = parseGroups(s);
    if (!all) return null;
    groups = all;
  }
  return groups.length === 8 ? groups : null;
}

function embeddedV4NonGlobal(hi: number, lo: number): boolean {
  return isNonGlobalIPv4([(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
}

export function isNonGlobalIPv6(rawHost: string): boolean {
  const g = expandIPv6(rawHost);
  if (!g) return true;
  const [g0, g1, g2, g3, g4, g5, g6, g7] = g as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const zeroHigh5 = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0;
  if (zeroHigh5 && g5 === 0 && g6 === 0 && (g7 === 0 || g7 === 1)) return true;
  if (zeroHigh5 && g5 === 0xffff) return embeddedV4NonGlobal(g6, g7);
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) {
    return embeddedV4NonGlobal(g6, g7);
  }
  if (zeroHigh5 && g5 === 0) return embeddedV4NonGlobal(g6, g7);
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return embeddedV4NonGlobal(g6, g7);
  }
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) return true;
  if (g0 === 0x2001 && g1 === 0x0000) return true;
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0x0000) return true;
  if (g0 === 0x2001 && (g1 & 0xfff0) === 0x0020) return true;
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  if (g0 === 0x2002) return embeddedV4NonGlobal(g1, g2);
  if ((g0 & 0xfe00) === 0xfc00) return true;
  if ((g0 & 0xffc0) === 0xfe80) return true;
  if ((g0 & 0xffc0) === 0xfec0) return true;
  if ((g0 & 0xff00) === 0xff00) return true;
  if ((g0 & 0xe000) !== 0x2000) return true;
  return false;
}

export type FeedUrlValidation =
  | { readonly ok: true; readonly url: string }
  | { readonly ok: false; readonly reason: string };

export function validateFeedUrl(raw: string): FeedUrlValidation {
  if (typeof raw !== "string") {
    return { ok: false, reason: "Feed URL must be a string" };
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 2048 || ASCII_CONTROL_OR_SPACE.test(trimmed)) {
    return { ok: false, reason: "Feed URL must be a non-empty URL <= 2048 characters" };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: "Feed URL is invalid" };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, reason: "Feed URL must use https:// or http://" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, reason: "Feed URL must not include embedded credentials" };
  }
  if (parsed.port !== "" && parsed.port !== "80" && parsed.port !== "443") {
    return { ok: false, reason: "Feed URL must use standard HTTP/HTTPS port (80 or 443)" };
  }
  if (parsed.hash !== "") {
    parsed.hash = "";
  }
  if (parsed.href.length > 2048) {
    return { ok: false, reason: "Canonical serialized feed URL exceeds 2048 characters" };
  }

  const host = parsed.hostname.toLowerCase();
  if (!host) return { ok: false, reason: "Feed URL is missing a hostname" };
  if (host.endsWith(".")) {
    return { ok: false, reason: "Feed hostname must not end with a trailing dot" };
  }
  if (BLOCKED_EXACT_HOSTS.has(host)) {
    return { ok: false, reason: `Feed hostname "${host}" is forbidden` };
  }
  if (BLOCKED_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    return { ok: false, reason: `Feed hostname "${host}" uses a forbidden internal suffix` };
  }

  if (host.startsWith("[") || host.includes(":")) {
    if (isNonGlobalIPv6(host)) {
      return { ok: false, reason: "Feed URL cannot target private or non-global IPv6 addresses" };
    }
    return { ok: true, url: parsed.href };
  }

  const v4 = parseDottedIPv4(host);
  if (v4) {
    if (isNonGlobalIPv4(v4)) {
      return {
        ok: false,
        reason: "Feed URL cannot target private, loopback, or reserved IPv4 addresses",
      };
    }
    return { ok: true, url: parsed.href };
  }

  if (
    !host.includes(".") ||
    !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/u.test(host)
  ) {
    return { ok: false, reason: "Feed URL must specify a valid public hostname" };
  }
  const tld = host.slice(host.lastIndexOf(".") + 1);
  if (/^\d+$/u.test(tld)) {
    return { ok: false, reason: "Feed hostname cannot end with a numeric label" };
  }

  return { ok: true, url: parsed.href };
}

export type FetchFeedResult =
  | {
      readonly ok: true;
      readonly notModified: true;
      readonly finalUrl: string;
      readonly etag: string | null;
      readonly lastModified: string | null;
    }
  | {
      readonly ok: true;
      readonly notModified: false;
      readonly finalUrl: string;
      readonly xml: string;
      readonly etag: string | null;
      readonly lastModified: string | null;
    }
  | { readonly ok: false; readonly error: string };

const utf8Decoder = new TextDecoder("utf-8", { fatal: false });

async function readResponseWithDeadline(
  res: Response,
  maxBytes: number,
  deadlineMs: number,
): Promise<
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: "too_large" | "timeout" | "interrupted" }
> {
  const clHeader = res.headers.get("Content-Length");
  if (clHeader !== null) {
    const declared = Number(clHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, reason: "too_large" };
    }
  }
  if (!res.body) {
    return { ok: true, bytes: new Uint8Array(0) };
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const remainingMs = deadlineMs - Date.now();
      if (remainingMs <= 0) {
        await reader.cancel().catch(() => {});
        return { ok: false, reason: "timeout" };
      }

      let timer: ReturnType<typeof setTimeout> | undefined;
      let readResult: { done: boolean; value?: Uint8Array };
      try {
        readResult = await Promise.race([
          reader.read(),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error("__TAKOS_TIMEOUT__")), remainingMs);
          }),
        ]);
      } catch (err) {
        await reader.cancel().catch(() => {});
        if (err instanceof Error && err.message === "__TAKOS_TIMEOUT__") {
          return { ok: false, reason: "timeout" };
        }
        return { ok: false, reason: "interrupted" };
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }

      if (readResult.done) break;
      const chunk = readResult.value;
      if (!chunk || chunk.byteLength === 0) continue;
      total += chunk.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, reason: "too_large" };
      }
      chunks.push(chunk);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return { ok: true, bytes: merged };
}

/**
 * Fetches an RSS/Atom feed with full SSRF validation on the initial URL and
 * EVERY manual redirect hop, RFC 9110 HTTP 304 support, ONE overall deadline
 * covering all hops + body read, and streaming <= 2 MiB byte cap.
 */
export async function fetchFeedSafely(
  rawUrl: string,
  options: {
    readonly etag?: string | null;
    readonly lastModified?: string | null;
    readonly fetchFn?: FetchLike;
    readonly timeoutMs?: number;
  } = {},
): Promise<FetchFeedResult> {
  const initialCheck = validateFeedUrl(rawUrl);
  if (!initialCheck.ok) {
    return { ok: false, error: initialCheck.reason };
  }

  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = Math.max(10, options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS);
  const deadlineMs = Date.now() + timeoutMs;
  let currentUrl = initialCheck.url;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) {
      return { ok: false, error: "Feed request timed out" };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), remainingMs);
    const headers: Record<string, string> = {
      Accept: "application/atom+xml, application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.1",
      "User-Agent": "TakosRSS/0.1 (+https://github.com/takos-inc/takos-rss)",
    };
    if (hop === 0 && options.etag) headers["If-None-Match"] = options.etag;
    if (hop === 0 && options.lastModified) headers["If-Modified-Since"] = options.lastModified;

    let res: Response;
    try {
      res = await fetchFn(currentUrl, {
        method: "GET",
        headers,
        redirect: "manual",
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      const aborted =
        controller.signal.aborted ||
        Date.now() >= deadlineMs ||
        (err instanceof Error && err.name === "AbortError");
      return {
        ok: false,
        error: aborted ? "Feed request timed out" : "Feed transport error",
      };
    }

    // Handle 304 Not Modified BEFORE redirects (RFC 9110 §15.4.5)
    if (res.status === 304) {
      clearTimeout(timer);
      await res.body?.cancel().catch(() => {});
      const nextEtag = res.headers.get("ETag");
      const nextLastMod = res.headers.get("Last-Modified");
      return {
        ok: true,
        notModified: true,
        finalUrl: currentUrl,
        etag: nextEtag ? truncateCodePoints(nextEtag, 256) : (options.etag ?? null),
        lastModified: nextLastMod
          ? truncateCodePoints(nextLastMod, 128)
          : (options.lastModified ?? null),
      };
    }

    // Restrict redirect handling strictly to 301, 302, 303, 307, 308
    if (REDIRECT_STATUSES.has(res.status)) {
      clearTimeout(timer);
      const loc = res.headers.get("Location");
      await res.body?.cancel().catch(() => {});
      if (!loc) {
        return { ok: false, error: `Redirect HTTP ${res.status} without Location header` };
      }
      if (hop >= MAX_REDIRECTS) {
        return { ok: false, error: "Too many redirects" };
      }
      let resolved: string;
      try {
        resolved = new URL(loc, currentUrl).href;
      } catch {
        return { ok: false, error: "Invalid redirect Location URL" };
      }
      const nextCheck = validateFeedUrl(resolved);
      if (!nextCheck.ok) {
        return { ok: false, error: `Blocked redirect target: ${nextCheck.reason}` };
      }
      currentUrl = nextCheck.url;
      continue;
    }

    if (res.status < 200 || res.status >= 300) {
      clearTimeout(timer);
      await res.body?.cancel().catch(() => {});
      return { ok: false, error: `Feed server returned HTTP ${res.status}` };
    }

    clearTimeout(timer);
    const bodyResult = await readResponseWithDeadline(res, MAX_FEED_XML_BYTES, deadlineMs);
    if (!bodyResult.ok) {
      if (bodyResult.reason === "too_large") {
        return { ok: false, error: `Feed exceeded ${MAX_FEED_XML_BYTES} byte limit` };
      }
      if (bodyResult.reason === "timeout") {
        return { ok: false, error: "Feed body read timed out" };
      }
      return { ok: false, error: "Feed response stream interrupted" };
    }

    const rawEtag = res.headers.get("ETag");
    const rawLastMod = res.headers.get("Last-Modified");
    return {
      ok: true,
      notModified: false,
      finalUrl: currentUrl,
      xml: utf8Decoder.decode(bodyResult.bytes),
      etag: rawEtag ? truncateCodePoints(rawEtag, 256) : null,
      lastModified: rawLastMod ? truncateCodePoints(rawLastMod, 128) : null,
    };
  }

  return { ok: false, error: "Too many redirects" };
}
