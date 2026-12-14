/**
 * Pure Web-Standard, XXE-safe, well-formedness-enforcing RSS 2.0 & Atom 1.0 XML parser.
 * Security & correctness invariants:
 * - Hard input cap: <= 2 MiB (`MAX_FEED_XML_BYTES`)
 * - Rejects `<!ENTITY` declarations (prevents XXE & Billion Laughs expansion)
 * - Enforces XML well-formedness: exact closing tag matching, empty stack at EOF, single root
 * - Preserves ordered mixed-content child nodes, `xml:base` inheritance, Atom `text`/`html`/`xhtml`
 *   dispatch, feed-level author inheritance, and unprefixed `<title>` precedence
 * - Full-identity SHA-256 hashing for long or missing GUIDs + newest-first entry windowing
 * - Code-point-safe Unicode truncation (never splits UTF-16 surrogate pairs)
 * - Zero `node:*` or `bun:*` imports
 */

import {
  sanitizeFeedHtml,
  sanitizePublicLinkUrl,
  truncateCodePoints,
  type SafeBlock,
} from "./sanitize";

export const MAX_FEED_XML_BYTES = 2 * 1024 * 1024;
const MAX_XML_DEPTH = 64;
const MAX_XML_NODES = 50_000;
const MAX_CANDIDATE_ENTRIES = 500;
const MAX_ENTRIES_PER_FEED = 100;

export interface ParsedFeedEntry {
  readonly guid: string;
  readonly url: string;
  readonly title: string;
  readonly author: string;
  readonly summary: string;
  readonly content_text: string;
  readonly content_blocks: readonly SafeBlock[];
  readonly published_at: string;
  readonly content_hash: string;
}

export interface ParsedFeed {
  readonly format: "rss" | "atom";
  readonly title: string;
  readonly site_url: string;
  readonly description: string;
  readonly entries: readonly ParsedFeedEntry[];
}

interface XmlNode {
  readonly name: string; // lowercased local name (without namespace prefix)
  readonly rawName: string; // lowercased full tag name including prefix
  readonly prefix: string; // lowercased prefix or ""
  readonly attrs: Record<string, string>;
  readonly children: XmlNode[];
  readonly parts: (XmlNode | string)[];
}

const textEncoder = new TextEncoder();

// Pure-TS synchronous SHA-256 for deterministic full-identity GUID & revision hashing
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256HexSync(input: string): string {
  const bytes = textEncoder.encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 =
        ((w[i - 15]! >>> 7) | (w[i - 15]! << 25)) ^
        ((w[i - 15]! >>> 18) | (w[i - 15]! << 14)) ^
        (w[i - 15]! >>> 3);
      const s1 =
        ((w[i - 2]! >>> 17) | (w[i - 2]! << 15)) ^
        ((w[i - 2]! >>> 19) | (w[i - 2]! << 13)) ^
        (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, "0"))
    .join("");
}

/**
 * Decodes XML 1.0 built-in entities and valid numeric character references
 * (preserving valid XML whitespace HT=0x09, LF=0x0a, CR=0x0d).
 */
export function decodeXmlEntities(raw: string): string {
  return raw.replace(
    /&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|(amp|lt|gt|quot|apos));/gu,
    (_m, hex, dec, named) => {
      if (hex) {
        const cp = Number.parseInt(hex, 16);
        if (
          cp === 0x09 ||
          cp === 0x0a ||
          cp === 0x0d ||
          (cp >= 0x20 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff) && cp !== 0x7f)
        ) {
          return String.fromCodePoint(cp);
        }
        return "";
      }
      if (dec) {
        const cp = Number.parseInt(dec, 10);
        if (
          cp === 0x09 ||
          cp === 0x0a ||
          cp === 0x0d ||
          (cp >= 0x20 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff) && cp !== 0x7f)
        ) {
          return String.fromCodePoint(cp);
        }
        return "";
      }
      switch (named) {
        case "amp":
          return "&";
        case "lt":
          return "<";
        case "gt":
          return ">";
        case "quot":
          return '"';
        case "apos":
          return "'";
        default:
          return "";
      }
    },
  );
}

function parseAttributes(attrText: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const re = /([A-Za-z_][A-Za-z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/gu;
  let match: RegExpExecArray | null;
  let count = 0;
  while ((match = re.exec(attrText)) !== null) {
    const key = match[1]!.toLowerCase();
    const val = decodeXmlEntities(match[2] ?? match[3] ?? "");
    attrs[key] = val;
    if (++count >= 32) break;
  }
  return attrs;
}

function parseXmlTree(xml: string): XmlNode {
  if (/<!\s*ENTITY\b/iu.test(xml)) {
    throw new Error("XML <!ENTITY declarations are forbidden (XXE protection)");
  }

  const root: XmlNode = {
    name: "#root",
    rawName: "#root",
    prefix: "",
    attrs: {},
    children: [],
    parts: [],
  };
  const stack: XmlNode[] = [root];
  let nodeCount = 0;
  let i = 0;
  const n = xml.length;

  const pushText = (text: string) => {
    if (!text) return;
    const top = stack[stack.length - 1]!;
    if (top === root) {
      if (text.trim().length > 0) {
        throw new Error("Malformed XML: unexpected character data outside root element");
      }
      return;
    }
    top.parts.push(text);
  };

  while (i < n) {
    const lt = xml.indexOf("<", i);
    if (lt === -1) {
      pushText(decodeXmlEntities(xml.slice(i)));
      break;
    }

    if (lt > i) {
      pushText(decodeXmlEntities(xml.slice(i, lt)));
    }

    // CDATA section: <![CDATA[ ... ]]>
    if (xml.startsWith("<![CDATA[", lt)) {
      const endCdata = xml.indexOf("]]>", lt + 9);
      if (endCdata === -1) {
        throw new Error("Malformed XML: unclosed CDATA section");
      }
      pushText(xml.slice(lt + 9, endCdata));
      i = endCdata + 3;
      continue;
    }

    // Comment: <!-- ... -->
    if (xml.startsWith("<!--", lt)) {
      const endComment = xml.indexOf("-->", lt + 4);
      if (endComment === -1) {
        throw new Error("Malformed XML: unclosed comment");
      }
      i = endComment + 3;
      continue;
    }

    // Processing instruction: <? ... ?>
    if (xml.startsWith("<?", lt)) {
      const endPi = xml.indexOf("?>", lt + 2);
      if (endPi === -1) {
        throw new Error("Malformed XML: unclosed processing instruction");
      }
      i = endPi + 2;
      continue;
    }

    // DOCTYPE declaration: <!DOCTYPE ...>
    if (/^<!\s*DOCTYPE\b/iu.test(xml.slice(lt, lt + 16))) {
      let j = lt + 9;
      let bracketDepth = 0;
      let quote: string | null = null;
      while (j < n) {
        const ch = xml[j]!;
        if (quote) {
          if (ch === quote) quote = null;
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        } else if (ch === "[") {
          bracketDepth++;
        } else if (ch === "]") {
          bracketDepth = Math.max(0, bracketDepth - 1);
        } else if (ch === ">" && bracketDepth === 0) {
          break;
        }
        j++;
      }
      if (j >= n) throw new Error("Malformed XML: unclosed DOCTYPE");
      i = j + 1;
      continue;
    }

    // Regular start/end/self-closing tag
    let j = lt + 1;
    let quote: string | null = null;
    while (j < n) {
      const ch = xml[j]!;
      if (quote) {
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === ">") {
        break;
      }
      j++;
    }
    if (j >= n) {
      throw new Error("Malformed XML: unclosed tag");
    }

    const inside = xml.slice(lt + 1, j).trim();
    i = j + 1;
    if (!inside) {
      throw new Error("Malformed XML: empty tag <>");
    }

    if (inside.startsWith("/")) {
      const closeRaw = inside.slice(1).trim().toLowerCase();
      if (stack.length <= 1 || stack[stack.length - 1]!.rawName !== closeRaw) {
        throw new Error(
          `Malformed XML: mismatched closing tag </${closeRaw}> (expected </${stack[stack.length - 1]?.rawName ?? "none"}>)`,
        );
      }
      stack.pop();
      continue;
    }

    const selfClosing = inside.endsWith("/");
    const cleanInside = selfClosing ? inside.slice(0, -1).trim() : inside;
    const nameMatch = /^([A-Za-z_][A-Za-z0-9_.:-]*)/u.exec(cleanInside);
    if (!nameMatch) {
      throw new Error(`Malformed XML: invalid element name in <${inside.slice(0, 32)}>`);
    }

    if (++nodeCount > MAX_XML_NODES) {
      throw new Error("XML document exceeds maximum element count");
    }

    const rawName = nameMatch[1]!.toLowerCase();
    const colon = rawName.indexOf(":");
    const prefix = colon >= 0 ? rawName.slice(0, colon) : "";
    const localName = colon >= 0 ? rawName.slice(colon + 1) : rawName;
    const attrPart = cleanInside.slice(nameMatch[0].length);
    const node: XmlNode = {
      name: localName,
      rawName,
      prefix,
      attrs: attrPart ? parseAttributes(attrPart) : {},
      children: [],
      parts: [],
    };

    const parent = stack[stack.length - 1]!;
    parent.children.push(node);
    parent.parts.push(node);

    if (!selfClosing) {
      if (stack.length >= MAX_XML_DEPTH) {
        throw new Error("XML nesting exceeds maximum depth");
      }
      stack.push(node);
    }
  }

  if (stack.length !== 1) {
    throw new Error(`Malformed XML: unclosed element <${stack[stack.length - 1]!.rawName}>`);
  }
  if (root.children.length !== 1) {
    throw new Error(
      `Malformed XML: expected exactly one root element, found ${root.children.length}`,
    );
  }

  return root;
}

/**
 * Finds a direct child matching one of the candidate names, strictly prioritizing
 * exact `rawName` (e.g. unprefixed `<title>` before prefixed `<media:title>`)!
 */
function childByName(node: XmlNode, ...names: string[]): XmlNode | undefined {
  for (const name of names) {
    const exact = node.children.find((c) => c.rawName === name);
    if (exact) return exact;
  }
  for (const name of names) {
    if (!name.includes(":")) {
      const local = node.children.find((c) => c.name === name);
      if (local) return local;
    }
  }
  return undefined;
}

function childrenByName(node: XmlNode, name: string): XmlNode[] {
  const exact = node.children.filter((c) => c.rawName === name);
  if (exact.length > 0) return exact;
  return node.children.filter((c) => c.name === name);
}

/**
 * Extracts ordered text recursively while preserving exact mixed-content order.
 */
function nodeTextOrdered(node: XmlNode): string {
  let out = "";
  for (const part of node.parts) {
    out += typeof part === "string" ? part : nodeTextOrdered(part);
  }
  return out;
}

function escapeHtmlAttr(val: string): string {
  return val.replace(/&/gu, "&amp;").replace(/"/gu, "&quot;").replace(/</gu, "&lt;");
}

function escapeHtmlText(val: string): string {
  return val.replace(/&/gu, "&amp;").replace(/</gu, "&lt;").replace(/>/gu, "&gt;");
}

/**
 * Serializes an Atom XHTML element subtree back to ordered HTML for `sanitizeFeedHtml`,
 * preserving mixed-content order (`One <b>two</b> three` -> `One <b>two</b> three`).
 */
function serializeXmlChildrenAsHtml(node: XmlNode): string {
  let out = "";
  for (const part of node.parts) {
    if (typeof part === "string") {
      out += escapeHtmlText(part);
    } else {
      const tag = part.name;
      const attrs = Object.entries(part.attrs)
        .filter(([k]) => k !== "xmlns" && !k.startsWith("xmlns:"))
        .map(([k, v]) => ` ${k}="${escapeHtmlAttr(v)}"`)
        .join("");
      out += `<${tag}${attrs}>${serializeXmlChildrenAsHtml(part)}</${tag}>`;
    }
  }
  return out;
}

function resolveXmlBase(node: XmlNode, inheritedBase?: string): string | undefined {
  const rawBase = node.attrs["xml:base"]?.trim();
  if (!rawBase) return inheritedBase;
  try {
    return inheritedBase ? new URL(rawBase, inheritedBase).href : new URL(rawBase).href;
  } catch {
    return inheritedBase;
  }
}

function parseDateIso(raw: string | undefined, fallbackIso: string): string {
  if (!raw || !raw.trim()) return fallbackIso;
  const parsed = new Date(raw.trim());
  if (Number.isNaN(parsed.getTime())) return fallbackIso;
  return parsed.toISOString();
}

/**
 * Cleans plain-text fields (e.g. RSS titles, Atom `type="text"` titles, authors)
 * WITHOUT stripping literal `<` / `>` comparisons like `4 < 5 and 6 > 3`.
 */
function cleanPlainText(raw: string, maxCodePoints: number, fallback = ""): string {
  const txt = raw
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/gu, "")
    .replace(/\s+/gu, " ")
    .trim();
  return truncateCodePoints(txt || fallback, maxCodePoints);
}

/**
 * Extracts text from an Atom text construct (`title`, `subtitle`, `summary`) respecting
 * RFC 4287 §3.1 `type="text" | "html" | "xhtml"`.
 */
function extractAtomTextConstruct(
  node: XmlNode | undefined,
  baseUrl: string | undefined,
  maxCodePoints: number,
  fallback: string,
): string {
  if (!node) return truncateCodePoints(fallback, maxCodePoints);
  const type = (node.attrs.type ?? "text").trim().toLowerCase();
  const effectiveBase = resolveXmlBase(node, baseUrl);
  if (type === "html") {
    const sanitized = sanitizeFeedHtml(nodeTextOrdered(node), effectiveBase);
    return cleanPlainText(sanitized.plainText, maxCodePoints, fallback);
  }
  if (type === "xhtml") {
    const html = serializeXmlChildrenAsHtml(node);
    const sanitized = sanitizeFeedHtml(html, effectiveBase);
    return cleanPlainText(sanitized.plainText, maxCodePoints, fallback);
  }
  // Default `type="text"`: literal plain text (preserve `<` and `>`!)
  return cleanPlainText(nodeTextOrdered(node), maxCodePoints, fallback);
}

function extractAtomBodySanitized(
  node: XmlNode | undefined,
  baseUrl: string | undefined,
): ReturnType<typeof sanitizeFeedHtml> | null {
  if (!node) return null;
  const type = (node.attrs.type ?? "text").trim().toLowerCase();
  const effectiveBase = resolveXmlBase(node, baseUrl);
  if (type === "xhtml") {
    return sanitizeFeedHtml(serializeXmlChildrenAsHtml(node), effectiveBase);
  }
  if (type === "html" || type.includes("html")) {
    return sanitizeFeedHtml(nodeTextOrdered(node), effectiveBase);
  }
  // Plain text Atom content: preserve literal `<` / `>` by escaping before block parsing
  const plain = nodeTextOrdered(node);
  if (!plain.trim()) return null;
  return sanitizeFeedHtml(escapeHtmlText(plain), effectiveBase);
}

function pickAtomLink(node: XmlNode, baseUrl?: string): string {
  const links = childrenByName(node, "link");
  const preferred =
    links.find((l) => (!l.attrs.rel || l.attrs.rel === "alternate") && l.attrs.href) ??
    links.find((l) => l.attrs.href);
  if (!preferred?.attrs.href) return "";
  const linkBase = resolveXmlBase(preferred, baseUrl);
  return sanitizePublicLinkUrl(preferred.attrs.href, linkBase) ?? "";
}

/**
 * Produces a canonical, collision-free GUID key:
 * - Preserves short opaque GUIDs <= 256 chars directly
 * - Hashes longer GUIDs in full with SHA-256 (`sha256:<64-hex>`) so >512-char GUIDs never collide
 * - For GUID-less entries, derives stable fallback identity from URL or content digest (never array index!)
 */
function canonicalEntryGuid(
  explicitGuid: string | undefined,
  url: string,
  title: string,
  publishedAt: string,
  summary: string,
): string {
  const trimmed = explicitGuid?.trim() ?? "";
  if (trimmed) {
    return trimmed.length <= 256 && !/[\x00-\x1f\x7f]/u.test(trimmed)
      ? trimmed
      : `sha256:${sha256HexSync(`guid:${trimmed}`)}`;
  }
  if (url) {
    return url.length <= 256 ? url : `sha256:${sha256HexSync(`url:${url}`)}`;
  }
  return `sha256:${sha256HexSync(`fallback:${title}\0${publishedAt}\0${summary}`)}`;
}

function computeEntryContentHash(entry: {
  url: string;
  title: string;
  author: string;
  summary: string;
  content_text: string;
  published_at: string;
}): string {
  return sha256HexSync(
    `${entry.url}\0${entry.title}\0${entry.author}\0${entry.summary}\0${entry.content_text}\0${entry.published_at}`,
  );
}

/**
 * Selects the newest `MAX_ENTRIES_PER_FEED` entries after parsing all candidates,
 * ensuring oldest-first feeds growing past 100 entries never drop newly published items.
 */
function selectNewestEntries(candidates: ParsedFeedEntry[]): ParsedFeedEntry[] {
  if (candidates.length <= MAX_ENTRIES_PER_FEED) return candidates;
  return candidates
    .map((entry, idx) => ({ entry, idx, ts: Date.parse(entry.published_at) || 0 }))
    .sort((a, b) => (b.ts !== a.ts ? b.ts - a.ts : a.idx - b.idx))
    .slice(0, MAX_ENTRIES_PER_FEED)
    .map((x) => x.entry);
}

/**
 * Parses an RSS 2.0 (or RSS 1.0/RDF) or Atom 1.0 XML feed into normalized,
 * XSS-sanitized entries with strict <= 2 MiB size, well-formedness, and XXE enforcement.
 */
export function parseFeedXml(
  xml: string,
  options: { readonly feedUrl?: string; readonly nowIso?: string } = {},
): ParsedFeed {
  if (typeof xml !== "string" || xml.trim().length === 0) {
    throw new Error("Feed XML is empty");
  }
  const byteLen = textEncoder.encode(xml).byteLength;
  if (byteLen > MAX_FEED_XML_BYTES) {
    throw new Error(`Feed XML exceeds ${MAX_FEED_XML_BYTES} byte limit`);
  }

  const nowIso = options.nowIso ?? new Date().toISOString();
  const root = parseXmlTree(xml);
  const docEl = root.children[0]!;
  const docBase = resolveXmlBase(docEl, options.feedUrl);

  // Atom 1.0: <feed>
  if (docEl.name === "feed") {
    const title = extractAtomTextConstruct(
      childByName(docEl, "title"),
      docBase,
      400,
      options.feedUrl || "Untitled Feed",
    );
    const siteUrl = pickAtomLink(docEl, docBase);
    const description = extractAtomTextConstruct(
      childByName(docEl, "subtitle", "tagline"),
      docBase,
      400,
      "",
    );

    const feedAuthorNode = childByName(docEl, "author");
    const feedAuthor = feedAuthorNode
      ? cleanPlainText(
          nodeTextOrdered(childByName(feedAuthorNode, "name") ?? feedAuthorNode),
          160,
        )
      : "";

    const candidates: ParsedFeedEntry[] = [];
    for (const entryNode of childrenByName(docEl, "entry").slice(0, MAX_CANDIDATE_ENTRIES)) {
      const entryBase = resolveXmlBase(entryNode, docBase ?? (siteUrl || undefined));
      const entryUrl = pickAtomLink(entryNode, entryBase);
      const entryTitle = extractAtomTextConstruct(
        childByName(entryNode, "title"),
        entryBase,
        400,
        entryUrl || "Untitled",
      );

      const entryAuthorNode = childByName(entryNode, "author");
      const entryAuthor = entryAuthorNode
        ? cleanPlainText(
            nodeTextOrdered(childByName(entryAuthorNode, "name") ?? entryAuthorNode),
            160,
          )
        : feedAuthor;

      const contentNode = childByName(entryNode, "content");
      const summaryNode = childByName(entryNode, "summary");
      const linkContextBase = entryBase || entryUrl || siteUrl || options.feedUrl;

      const contentSanitized = extractAtomBodySanitized(contentNode, linkContextBase);
      const summarySanitized = extractAtomBodySanitized(summaryNode, linkContextBase);
      const primary = contentSanitized ?? summarySanitized ?? { plainText: "", summary: "", blocks: [] };
      const summary = (summarySanitized?.summary || primary.summary).trim();

      const publishedRaw =
        nodeTextOrdered(childByName(entryNode, "published", "issued") ?? {
          name: "",
          rawName: "",
          prefix: "",
          attrs: {},
          children: [],
          parts: [],
        }).trim() ||
        nodeTextOrdered(childByName(entryNode, "updated", "modified") ?? {
          name: "",
          rawName: "",
          prefix: "",
          attrs: {},
          children: [],
          parts: [],
        }).trim();
      const publishedAt = parseDateIso(publishedRaw, nowIso);

      const explicitIdNode = childByName(entryNode, "id");
      const explicitId = explicitIdNode ? nodeTextOrdered(explicitIdNode).trim() : undefined;
      const guid = canonicalEntryGuid(explicitId, entryUrl, entryTitle, publishedAt, summary);

      const content_hash = computeEntryContentHash({
        url: entryUrl,
        title: entryTitle,
        author: entryAuthor,
        summary,
        content_text: primary.plainText,
        published_at: publishedAt,
      });

      candidates.push({
        guid,
        url: entryUrl,
        title: entryTitle,
        author: entryAuthor,
        summary,
        content_text: primary.plainText,
        content_blocks: primary.blocks,
        published_at: publishedAt,
        content_hash,
      });
    }

    return {
      format: "atom",
      title,
      site_url: siteUrl,
      description,
      entries: selectNewestEntries(candidates),
    };
  }

  // RSS 2.0 (<rss><channel>) or RSS 1.0/RDF (<rdf:RDF><channel> + <item>)
  const channel =
    docEl.name === "rss" || docEl.name === "rdf" ? childByName(docEl, "channel") : undefined;
  if (!channel) {
    throw new Error(
      `Unsupported feed root element <${docEl.rawName}> (expected RSS 2.0 or Atom 1.0)`,
    );
  }

  const channelBase = resolveXmlBase(channel, docBase);
  const titleNode = childByName(channel, "title");
  const title = cleanPlainText(
    titleNode ? nodeTextOrdered(titleNode) : "",
    400,
    options.feedUrl || "Untitled Feed",
  );
  const linkNode = childByName(channel, "link");
  const siteUrl =
    sanitizePublicLinkUrl(linkNode ? nodeTextOrdered(linkNode) : undefined, channelBase) ?? "";
  const descNode = childByName(channel, "description");
  const description = sanitizeFeedHtml(
    descNode ? nodeTextOrdered(descNode) : "",
    siteUrl || channelBase,
  ).summary;

  const itemNodes =
    docEl.name === "rss" ? childrenByName(channel, "item") : childrenByName(docEl, "item");

  const candidates: ParsedFeedEntry[] = [];
  for (const item of itemNodes.slice(0, MAX_CANDIDATE_ENTRIES)) {
    const itemBase = resolveXmlBase(item, channelBase ?? (siteUrl || undefined));
    const itemLinkNode = childByName(item, "link");
    const entryUrl =
      sanitizePublicLinkUrl(itemLinkNode ? nodeTextOrdered(itemLinkNode) : undefined, itemBase) ??
      "";
    const itemTitleNode = childByName(item, "title");
    const entryTitle = cleanPlainText(
      itemTitleNode ? nodeTextOrdered(itemTitleNode) : "",
      400,
      entryUrl || "Untitled",
    );

    const authorNode = childByName(item, "dc:creator", "creator", "author");
    const author = cleanPlainText(authorNode ? nodeTextOrdered(authorNode) : "", 160);

    const encodedNode = childByName(item, "content:encoded", "encoded");
    const descItemNode = childByName(item, "description");
    const encodedContent = encodedNode ? nodeTextOrdered(encodedNode) : "";
    const rawDesc = descItemNode ? nodeTextOrdered(descItemNode) : "";
    const linkContext = entryUrl || itemBase || siteUrl || options.feedUrl;

    const primaryHtml = encodedContent.trim().length > 0 ? encodedContent : rawDesc;
    const sanitized = sanitizeFeedHtml(primaryHtml, linkContext);
    const descSummary =
      encodedContent.trim().length > 0 && rawDesc.trim().length > 0
        ? sanitizeFeedHtml(rawDesc, linkContext).summary
        : sanitized.summary;

    const pubNode = childByName(item, "pubdate", "dc:date", "date", "published", "updated");
    const publishedAt = parseDateIso(pubNode ? nodeTextOrdered(pubNode) : undefined, nowIso);

    const guidNode = childByName(item, "guid");
    const explicitGuid = guidNode ? nodeTextOrdered(guidNode).trim() : undefined;
    const summary = descSummary || sanitized.summary;
    const guid = canonicalEntryGuid(explicitGuid, entryUrl, entryTitle, publishedAt, summary);

    const content_hash = computeEntryContentHash({
      url: entryUrl,
      title: entryTitle,
      author,
      summary,
      content_text: sanitized.plainText,
      published_at: publishedAt,
    });

    candidates.push({
      guid,
      url: entryUrl,
      title: entryTitle,
      author,
      summary,
      content_text: sanitized.plainText,
      content_blocks: sanitized.blocks,
      published_at: publishedAt,
      content_hash,
    });
  }

  return {
    format: "rss",
    title,
    site_url: siteUrl,
    description,
    entries: selectNewestEntries(candidates),
  };
}
