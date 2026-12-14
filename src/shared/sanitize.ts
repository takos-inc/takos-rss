/**
 * Linear-time HTML-to-safe-AST & plain-text sanitizer for untrusted RSS/Atom content.
 * Produces zero raw HTML for the browser to interpret via innerHTML; the client renders
 * typed SafeBlock/SafeSpan nodes strictly with document.createElement + textContent.
 * Pure Web Standards — zero node:* or bun:* imports.
 */

export type SafeSpan =
  | { readonly kind: "text"; readonly text: string }
  | { readonly kind: "strong"; readonly text: string }
  | { readonly kind: "em"; readonly text: string }
  | { readonly kind: "code"; readonly text: string }
  | { readonly kind: "link"; readonly text: string; readonly href: string };

export type SafeBlock =
  | { readonly kind: "heading"; readonly level: 2 | 3 | 4; readonly text: string }
  | { readonly kind: "paragraph"; readonly spans: readonly SafeSpan[] }
  | { readonly kind: "quote"; readonly text: string }
  | { readonly kind: "code"; readonly text: string }
  | { readonly kind: "list"; readonly items: readonly string[] }
  | { readonly kind: "hr" };

const MAX_INPUT_CODE_POINTS = 256 * 1024;
const MAX_PLAIN_TEXT_CODE_POINTS = 32 * 1024;
const MAX_SUMMARY_CODE_POINTS = 400;
const MAX_BLOCKS = 120;
const MAX_SPANS_PER_BLOCK = 60;

/**
 * HTML void elements have no closing tag and must NEVER open a drop-subtree scope.
 */
const VOID_HTML_TAGS = new Set([
  "area",
  "base",
  "br",
  "col",
  "embed",
  "hr",
  "img",
  "input",
  "link",
  "meta",
  "param",
  "source",
  "track",
  "wbr",
]);

/**
 * Container elements whose entire subtree is dropped for XSS & clutter defense.
 */
const DROP_SUBTREE_TAGS = new Set([
  "script",
  "style",
  "iframe",
  "object",
  "applet",
  "svg",
  "math",
  "template",
  "noscript",
  "form",
  "textarea",
  "select",
  "button",
  "head",
  "audio",
  "video",
  "canvas",
]);

const NAMED_HTML_ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  ndash: "–",
  mdash: "—",
  lsquo: "‘",
  rsquo: "’",
  ldquo: "“",
  rdquo: "”",
  hellip: "…",
  copy: "©",
};

/**
 * Truncates a string to at most `maxCodePoints` Unicode scalar values without ever
 * splitting a UTF-16 surrogate pair, and strips any pre-existing lone surrogates.
 */
export function truncateCodePoints(value: string, maxCodePoints: number): string {
  if (maxCodePoints <= 0 || value.length === 0) return "";
  let out = "";
  let count = 0;
  for (let i = 0; i < value.length && count < maxCodePoints; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < value.length) {
        const next = value.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          out += value[i]! + value[i + 1]!;
          i++;
          count++;
        }
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      // Skip unpaired low surrogate
    } else {
      out += value[i]!;
      count++;
    }
  }
  return out;
}

export function codePointLength(value: string): number {
  let count = 0;
  for (const _ch of value) count++;
  return count;
}

/**
 * Decodes standard XML/HTML character references safely (no external entities;
 * preserves valid XML whitespace HT/LF/CR and strips other ASCII control chars).
 */
export function decodeBasicEntities(input: string): string {
  return input.replace(
    /&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([a-zA-Z]{2,12}));/gu,
    (match, hex, dec, name) => {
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
      if (name) {
        const mapped = NAMED_HTML_ENTITIES[name.toLowerCase()];
        if (mapped !== undefined) return mapped;
      }
      return match;
    },
  );
}

/**
 * Validates that an article/link URL uses strictly `http:` or `https:` with no control chars.
 */
export function sanitizePublicLinkUrl(
  raw: string | undefined | null,
  baseUrl?: string,
): string | null {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048 || /[\x00-\x1f\x7f]/u.test(trimmed)) return null;
  try {
    const parsed = baseUrl ? new URL(trimmed, baseUrl) : new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (parsed.username !== "" || parsed.password !== "") return null;
    if (parsed.href.length > 2048) return null;
    return parsed.href;
  } catch {
    return null;
  }
}

/**
 * Linear-time HTML attribute tokenizer returning exact lowercased attribute names -> decoded values.
 * Never confuses `data-href` or `title="href=..."` with an exact `href` attribute.
 */
function parseHtmlAttributes(attrSource: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  let i = 0;
  const len = attrSource.length;
  let count = 0;

  while (i < len && count < 64) {
    // Skip whitespace and stray slashes
    while (i < len && /[\s/]/u.test(attrSource[i]!)) i++;
    if (i >= len) break;

    // Read attribute name
    const nameStart = i;
    while (i < len && !/[\s=/>"']/u.test(attrSource[i]!)) i++;
    const name = attrSource.slice(nameStart, i).toLowerCase();
    if (!name) {
      i++;
      continue;
    }

    // Skip whitespace before potential '='
    while (i < len && /\s/u.test(attrSource[i]!)) i++;
    if (i >= len || attrSource[i] !== "=") {
      if (!(name in attrs)) {
        attrs[name] = "";
        count++;
      }
      continue;
    }

    i++; // consume '='
    while (i < len && /\s/u.test(attrSource[i]!)) i++;
    if (i >= len) {
      if (!(name in attrs)) attrs[name] = "";
      break;
    }

    let rawVal = "";
    const ch = attrSource[i]!;
    if (ch === '"' || ch === "'") {
      const q = ch;
      i++;
      const valStart = i;
      while (i < len && attrSource[i] !== q) i++;
      rawVal = attrSource.slice(valStart, i);
      if (i < len) i++; // consume closing quote
    } else {
      const valStart = i;
      while (i < len && !/[\s>]/u.test(attrSource[i]!)) i++;
      rawVal = attrSource.slice(valStart, i);
    }

    if (!(name in attrs)) {
      attrs[name] = decodeBasicEntities(rawVal);
      count++;
    }
  }
  return attrs;
}

function collapseSpaces(text: string): string {
  return text.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/gu, "").replace(/[ \t\r\n]+/gu, " ");
}

/**
 * Linear-time HTML sanitizer that removes scripts/styles/iframes/SVG/event handlers
 * and emits:
 * - `plainText`: clean bounded plain text for FTS5 and AI digests
 * - `summary`: concise bounded excerpt (<= 400 code points)
 * - `blocks`: safe structural AST rendered purely via DOM APIs (zero innerHTML)
 */
export function sanitizeFeedHtml(
  rawInput: string,
  baseUrl?: string,
): {
  readonly plainText: string;
  readonly summary: string;
  readonly blocks: SafeBlock[];
} {
  const src = truncateCodePoints(rawInput, MAX_INPUT_CODE_POINTS);
  const blocks: SafeBlock[] = [];
  let currentSpans: SafeSpan[] = [];
  let currentListItems: string[] = [];
  let inListItem = false;
  let currentListBuf = "";
  let inPre = false;
  let preBuf = "";
  let inQuote = false;
  let quoteBuf = "";
  let inHeading: 2 | 3 | 4 | null = null;
  let headingBuf = "";
  let activeLinkHref: string | null = null;
  let activeLinkBuf = "";
  let strongDepth = 0;
  let emDepth = 0;
  let inlineCodeDepth = 0;
  let dropDepth = 0;
  let dropTag = "";

  const flushLink = () => {
    if (activeLinkHref !== null) {
      const txt = collapseSpaces(activeLinkBuf).trim();
      if (txt) {
        if (inListItem) {
          currentListBuf += `${txt} `;
        } else if (inQuote) {
          quoteBuf += `${txt} `;
        } else if (inHeading) {
          headingBuf += `${txt} `;
        } else if (currentSpans.length < MAX_SPANS_PER_BLOCK) {
          currentSpans.push({
            kind: "link",
            text: truncateCodePoints(txt, 400),
            href: activeLinkHref,
          });
        }
      }
      activeLinkHref = null;
      activeLinkBuf = "";
    }
  };

  const flushParagraph = () => {
    flushLink();
    if (currentSpans.length === 0 || blocks.length >= MAX_BLOCKS) {
      currentSpans = [];
      return;
    }
    const merged: SafeSpan[] = [];
    for (const sp of currentSpans) {
      if (!sp.text) continue;
      merged.push(sp);
    }
    const joined = merged.map((s) => s.text).join("").trim();
    if (joined.length > 0) {
      blocks.push({ kind: "paragraph", spans: merged });
    }
    currentSpans = [];
  };

  const flushList = () => {
    if (inListItem) {
      const txt = collapseSpaces(currentListBuf).trim();
      if (txt) currentListItems.push(truncateCodePoints(txt, 800));
      currentListBuf = "";
      inListItem = false;
    }
    if (currentListItems.length > 0 && blocks.length < MAX_BLOCKS) {
      blocks.push({ kind: "list", items: currentListItems.slice(0, 50) });
    }
    currentListItems = [];
  };

  const appendText = (rawChunk: string) => {
    if (dropDepth > 0 || !rawChunk) return;
    const decoded = decodeBasicEntities(rawChunk);
    if (!decoded) return;

    if (inPre) {
      if (preBuf.length < 16_384) preBuf += decoded.replace(/\r\n/gu, "\n");
      return;
    }

    const text = collapseSpaces(decoded);
    if (!text) return;

    if (activeLinkHref !== null) {
      activeLinkBuf += text;
      return;
    }
    if (inHeading !== null) {
      headingBuf += text;
      return;
    }
    if (inQuote) {
      quoteBuf += text;
      return;
    }
    if (inListItem) {
      currentListBuf += text;
      return;
    }

    if (currentSpans.length >= MAX_SPANS_PER_BLOCK) return;
    const kind: "code" | "strong" | "em" | "text" =
      inlineCodeDepth > 0 ? "code" : strongDepth > 0 ? "strong" : emDepth > 0 ? "em" : "text";
    const last = currentSpans[currentSpans.length - 1];
    if (last && last.kind === kind && kind !== "code") {
      currentSpans[currentSpans.length - 1] = {
        kind,
        text: truncateCodePoints(last.text + text, 4000),
      };
    } else if (text.trim().length > 0 || currentSpans.length > 0) {
      currentSpans.push({ kind, text: truncateCodePoints(text, 4000) });
    }
  };

  let i = 0;
  const n = src.length;
  while (i < n) {
    const lt = src.indexOf("<", i);
    if (lt === -1) {
      appendText(src.slice(i));
      break;
    }
    if (lt > i) {
      appendText(src.slice(i, lt));
    }

    // HTML comment <!-- ... -->
    if (src.startsWith("<!--", lt)) {
      const endComment = src.indexOf("-->", lt + 4);
      i = endComment === -1 ? n : endComment + 3;
      continue;
    }

    // Find closing > respecting quoted attribute values
    let j = lt + 1;
    let quote: string | null = null;
    while (j < n) {
      const ch = src[j]!;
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
      appendText(src.slice(lt));
      break;
    }

    const inside = src.slice(lt + 1, j).trim();
    i = j + 1;
    if (!inside) continue;

    const isClosing = inside.startsWith("/");
    const body = isClosing ? inside.slice(1).trim() : inside;
    const tagMatch = /^([a-zA-Z][a-zA-Z0-9:-]*)/u.exec(body);
    if (!tagMatch) continue;

    const tagName = tagMatch[1]!.toLowerCase();
    const attrStr = body.slice(tagMatch[0].length);
    const isSelfClosing = inside.endsWith("/") || VOID_HTML_TAGS.has(tagName);

    if (dropDepth > 0) {
      if (tagName === dropTag) {
        if (isClosing) {
          dropDepth--;
          if (dropDepth === 0) dropTag = "";
        } else if (!isSelfClosing) {
          dropDepth++;
        }
      }
      continue;
    }

    // Void elements like <input>, <meta>, <link>, <embed> are skipped without opening dropDepth
    if (!isClosing && VOID_HTML_TAGS.has(tagName)) {
      if (tagName === "hr") {
        flushParagraph();
        flushList();
        if (blocks.length < MAX_BLOCKS) blocks.push({ kind: "hr" });
      } else if (tagName === "br") {
        flushParagraph();
      }
      continue;
    }

    if (!isClosing && DROP_SUBTREE_TAGS.has(tagName)) {
      if (!isSelfClosing) {
        dropDepth = 1;
        dropTag = tagName;
      }
      continue;
    }

    if (tagName === "pre") {
      if (!isClosing) {
        flushParagraph();
        flushList();
        inPre = true;
        preBuf = "";
      } else if (inPre) {
        const codeTxt = preBuf.trim();
        if (codeTxt && blocks.length < MAX_BLOCKS) {
          blocks.push({ kind: "code", text: truncateCodePoints(codeTxt, 8192) });
        }
        inPre = false;
        preBuf = "";
      }
      continue;
    }

    if (inPre) continue;

    if (tagName === "h1" || tagName === "h2" || tagName === "h3" || tagName === "h4") {
      if (!isClosing) {
        flushParagraph();
        flushList();
        inHeading = tagName === "h1" || tagName === "h2" ? 2 : tagName === "h3" ? 3 : 4;
        headingBuf = "";
      } else if (inHeading !== null) {
        const txt = collapseSpaces(headingBuf).trim();
        if (txt && blocks.length < MAX_BLOCKS) {
          blocks.push({ kind: "heading", level: inHeading, text: truncateCodePoints(txt, 240) });
        }
        inHeading = null;
        headingBuf = "";
      }
      continue;
    }

    if (tagName === "blockquote") {
      if (!isClosing) {
        flushParagraph();
        flushList();
        inQuote = true;
        quoteBuf = "";
      } else if (inQuote) {
        const txt = collapseSpaces(quoteBuf).trim();
        if (txt && blocks.length < MAX_BLOCKS) {
          blocks.push({ kind: "quote", text: truncateCodePoints(txt, 2000) });
        }
        inQuote = false;
        quoteBuf = "";
      }
      continue;
    }

    if (tagName === "ul" || tagName === "ol") {
      flushParagraph();
      if (isClosing) {
        flushList();
      }
      continue;
    }

    if (tagName === "li") {
      if (!isClosing) {
        flushParagraph();
        if (inListItem) {
          const prev = collapseSpaces(currentListBuf).trim();
          if (prev) currentListItems.push(truncateCodePoints(prev, 800));
        }
        inListItem = true;
        currentListBuf = "";
      } else if (inListItem) {
        const txt = collapseSpaces(currentListBuf).trim();
        if (txt) currentListItems.push(truncateCodePoints(txt, 800));
        inListItem = false;
        currentListBuf = "";
      }
      continue;
    }

    if (tagName === "p" || tagName === "div" || tagName === "section" || tagName === "article") {
      flushParagraph();
      continue;
    }

    if (tagName === "a") {
      if (!isClosing) {
        const attrs = parseHtmlAttributes(attrStr);
        const safeHref = sanitizePublicLinkUrl(attrs.href, baseUrl);
        if (safeHref) {
          flushLink();
          activeLinkHref = safeHref;
          activeLinkBuf = "";
        }
      } else {
        flushLink();
      }
      continue;
    }

    if (tagName === "strong" || tagName === "b") {
      if (!isClosing) strongDepth++;
      else strongDepth = Math.max(0, strongDepth - 1);
      continue;
    }
    if (tagName === "em" || tagName === "i") {
      if (!isClosing) emDepth++;
      else emDepth = Math.max(0, emDepth - 1);
      continue;
    }
    if (tagName === "code") {
      if (!isClosing) inlineCodeDepth++;
      else inlineCodeDepth = Math.max(0, inlineCodeDepth - 1);
      continue;
    }
  }

  flushParagraph();
  flushList();
  if (inQuote && quoteBuf.trim() && blocks.length < MAX_BLOCKS) {
    blocks.push({
      kind: "quote",
      text: truncateCodePoints(collapseSpaces(quoteBuf).trim(), 2000),
    });
  }
  if (inHeading !== null && headingBuf.trim() && blocks.length < MAX_BLOCKS) {
    blocks.push({
      kind: "heading",
      level: inHeading,
      text: truncateCodePoints(collapseSpaces(headingBuf).trim(), 240),
    });
  }
  if (inPre && preBuf.trim() && blocks.length < MAX_BLOCKS) {
    blocks.push({ kind: "code", text: truncateCodePoints(preBuf.trim(), 8192) });
  }

  // Derive plainText & summary strictly from the sanitized blocks using code-point-safe bounds
  const plainParts: string[] = [];
  for (const b of blocks) {
    if (b.kind === "paragraph") {
      plainParts.push(b.spans.map((s) => s.text).join(""));
    } else if (b.kind === "heading" || b.kind === "quote" || b.kind === "code") {
      plainParts.push(b.text);
    } else if (b.kind === "list") {
      plainParts.push(b.items.join(" · "));
    }
  }
  const plainText = truncateCodePoints(plainParts.join("\n\n").trim(), MAX_PLAIN_TEXT_CODE_POINTS);
  const singleLine = collapseSpaces(plainText).trim();
  const summary =
    codePointLength(singleLine) > MAX_SUMMARY_CODE_POINTS
      ? `${truncateCodePoints(singleLine, MAX_SUMMARY_CODE_POINTS - 3)}...`
      : singleLine;

  return { plainText, summary, blocks };
}
