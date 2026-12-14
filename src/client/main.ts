/**
 * Takos RSS — 3-pane responsive reader client.
 * Renders untrusted feed content exclusively from sanitized SafeBlock[] AST nodes
 * via document.createElement + textContent (zero innerHTML anywhere).
 */

type SafeSpan =
  | { kind: "text"; text: string }
  | { kind: "strong"; text: string }
  | { kind: "em"; text: string }
  | { kind: "code"; text: string }
  | { kind: "link"; text: string; href: string };

type SafeBlock =
  | { kind: "heading"; level: 2 | 3 | 4; text: string }
  | { kind: "paragraph"; spans: SafeSpan[] }
  | { kind: "quote"; text: string }
  | { kind: "code"; text: string }
  | { kind: "list"; items: string[] }
  | { kind: "hr" };

interface FeedRecord {
  id: string;
  url: string;
  site_url: string;
  title: string;
  folder: string;
  last_fetched_at: string | null;
  last_error: string | null;
  unread_count: number;
  total_count: number;
}

interface EntrySummary {
  id: string;
  feed_id: string;
  feed_title: string;
  url: string;
  title: string;
  author: string;
  summary: string;
  published_at: string;
  is_read: boolean;
  is_starred: boolean;
}

interface EntryDetail extends EntrySummary {
  content_text: string;
  content_blocks: SafeBlock[];
}

interface ReaderSettings {
  background_sync_enabled: boolean;
  cron_provisioned: boolean;
  effective_background_sync: boolean;
}

interface AuthStatus {
  authenticated: boolean;
  authMode: "oidc" | "token" | "open" | "locked";
  loginUrl: string | null;
}

interface RefreshResult {
  attempted: number;
  succeeded: number;
  unchanged: number;
  failed: number;
  added_total: number;
  updated_total: number;
  results: { feed_id: string; title: string; ok: boolean; error?: string }[];
}

const ENTRIES_PAGE_SIZE = 50;
let loadSeq = 0;
let loadController: AbortController | null = null;
let searchTimer: number | undefined;

const state = {
  auth: null as AuthStatus | null,
  feeds: [] as FeedRecord[],
  feedsTotal: 0,
  entries: [] as EntrySummary[],
  entriesTotal: 0,
  loadingMore: false,
  unreadTotal: 0,
  starredTotal: 0,
  selectedFeedId: "" as string,
  filterMode: "all" as "all" | "unread" | "starred",
  searchQuery: "",
  selectedEntry: null as EntryDetail | null,
  settings: {
    background_sync_enabled: false,
    cron_provisioned: false,
    effective_background_sync: false,
  } as ReaderSettings,
  showAddFeed: false,
  showSettings: false,
  refreshing: false,
  statusMsg: "",
  errorMsg: "",
  theme: (localStorage.getItem("takos-rss-theme") === "dark" ? "dark" : "light") as "light" | "dark",
};

function applyTheme(): void {
  document.documentElement.setAttribute("data-theme", state.theme);
  localStorage.setItem("takos-rss-theme", state.theme);
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string>,
  ...children: (Node | string | null | undefined)[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function isSafeHttpUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
  });
  if (res.status === 401) {
    state.auth = { authenticated: false, authMode: state.auth?.authMode ?? "locked", loginUrl: null };
    render();
    throw new Error("Unauthorized");
  }
  const data = (await res.json()) as T & { error?: string };
  if (!res.ok) throw new Error(data.error ?? `Request failed (${res.status})`);
  return data;
}

function buildEntryParams(offset: number): URLSearchParams {
  const params = new URLSearchParams({
    limit: String(ENTRIES_PAGE_SIZE),
    offset: String(offset),
  });
  if (state.selectedFeedId) params.set("feed_id", state.selectedFeedId);
  if (state.filterMode === "unread") params.set("unread", "1");
  if (state.filterMode === "starred") params.set("starred", "1");
  if (state.searchQuery.trim()) params.set("q", state.searchQuery.trim());
  return params;
}

async function loadAll(): Promise<void> {
  loadController?.abort();
  const ctrl = new AbortController();
  loadController = ctrl;
  const seq = ++loadSeq;
  const params = buildEntryParams(0);

  try {
    const [feedsRes, entriesRes] = await Promise.all([
      api<{ feeds: FeedRecord[]; total: number; settings: ReaderSettings }>("/api/feeds", {
        signal: ctrl.signal,
      }),
      api<{
        entries: EntrySummary[];
        total: number;
        unread_total: number;
        starred_total: number;
      }>(`/api/entries?${params.toString()}`, { signal: ctrl.signal }),
    ]);
    if (seq !== loadSeq) return;
    state.feeds = feedsRes.feeds;
    state.feedsTotal = feedsRes.total;
    state.settings = feedsRes.settings;
    state.entries = entriesRes.entries;
    state.entriesTotal = entriesRes.total;
    state.unreadTotal = entriesRes.unread_total;
    state.starredTotal = entriesRes.starred_total;
    render();
  } catch (err) {
    if (ctrl.signal.aborted || seq !== loadSeq) return;
    state.errorMsg = err instanceof Error ? err.message : "Failed to load feeds";
    render();
  }
}

async function loadMoreEntries(): Promise<void> {
  if (state.loadingMore || state.entries.length >= state.entriesTotal) return;
  const seq = loadSeq;
  state.loadingMore = true;
  render();
  try {
    const params = buildEntryParams(state.entries.length);
    const res = await api<{
      entries: EntrySummary[];
      total: number;
      unread_total: number;
      starred_total: number;
    }>(
      `/api/entries?${params.toString()}`,
      loadController ? { signal: loadController.signal } : undefined,
    );
    if (seq !== loadSeq) return;
    const seen = new Set(state.entries.map((e) => e.id));
    for (const item of res.entries) {
      if (!seen.has(item.id)) state.entries.push(item);
    }
    state.entriesTotal = res.total;
    state.unreadTotal = res.unread_total;
    state.starredTotal = res.starred_total;
  } finally {
    if (seq === loadSeq) {
      state.loadingMore = false;
      render();
    }
  }
}

async function openEntry(entryId: string): Promise<void> {
  const { entry } = await api<{ entry: EntryDetail }>(`/api/entries/${encodeURIComponent(entryId)}`);
  state.selectedEntry = entry;
  if (!entry.is_read) {
    await api("/api/entries/mark-read", {
      method: "POST",
      body: JSON.stringify({ entry_id: entry.id, read: true }),
    });
    entry.is_read = true;
    await loadAll();
  } else {
    render();
  }
}

function renderSafeBlocks(blocks: readonly SafeBlock[], fallbackText: string): HTMLElement {
  const body = el("div", { class: "article-body" });
  if (blocks.length === 0) {
    if (fallbackText.trim()) {
      body.append(el("p", undefined, fallbackText));
    } else {
      body.append(el("p", { class: "status-line" }, "No article content provided in feed."));
    }
    return body;
  }

  for (const block of blocks) {
    if (block.kind === "heading") {
      const tag = block.level === 2 ? "h2" : block.level === 3 ? "h3" : "h4";
      body.append(el(tag, undefined, block.text));
    } else if (block.kind === "quote") {
      body.append(el("blockquote", undefined, block.text));
    } else if (block.kind === "code") {
      body.append(el("pre", undefined, el("code", undefined, block.text)));
    } else if (block.kind === "hr") {
      body.append(el("hr"));
    } else if (block.kind === "list") {
      const ul = el("ul");
      for (const item of block.items) ul.append(el("li", undefined, item));
      body.append(ul);
    } else if (block.kind === "paragraph") {
      const p = el("p");
      for (const span of block.spans) {
        if (span.kind === "text") {
          p.append(document.createTextNode(span.text));
        } else if (span.kind === "strong") {
          p.append(el("strong", undefined, span.text));
        } else if (span.kind === "em") {
          p.append(el("em", undefined, span.text));
        } else if (span.kind === "code") {
          p.append(el("code", undefined, span.text));
        } else if (span.kind === "link" && isSafeHttpUrl(span.href)) {
          p.append(
            el(
              "a",
              { href: span.href, target: "_blank", rel: "noopener noreferrer" },
              span.text,
            ),
          );
        } else {
          p.append(document.createTextNode(span.text));
        }
      }
      body.append(p);
    }
  }
  return body;
}

function renderAuthGate(root: HTMLElement): void {
  const auth = state.auth!;
  const box = el("div", { class: "auth-gate" });
  box.append(
    el("div", { class: "brand-id" }, el("img", { src: "/icon.svg", alt: "Takos RSS" }), "Takos RSS"),
  );
  if (auth.authMode === "oidc" && auth.loginUrl) {
    box.append(
      el("p", { class: "status-line" }, "Sign in with your Takosumi workspace account to open your feeds."),
      el("a", { class: "btn btn-primary", href: auth.loginUrl }, "Sign in"),
    );
  } else if (auth.authMode === "token") {
    const tokenIn = el("input", { class: "input", type: "password", placeholder: "Access token" });
    const errEl = el("div", { class: "text-danger" });
    const form = el(
      "form",
      { class: "modal-body" },
      tokenIn,
      errEl,
      el("button", { class: "btn btn-primary", type: "submit" }, "Unlock"),
    );
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/auth/token-login", {
          method: "POST",
          body: JSON.stringify({ token: tokenIn.value }),
        });
        await bootstrap();
      } catch (err) {
        errEl.textContent = err instanceof Error ? err.message : "Sign-in failed";
      }
    });
    box.append(el("p", { class: "status-line" }, "Enter your workspace access token to continue."), form);
  } else {
    box.append(
      el(
        "p",
        { class: "status-line" },
        "Access is locked. Configure OIDC, APP_ACCESS_TOKEN, or ALLOW_UNAUTHENTICATED_ACCESS=1.",
      ),
    );
  }
  root.replaceChildren(box);
}

function renderSettingsModal(): HTMLElement {
  const closeBtn = el("button", { class: "btn btn-sm", type: "button" }, "Close");
  closeBtn.addEventListener("click", () => {
    state.showSettings = false;
    render();
  });

  const syncCb = el("input", { type: "checkbox" });
  syncCb.checked = state.settings.background_sync_enabled;
  syncCb.disabled = !state.settings.cron_provisioned;
  syncCb.addEventListener("change", async () => {
    const res = await api<{ settings: ReaderSettings }>("/api/settings", {
      method: "PATCH",
      body: JSON.stringify({ background_sync_enabled: syncCb.checked }),
    });
    state.settings = res.settings;
    render();
  });

  const effectiveStatus = state.settings.effective_background_sync
    ? "Active — scheduled cron trigger running"
    : state.settings.cron_provisioned
      ? "Paused — cron trigger provisioned but toggled off"
      : "Not provisioned ($0 idle cost — manual 'Refresh now' only)";

  const cronCopy = state.settings.cron_provisioned
    ? "Cron trigger is provisioned via OpenTofu (enable_background_sync = true). Use the toggle above to pause or resume automatic refreshes."
    : "Cron trigger is disabled by default (enable_background_sync = false). Zero scheduled triggers run and idle cost is $0. Set enable_background_sync = true in OpenTofu or Capsule settings to provision automatic background sync.";

  const modal = el(
    "div",
    { class: "modal" },
    el("div", { class: "modal-header" }, "Reader Settings", closeBtn),
    el(
      "div",
      { class: "modal-body" },
      el("div", { class: "status-line" }, `Status: ${effectiveStatus}`),
      el(
        "label",
        { class: "checkbox-row" },
        syncCb,
        state.settings.cron_provisioned
          ? "Enable automatic background sync"
          : "Automatic background sync (requires OpenTofu enable_background_sync = true)",
      ),
      el("p", { class: "status-line" }, cronCopy),
    ),
  );
  const backdrop = el("div", { class: "modal-backdrop" }, modal);
  backdrop.addEventListener("click", (e) => {
    if (e.target === backdrop) {
      state.showSettings = false;
      render();
    }
  });
  return backdrop;
}

function render(): void {
  const root = document.getElementById("app");
  if (!root) return;
  if (!state.auth) {
    root.replaceChildren(el("div", { class: "empty-state" }, "Loading..."));
    return;
  }
  if (!state.auth.authenticated) {
    renderAuthGate(root);
    return;
  }

  const shell = el("div", { class: "shell" });

  // Pane 1: Feeds & Views
  const feedsPane = el("aside", { class: "feeds-pane" });
  const themeBtn = el(
    "button",
    { class: "btn btn-sm", type: "button" },
    state.theme === "dark" ? "Light" : "Dark",
  );
  themeBtn.addEventListener("click", () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    applyTheme();
    render();
  });
  feedsPane.append(
    el(
      "div",
      { class: "brand-bar" },
      el("div", { class: "brand-id" }, el("img", { src: "/icon.svg", alt: "Takos RSS" }), "Takos RSS"),
      themeBtn,
    ),
  );

  const refreshBtn = el(
    "button",
    { class: "btn btn-primary btn-sm", type: "button" },
    state.refreshing ? "Refreshing..." : "Refresh now",
  );
  refreshBtn.disabled = state.refreshing;
  refreshBtn.addEventListener("click", async () => {
    state.refreshing = true;
    state.errorMsg = "";
    state.statusMsg = "";
    render();
    try {
      const res = await api<RefreshResult>("/api/feeds/refresh", {
        method: "POST",
        body: JSON.stringify(state.selectedFeedId ? { feed_id: state.selectedFeedId } : {}),
      });
      state.statusMsg = `Refreshed ${res.succeeded}/${res.attempted} feed(s), +${res.added_total} new.`;
      if (res.failed > 0) {
        const failedSummary = res.results
          .filter((r) => !r.ok)
          .slice(0, 3)
          .map((r) => `${r.title}: ${r.error ?? "error"}`)
          .join("; ");
        state.errorMsg = `${res.failed} feed(s) failed — ${failedSummary}`;
      }
    } catch (err) {
      state.errorMsg = err instanceof Error ? err.message : "Refresh failed";
    } finally {
      state.refreshing = false;
      await loadAll();
    }
  });

  const addBtn = el("button", { class: "btn btn-sm", type: "button" }, "+ Add feed");
  addBtn.addEventListener("click", () => {
    state.showAddFeed = !state.showAddFeed;
    state.errorMsg = "";
    render();
  });

  const toolbar = el("div", { class: "pane-toolbar" }, el("div", { class: "row-gap" }, refreshBtn, addBtn));
  if (state.showAddFeed) {
    const urlIn = el("input", {
      class: "input",
      type: "url",
      placeholder: "https://example.org/feed.xml",
      required: "true",
    });
    const folderIn = el("input", { class: "input", placeholder: "Folder (optional)", maxlength: "80" });
    const subBtn = el("button", { class: "btn btn-primary btn-sm", type: "submit" }, "Subscribe");
    const addForm = el("form", { class: "row-gap" }, urlIn, folderIn, subBtn);
    addForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      state.errorMsg = "";
      try {
        await api("/api/feeds", {
          method: "POST",
          body: JSON.stringify({ url: urlIn.value.trim(), folder: folderIn.value.trim() }),
        });
        state.showAddFeed = false;
        state.statusMsg = "Feed subscribed.";
        await loadAll();
      } catch (err) {
        state.errorMsg = err instanceof Error ? err.message : "Failed to subscribe";
        render();
      }
    });
    toolbar.append(addForm);
  }
  if (state.statusMsg) toolbar.append(el("p", { class: "status-line" }, state.statusMsg));
  if (state.errorMsg) toolbar.append(el("div", { class: "text-danger" }, state.errorMsg));
  feedsPane.append(toolbar);

  const feedsScroll = el("div", { class: "feeds-scroll" });
  const viewsList = el("div", { class: "nav-list" });
  for (const [mode, label, count] of [
    ["all", "All articles", null],
    ["unread", "Unread", state.unreadTotal],
    ["starred", "Starred", state.starredTotal],
  ] as const) {
    const active = !state.selectedFeedId && state.filterMode === mode;
    const btn = el(
      "button",
      { class: `nav-item${active ? " active" : ""}`, type: "button" },
      el("span", { class: "truncate" }, label),
      count !== null ? el("span", { class: "count-badge" }, String(count)) : null,
    );
    btn.addEventListener("click", async () => {
      state.selectedFeedId = "";
      state.filterMode = mode;
      await loadAll();
    });
    viewsList.append(btn);
  }
  feedsScroll.append(el("div", undefined, el("div", { class: "section-label" }, "Reading"), viewsList));

  const subList = el("div", { class: "nav-list" });
  for (const feed of state.feeds) {
    const btn = el(
      "button",
      {
        class: `nav-item${state.selectedFeedId === feed.id ? " active" : ""}`,
        type: "button",
        ...(feed.last_error ? { title: `Last error: ${feed.last_error}` } : {}),
      },
      el("span", { class: "truncate" }, feed.last_error ? `! ${feed.title}` : feed.title),
      feed.unread_count > 0 ? el("span", { class: "count-badge" }, String(feed.unread_count)) : null,
    );
    btn.addEventListener("click", async () => {
      state.selectedFeedId = feed.id;
      await loadAll();
    });
    const rmBtn = el("button", { class: "btn btn-sm", type: "button", title: "Unsubscribe" }, "×");
    rmBtn.addEventListener("click", async () => {
      await api(`/api/feeds/${encodeURIComponent(feed.id)}`, { method: "DELETE" });
      if (state.selectedFeedId === feed.id) state.selectedFeedId = "";
      if (state.selectedEntry?.feed_id === feed.id) state.selectedEntry = null;
      await loadAll();
    });
    subList.append(el("div", { class: "feed-row" }, btn, rmBtn));
  }
  feedsScroll.append(
    el("div", undefined, el("div", { class: "section-label" }, `Subscriptions (${state.feedsTotal})`), subList),
  );
  feedsPane.append(feedsScroll);

  const settingsBtn = el("button", { class: "btn btn-sm", type: "button" }, "Settings");
  settingsBtn.addEventListener("click", () => {
    state.showSettings = true;
    render();
  });
  const footer = el("div", { class: "sidebar-footer" }, settingsBtn);
  if (state.auth.authMode === "oidc" || state.auth.authMode === "token") {
    const outBtn = el("button", { class: "btn btn-sm", type: "button" }, "Sign out");
    outBtn.addEventListener("click", async () => {
      await api("/api/auth/logout", { method: "POST" });
      await bootstrap();
    });
    footer.append(outBtn);
  }
  feedsPane.append(footer);

  // Pane 2: Entry list
  const entriesPane = el("section", { class: "entries-pane" });
  const searchIn = el("input", {
    class: "input",
    type: "search",
    placeholder: "Search articles (FTS5)...",
    value: state.searchQuery,
  });
  searchIn.addEventListener("input", () => {
    state.searchQuery = searchIn.value;
    clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => {
      void loadAll();
    }, 180);
  });

  const markAllBtn = el("button", { class: "btn btn-sm", type: "button" }, "Mark all read");
  markAllBtn.addEventListener("click", async () => {
    await api("/api/entries/mark-read", {
      method: "POST",
      body: JSON.stringify(
        state.selectedFeedId ? { feed_id: state.selectedFeedId, read: true } : { all: true, read: true },
      ),
    });
    await loadAll();
  });

  entriesPane.append(
    el(
      "div",
      { class: "pane-toolbar" },
      searchIn,
      el(
        "div",
        { class: "row-between" },
        el(
          "span",
          { class: "status-line" },
          state.entriesTotal > state.entries.length
            ? `${state.entries.length} of ${state.entriesTotal} item(s)`
            : `${state.entriesTotal} item(s)`,
        ),
        markAllBtn,
      ),
    ),
  );

  const entriesScroll = el("div", { class: "entries-scroll" });
  if (state.entries.length === 0) {
    entriesScroll.append(
      el("div", { class: "empty-state" }, "No articles found. Subscribe to an RSS or Atom feed to begin."),
    );
  } else {
    for (const entry of state.entries) {
      const btn = el(
        "button",
        {
          class: `entry-item${entry.is_read ? " read" : ""}${state.selectedEntry?.id === entry.id ? " active" : ""}`,
          type: "button",
        },
        el(
          "div",
          { class: "entry-title-row" },
          !entry.is_read ? el("span", { class: "unread-dot" }) : null,
          el("span", { class: "entry-title" }, entry.title),
        ),
        entry.summary ? el("div", { class: "entry-summary" }, entry.summary) : null,
        el(
          "div",
          { class: "entry-meta" },
          el("span", { class: "truncate" }, entry.feed_title),
          el("span", undefined, `${entry.is_starred ? "★ " : ""}${entry.published_at.slice(0, 10)}`),
        ),
      );
      btn.addEventListener("click", () => {
        void openEntry(entry.id);
      });
      entriesScroll.append(btn);
    }

    if (state.entries.length < state.entriesTotal) {
      const moreBtn = el(
        "button",
        { class: "btn btn-sm", type: "button" },
        state.loadingMore
          ? "Loading..."
          : `Load more (${state.entries.length} of ${state.entriesTotal})`,
      );
      moreBtn.disabled = state.loadingMore;
      moreBtn.addEventListener("click", () => {
        void loadMoreEntries();
      });
      entriesScroll.append(el("div", { class: "empty-state" }, moreBtn));
    }
  }
  entriesPane.append(entriesScroll);

  // Pane 3: Reader
  const readerPane = el("main", { class: "reader-pane" });
  if (!state.selectedEntry) {
    readerPane.append(el("div", { class: "empty-state" }, "Select an article to read."));
  } else {
    const entry = state.selectedEntry;
    const toggleReadBtn = el(
      "button",
      { class: "btn btn-sm", type: "button" },
      entry.is_read ? "Mark unread" : "Mark read",
    );
    toggleReadBtn.addEventListener("click", async () => {
      const next = !entry.is_read;
      await api("/api/entries/mark-read", {
        method: "POST",
        body: JSON.stringify({ entry_id: entry.id, read: next }),
      });
      entry.is_read = next;
      await loadAll();
    });

    const starBtn = el(
      "button",
      { class: `btn btn-sm${entry.is_starred ? " btn-active" : ""}`, type: "button" },
      entry.is_starred ? "★ Starred" : "☆ Star",
    );
    starBtn.addEventListener("click", async () => {
      const res = await api<{ entry: EntryDetail }>(`/api/entries/${encodeURIComponent(entry.id)}/star`, {
        method: "POST",
        body: JSON.stringify({ starred: !entry.is_starred }),
      });
      state.selectedEntry = res.entry;
      await loadAll();
    });

    const actions = el("div", { class: "row-gap" }, toggleReadBtn, starBtn);
    if (entry.url && isSafeHttpUrl(entry.url)) {
      actions.append(
        el(
          "a",
          { class: "btn btn-sm", href: entry.url, target: "_blank", rel: "noopener noreferrer" },
          "Open original",
        ),
      );
    }

    readerPane.append(
      el("header", { class: "reader-header" }, el("span", { class: "status-line" }, entry.feed_title), actions),
    );

    const bylineParts = [entry.feed_title];
    if (entry.author) bylineParts.push(entry.author);
    bylineParts.push(`${entry.published_at.replace("T", " ").slice(0, 16)} UTC`);

    const article = el(
      "article",
      { class: "reader-article" },
      el("h1", { class: "article-title" }, entry.title),
      el("div", { class: "article-byline" }, bylineParts.join(" · ")),
      renderSafeBlocks(entry.content_blocks, entry.content_text),
    );
    readerPane.append(el("div", { class: "reader-scroll" }, article));
  }

  shell.append(feedsPane, entriesPane, readerPane);
  root.replaceChildren(shell);
  if (state.showSettings) root.append(renderSettingsModal());
}

async function bootstrap(): Promise<void> {
  applyTheme();
  const res = await fetch("/api/auth/status");
  state.auth = (await res.json()) as AuthStatus;
  if (state.auth.authenticated) {
    await loadAll();
  } else {
    render();
  }
}

void bootstrap();
