# Takos RSS

Self-hosted, pure-edge RSS 2.0 and Atom 1.0 feed reader with SQLite FTS5 search, XSS-safe AST article rendering, SSRF-hardened feed fetching, opt-in background sync (`$0` idle cost by default), and a Streamable-HTTP MCP server (`2025-11-25`) with AI digest tooling.

## Features

- **RSS 2.0 & Atom 1.0 parser**: Pure Web-Standard XML scanner rejecting `<!ENTITY` declarations (XXE / Billion Laughs protection) with a strict `<= 2 MiB` XML size cap.
- **$0 idle cost by default**: Manual **Refresh now** button works immediately with zero cron triggers provisioned. Periodic sync is opt-in via `enable_background_sync = false` (OpenTofu variable) and a runtime Settings UI toggle.
- **SSRF-hardened feed fetcher**: Rejects private, loopback, link-local, RFC 1918, CGNAT, ULA, metadata, and IPv4-mapped IPv6 targets, re-validates every redirect hop manually (`max 3`), and enforces a `<= 2 MiB` byte cap and `8s` timeout.
- **Zero-XSS reader UI**: Untrusted feed HTML is sanitized into a typed safe-block AST and rendered exclusively through DOM `createElement` + `textContent` under a strict CSP (`script-src 'self'`, `img-src 'self' data:`).
- **SQLite FTS5 search & organization**: Filter by feed, All, Unread, Starred, or full-text search across titles, summaries, authors, and article bodies (requires SQLite FTS5 support on the target Edge SQLite / Cloudflare D1 host).
- **Streamable-HTTP MCP (`2025-11-25`)**: Stateless JSON-RPC 2.0 endpoint at `/mcp` protected by Takosumi Interface OAuth (`taksrv_*` + RFC 9728 metadata) or write-only `MCP_AUTH_TOKEN`.

## MCP Tools (`/mcp`)

| Tool | Description |
| --- | --- |
| `list_feeds` | List subscribed feeds with unread counts and sync status. |
| `add_feed` | Subscribe to an RSS 2.0 or Atom 1.0 feed URL (SSRF-validated). |
| `remove_feed` | Unsubscribe and delete stored entries by feed ID or URL. |
| `refresh_feeds` | Manually refresh one feed or all subscribed feeds. |
| `list_entries` | List or FTS5-search entries with feed, folder, unread, and starred filters. |
| `mark_read` | Mark one entry, multiple entries, a feed, or all items read/unread. |
| `get_digest` | Return a structured AI-ready digest of recent unread entries grouped by feed. |

## Deploy (OpenTofu / Takoform Edge v1)

```sh
cd deploy/takoform-edge-v1
tofu init -lockfile=readonly
tofu apply
```

To enable periodic background refresh, set `-var="enable_background_sync=true"` (default `false` provisions zero cron triggers).

Outputs: `launch_url`, `app_url`, `mcp_url`, `worker_name`, `edge_resource_ids`.

## Local Development & Release Pinning

```sh
env -u NODE_ENV bun install
env -u NODE_ENV bun run build
env -u NODE_ENV bun run check
```

Artifact pinning uses the 3-commit immutable `raw.githubusercontent.com` flow:

1. Commit rebuilt payloads under `deploy/takoform-edge-v1/artifacts/` (`SHA1`).
2. Run `env -u NODE_ENV bun scripts/pin-manifests.ts --write-manifests takos-inc/takos-rss <SHA1>` and commit the generated manifests (`SHA2`).
3. Run `env -u NODE_ENV bun scripts/pin-manifests.ts --pin-variables takos-inc/takos-rss <SHA2>` and commit `deploy/takoform-edge-v1/variables.tf`.

## License

MIT — see [LICENSE](LICENSE).
