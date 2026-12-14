import type { AnySqliteBinding } from "@takos-inc/edge-kit/sqlite";

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface AssetsFetcher {
  fetch(request: Request | string): Promise<Response>;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
}

export interface ScheduledControllerLike {
  scheduledTime?: number;
  cron?: string;
}

export interface RssEnv {
  DB: AnySqliteBinding;
  ASSETS?: AssetsFetcher;
  ENABLE_BACKGROUND_SYNC?: string;
  APP_URL?: string;
  APP_WORKSPACE_ID?: string;
  APP_CAPSULE_ID?: string;
  OIDC_ISSUER_URL?: string;
  OIDC_CLIENT_ID?: string;
  OIDC_CLIENT_SECRET?: string;
  OIDC_REDIRECT_URI?: string;
  OIDC_OWNER_SUB?: string;
  APP_SESSION_SECRET?: string;
  APP_ACCESS_TOKEN?: string;
  MCP_AUTH_TOKEN?: string;
  ALLOW_UNAUTHENTICATED_ACCESS?: string;
  MCP_ALLOW_UNAUTHENTICATED?: string;
  /** Test-only hooks for OIDC and outbound feed fetches. */
  __OIDC_FETCH__?: FetchLike;
  __FEED_FETCH__?: FetchLike;
}
