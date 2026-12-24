variable "project_name" {
  description = "Unique resource-name prefix (or Takosumi Capsule name) for this Takos RSS installation."
  type        = string
  default     = "takos-rss"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,50}[a-z0-9])?$", var.project_name))
    error_message = "project_name must be 1-52 lowercase letters, numbers, or hyphens, starting and ending with an alphanumeric character."
  }
}

variable "enable_background_sync" {
  description = "Opt-in periodic background feed sync. Defaults to false ($0 idle cost; zero cron trigger provisioned unless enabled)."
  type        = bool
  default     = false
  nullable    = false
}

variable "background_sync_cron" {
  description = "Five-field UTC cron expression used when enable_background_sync = true."
  type        = string
  default     = "*/30 * * * *"
  nullable    = false

  validation {
    condition = (
      var.background_sync_cron == trimspace(var.background_sync_cron) &&
      length(split(" ", var.background_sync_cron)) == 5 &&
      can(regex("^(\\*(/[1-9][0-9]*)?|(([0-9]|[1-5][0-9])(-([0-9]|[1-5][0-9]))?(/[1-9][0-9]*)?)(,(([0-9]|[1-5][0-9])(-([0-9]|[1-5][0-9]))?(/[1-9][0-9]*)?))*)$", split(" ", var.background_sync_cron)[0])) &&
      can(regex("^(\\*(/[1-9][0-9]*)?|(([0-9]|1[0-9]|2[0-3])(-([0-9]|1[0-9]|2[0-3]))?(/[1-9][0-9]*)?)(,(([0-9]|1[0-9]|2[0-3])(-([0-9]|1[0-9]|2[0-3]))?(/[1-9][0-9]*)?))*)$", split(" ", var.background_sync_cron)[1])) &&
      can(regex("^(\\*(/[1-9][0-9]*)?|(([1-9]|[12][0-9]|3[01])(-([1-9]|[12][0-9]|3[01]))?(/[1-9][0-9]*)?)(,(([1-9]|[12][0-9]|3[01])(-([1-9]|[12][0-9]|3[01]))?(/[1-9][0-9]*)?))*)$", split(" ", var.background_sync_cron)[2])) &&
      can(regex("^(\\*(/[1-9][0-9]*)?|(([1-9]|1[0-2])(-([1-9]|1[0-2]))?(/[1-9][0-9]*)?)(,(([1-9]|1[0-2])(-([1-9]|1[0-2]))?(/[1-9][0-9]*)?))*)$", split(" ", var.background_sync_cron)[3])) &&
      can(regex("^(\\*(/[1-9][0-9]*)?|([0-7](-[0-7])?(/[1-9][0-9]*)?)(,([0-7](-[0-7])?(/[1-9][0-9]*)?))*)$", split(" ", var.background_sync_cron)[4]))
    )
    error_message = "background_sync_cron must be a valid single-space five-field UTC cron expression (minute 0-59, hour 0-23, day 1-31, month 1-12, weekday 0-7)."
  }
}

variable "app_url" {
  description = "Optional explicit canonical HTTPS origin (no trailing slash). Leave empty to derive URLs from the assigned Worker URL."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.app_url == "" || can(regex("^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", var.app_url))
    error_message = "app_url must be empty or a lowercase https origin with no port, path, query, fragment, or trailing slash."
  }
}

# ---------------------------------------------------------------------------
# Immutable Worker/2.0.0 and SQLiteMigration/2.0.0 artifact manifests
# ---------------------------------------------------------------------------

variable "worker_manifest_url" {
  description = "Public HTTPS URL of the Worker/2.0.0 code JSON manifest for Takos RSS."
  type        = string
  default     = "https://raw.githubusercontent.com/takos-inc/takos-rss/79e7288a730ca6daec10ee84b926807f3f7f0a81/deploy/takoform-edge-v1/artifacts/worker-manifest.json"
  nullable    = false

  validation {
    condition = (
      length(var.worker_manifest_url) <= 8192 &&
      can(regex("^https://[A-Za-z0-9][A-Za-z0-9.-]*\\.[A-Za-z0-9-]+(/[^?#[:space:]]*)?$", var.worker_manifest_url)) &&
      !can(regex("^https://[0-9]+(\\.[0-9]+){3}(/|$)", var.worker_manifest_url)) &&
      !can(regex("^https://[^/:?#]+\\.(localhost|local|internal|lan|home\\.arpa|test|invalid|example)(/|$)", lower(var.worker_manifest_url)))
    )
    error_message = "worker_manifest_url must be a public-DNS https URL with no port, credentials, query, or fragment."
  }
}

variable "worker_manifest_sha256" {
  description = "Lowercase 64-hex SHA-256 digest of worker-manifest.json."
  type        = string
  default     = "12b6a37417d60579567cd7e07496f332dfb4335f5f73d5e94a4a8b1dbe1516ce"
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.worker_manifest_sha256))
    error_message = "worker_manifest_sha256 must be a 64-character lowercase hexadecimal SHA-256 digest."
  }
}

variable "assets_manifest_url" {
  description = "Public HTTPS URL of the Worker/2.0.0 static assets JSON manifest for Takos RSS UI assets."
  type        = string
  default     = "https://raw.githubusercontent.com/takos-inc/takos-rss/79e7288a730ca6daec10ee84b926807f3f7f0a81/deploy/takoform-edge-v1/artifacts/assets-manifest.json"
  nullable    = false

  validation {
    condition = (
      length(var.assets_manifest_url) <= 8192 &&
      can(regex("^https://[A-Za-z0-9][A-Za-z0-9.-]*\\.[A-Za-z0-9-]+(/[^?#[:space:]]*)?$", var.assets_manifest_url)) &&
      !can(regex("^https://[0-9]+(\\.[0-9]+){3}(/|$)", var.assets_manifest_url)) &&
      !can(regex("^https://[^/:?#]+\\.(localhost|local|internal|lan|home\\.arpa|test|invalid|example)(/|$)", lower(var.assets_manifest_url)))
    )
    error_message = "assets_manifest_url must be a public-DNS https URL with no port, credentials, query, or fragment."
  }
}

variable "assets_manifest_sha256" {
  description = "Lowercase 64-hex SHA-256 digest of assets-manifest.json."
  type        = string
  default     = "97c6aee0f90eb64b99c58b89950daeed4efb2979c530aa272cf56541fe900652"
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.assets_manifest_sha256))
    error_message = "assets_manifest_sha256 must be a 64-character lowercase hexadecimal SHA-256 digest."
  }
}

variable "schema_manifest_url" {
  description = "Public HTTPS URL of the SQLiteMigration/2.0.0 JSON manifest for Takos RSS."
  type        = string
  default     = "https://raw.githubusercontent.com/takos-inc/takos-rss/79e7288a730ca6daec10ee84b926807f3f7f0a81/deploy/takoform-edge-v1/artifacts/schema-manifest.json"
  nullable    = false

  validation {
    condition = (
      length(var.schema_manifest_url) <= 8192 &&
      can(regex("^https://[A-Za-z0-9][A-Za-z0-9.-]*\\.[A-Za-z0-9-]+(/[^?#[:space:]]*)?$", var.schema_manifest_url)) &&
      !can(regex("^https://[0-9]+(\\.[0-9]+){3}(/|$)", var.schema_manifest_url)) &&
      !can(regex("^https://[^/:?#]+\\.(localhost|local|internal|lan|home\\.arpa|test|invalid|example)(/|$)", lower(var.schema_manifest_url)))
    )
    error_message = "schema_manifest_url must be a public-DNS https URL with no port, credentials, query, or fragment."
  }
}

variable "schema_manifest_sha256" {
  description = "Lowercase 64-hex SHA-256 digest of schema-manifest.json."
  type        = string
  default     = "e0ef77e65bb9a259bd11f2e86599d033e23e6bc64e50189cb2911300866d3c48"
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.schema_manifest_sha256))
    error_message = "schema_manifest_sha256 must be a 64-character lowercase hexadecimal SHA-256 digest."
  }
}

variable "takosumi_workspace_id" {
  description = "Optional Takosumi Workspace identifier."
  type        = string
  default     = ""
  nullable    = false
}

variable "app_capsule_id" {
  description = "Optional installed Takosumi Capsule ID."
  type        = string
  default     = ""
  nullable    = false
}

variable "takosumi_accounts_issuer_url" {
  description = "Optional bare HTTPS OIDC issuer origin for browser sign-in and MCP OAuth."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = trimspace(var.takosumi_accounts_issuer_url) == "" || can(regex("^https://[^/?#@[:space:]]+/?$", trimspace(var.takosumi_accounts_issuer_url)))
    error_message = "takosumi_accounts_issuer_url must be empty or a bare-origin https URL."
  }
}

variable "takosumi_accounts_client_id" {
  description = "Optional PKCE OIDC client ID."
  type        = string
  default     = ""
  nullable    = false
}

variable "takosumi_accounts_client_secret" {
  description = "Optional confidential OIDC client secret. Delivered write-only."
  type        = string
  default     = ""
  sensitive   = true
  nullable    = false
}

variable "takosumi_accounts_redirect_uri" {
  description = "Optional registered OIDC callback URI (<app_url>/api/auth/callback)."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = trimspace(var.takosumi_accounts_redirect_uri) == "" || can(regex("^https://[^/?#@[:space:]]+/api/auth/callback$", trimspace(var.takosumi_accounts_redirect_uri)))
    error_message = "takosumi_accounts_redirect_uri must be empty or an HTTPS /api/auth/callback URI."
  }
}

variable "takosumi_accounts_owner_sub" {
  description = "Optional pairwise owner subject restricting OIDC sign-in to a single owner account."
  type        = string
  default     = ""
  nullable    = false
}

variable "app_session_secret" {
  description = "Optional HMAC secret (>= 16 chars) sealing session cookies. Auto-generated via random_bytes when OIDC or app_access_token is enabled and this is empty."
  type        = string
  default     = ""
  sensitive   = true
  nullable    = false

  validation {
    condition     = trimspace(var.app_session_secret) == "" || length(trimspace(var.app_session_secret)) >= 16
    error_message = "app_session_secret must be empty or at least 16 characters."
  }
}

variable "app_access_token" {
  description = "Optional passphrase/bearer token gating the UI and /api/* when OIDC is not used. Delivered write-only."
  type        = string
  default     = ""
  sensitive   = true
  nullable    = false
}

variable "mcp_auth_token" {
  description = "Optional standalone bearer token protecting /mcp. Auto-generated via random_bytes when omitted unless mcp_allow_unauthenticated = true. Delivered write-only."
  type        = string
  default     = ""
  sensitive   = true
  nullable    = false
}

variable "allow_unauthenticated_access" {
  description = "Allow direct UI access for personal standalone deployments when neither OIDC nor app_access_token is configured. Automatically overridden when OIDC or app_access_token is set."
  type        = bool
  default     = true
  nullable    = false
}

variable "mcp_allow_unauthenticated" {
  description = "Serve /mcp without authentication (local/private testing only). Disabled by default."
  type        = bool
  default     = false
  nullable    = false
}

variable "private_inputs_version" {
  description = "Opaque rotation marker bound to edge_worker.private_inputs_wo_version. Bump whenever rotating any write-only secret."
  type        = string
  default     = "1"
  nullable    = false

  validation {
    condition     = trimspace(var.private_inputs_version) != "" && length(var.private_inputs_version) <= 128
    error_message = "private_inputs_version must be a non-empty string of at most 128 characters."
  }
}
