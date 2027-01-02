export type Tier = "free" | "paid" | "fleet" | "enterprise";
export type Edition = "hosted" | "selfhosted";

export interface EditionFeatures {
  billing: boolean;
  ai_rules: boolean;
  unlimited_devices: boolean;
}

export interface PlanLimits {
  device_limit: number;
  user_limit: number;
  turn_quota_bytes: number;
}

export const FREE_LIMITS: PlanLimits = {
  device_limit: 0, // 0 = unlimited
  user_limit: 0,   // 0 = unlimited
  turn_quota_bytes: 5 * 1024 * 1024 * 1024, // 5 GB/mo hosted relay cap
};

export const FLEET_LIMITS: PlanLimits = {
  device_limit: 0, // 0 = unlimited
  user_limit: 0,   // 0 = unlimited
  turn_quota_bytes: 500 * 1024 * 1024 * 1024, // 500 GB/mo hosted relay cap
};

declare global {
  interface Env {
    JWT_SECRET_PREVIOUS?: string;
    ALERT_WEBHOOK_SECRET?: string;
    EMAIL_FROM?: string;
    EMAIL_FROM_NAME?: string;
    EMAIL_REPLY_TO?: string;
    EMAIL_REPLY_TO_NAME?: string;
    TUNNEL_BASE_DOMAIN?: string;
    TUNNEL_BASE_DOMAINS?: string;
    TURN_KEY_ID?: string;
    TURN_API_TOKEN?: string;
    TURNSTILE_SECRET_KEY?: string;
    BYOC_ENCRYPTION_KEY?: string;
    WIREBEAM_EDITION?: string;
    MAX_GLOBAL_TURN_BYTES?: string;
    APP_VERSION?: string;
    CLOUD_PRO?: Fetcher;
  }
}

export type NatType = "open" | "cone" | "symmetric" | "unknown";

export interface WsEnvelope<T = unknown> {
  v: 1;
  type: string;
  id: string;
  ts: number;
  payload: T;
}

export interface NodeRecord {
  id: string;
  user_id: string;
  name: string;
  wg_public_key: string;
  ipv4_cidr: string;
  tags: string[];
  endpoints: string[];
  nat_type: NatType;
  online: boolean;
  last_seen: number;
  approved: boolean;
  is_exit_node: boolean;
  ephemeral: boolean;
  client_version: string | null;
  os: string | null;
  key_expires_at: number | null;
  key_expired: boolean;
  egress_ip: string | null;
  egress_ip_changed?: boolean;
  quarantined?: boolean;
}

export interface EgressRouteRecord {
  id: string;
  cidr: string;
  exit_node_id: string;
  label: string;
  src_tag: string;
  enabled: boolean;
  created_at: number;
}

export interface AccessRuleRecord {
  id: string;
  description: string;
  src_tag: string;
  dst_tag: string;
  protocol: "any" | "tcp" | "udp" | "icmp";
  port_range: string;
  action: "allow" | "deny";
  enabled: boolean;
  priority: number;
  created_at: number;
}

export type ConnectionEventRecord = {
  id: number;
  node_id: string;
  peer_id: string | null;
  event_type: string;
  detail_json: string;
  created_at: number;
};

export interface PeerSnapshot {
  id: string;
  name: string;
  wg_public_key: string;
  ipv4_cidr: string;
  tags: string[];
  endpoints: string[];
  nat_type: NatType;
  online: boolean;
  approved: boolean;
  is_exit_node: boolean;
  egress_ip?: string | null;
  quarantined?: boolean;
}

export interface PeerMapPayload {
  self_name?: string;
  self_ipv4: string;
  self_tags: string[];
  self_is_exit_node?: boolean;
  self_quarantined?: boolean;
  network_name?: string;
  dns_suffix: string;
  magic_dns_enabled: boolean;
  mesh_ai_enabled?: boolean;
  approved: boolean;
  key_expires_at?: number | null;
  key_expired?: boolean;
  peers: PeerSnapshot[];
  egress_routes?: EgressRouteRecord[];
}

export interface RulesSyncPayload {
  default_action?: "allow" | "deny";
  rules: Array<{
    id: string;
    src_tag: string;
    dst_tag: string;
    protocol: "any" | "tcp" | "udp" | "icmp";
    port_range: string;
    action: "allow" | "deny";
    priority: number;
    enabled: boolean;
  }>;
}

export interface SubscriptionRecord {
  user_id: string;
  tier: Tier;
  stripe_customer_id: string | null;
  stripe_subscription_id: string | null;
  status: string;
  device_limit: number;
  user_limit: number;
  turn_quota_bytes: number;
  current_period_end: number | null;
  updated_at: number;
}

export interface AuthClaims {
  sub: string; // user_id
  scope: "user" | "device" | "stream" | "tunnel" | "tunnel_handoff" | "api_token";
  api_scopes?: string[];
  tv?: number;
  network_id?: string;
  node_id?: string;
  tunnel_id?: string;
  iss?: string;
  aud?: string;
  jti?: string;
  iat: number;
  exp: number;
}

export interface RegisterNodeInput {
  id: string;
  user_id: string;
  name: string;
  wg_public_key: string;
  cidr_prefix: string;
  dns_suffix: string;
  network_name?: string;
  tags?: string[];
  endpoints?: string[];
  approved?: boolean;
  is_exit_node?: boolean;
  ephemeral?: boolean;
  client_version?: string | null;
  os?: string | null;
  key_expires_at?: number | null;
  egress_ip?: string | null;
  caller_is_admin?: boolean;
  preferred_ipv4?: string | null;
  pool_cidr?: string | null;
  reserved_ips?: string[];
  collision_policy?: "suffix" | "replace" | "reject";
}

export interface UpsertRuleInput {
  id?: string;
  description: string;
  src_tag: string;
  dst_tag: string;
  protocol: "any" | "tcp" | "udp" | "icmp";
  port_range?: string;
  action: "allow" | "deny";
  enabled?: boolean;
  priority?: number;
}

export interface AiPolicyRule {
  tag: string;
  allowed_models: string[]; // ["*"] or explicit model IDs / aliases
  daily_cap_microcents: number;   // 0 = unlimited (still bounded by wallet)
  monthly_cap_microcents: number; // 0 = unlimited (still bounded by wallet)
  rpm_limit: number;              // default per-device RPM cap per model
  model_rpm_limits?: Record<string, number>; // optional per-model RPM overrides keyed by lowercase model ID
  enabled: boolean;
  updated_at: number;
}

export interface AiWalletSummary {
  mesh_ai_enabled: boolean;
  balance_microcents: number;
  reserved_microcents: number;
  terms_accepted_at: number | null;
  terms_accepted_by: string | null;
  updated_at: number;
}

export type AiAuthorizeResult =
  | {
      ok: true;
      reservation_id: string;
      matched_tag: string;
      node_name: string;
    }
  | {
      ok: false;
      status: 402 | 403 | 429;
      code: string;
      error: string;
    };

export interface AiSettleInput {
  reservation_id: string;
  node_id: string;
  matched_tag: string;
  actual_microcents: number;
  require_wallet: boolean;
}

export interface FleetPolicyRecord {
  network_id: string;
  stale_prune_days: number | null;
  ephemeral_prune_minutes: number | null;
  min_client_version: string | null;
  min_version_action: "warn" | "block";
  quarantine_admin_tag: string;
  updated_at: number | null;
}

export type BulkNodeAction =
  | "approve"
  | "revoke"
  | "tag_add"
  | "tag_remove"
  | "tag_replace"
  | "quarantine"
  | "unquarantine"
  | "extend_key"
  | "disable_key_expiry"
  | "delete";

export interface BulkNodeFilter {
  status?: "online" | "offline";
  approved?: boolean;
  quarantined?: boolean;
  tag?: string;
  os?: string;
  search?: string;
}

export interface BulkNodeResult {
  count: number;
  affected_ids: string[];
  skipped_ids: string[];
  deleted_ids: string[];
}

export type TunnelAccessMode = "private" | "public";
export type TunnelScheme = "http" | "https";
export type TunnelDnsStatus = "" | "synced" | "missing" | "drifted" | "auth_error" | "error";

export interface TunnelRecord {
  id: string;
  network_id: string;
  node_id: string;
  slug: string;
  domain: string;
  label: string;
  target_host: string;
  target_port: number;
  target_scheme: TunnelScheme;
  access_mode: TunnelAccessMode;
  enabled: boolean;
  created_by: string | null;
  created_at: number;
  updated_at: number;
  url?: string | null;
  custom_hostname?: string | null;
  custom_url?: string | null;
  cf_zone_id?: string | null;
  cf_dns_record_id?: string | null;
  cf_dns_target?: string | null;
  cf_dns_status?: TunnelDnsStatus;
  cf_dns_checked_at?: number | null;
  node_name?: string;
  node_online?: boolean;
}

export interface TunnelHttpProxyInput {
  tunnel_id: string;
  node_id: string;
  target_scheme: TunnelScheme;
  target_host: string;
  target_port: number;
  method: string;
  path: string;
  headers: Array<[string, string]>;
  body: Uint8Array;
  body_b64?: string;
}

export interface TunnelHttpProxyResult {
  ok: boolean;
  status: number;
  headers: Array<[string, string]>;
  body: Uint8Array;
  bytes_tx: number;
  bytes_rx: number;
  error?: string;
}

export type AlertEventType =
  | "device.pending"
  | "device.registered"
  | "member.joined"
  | "key.created"
  | "tunnel.created"
  | "tunnel.public_enabled"
  | "tunnel.dns_drift";

export interface NetworkAlertsConfig {
  enabled: boolean;
  email_enabled: boolean;
  email_recipients: string[];
  webhook_enabled: boolean;
  webhook_url: string;
  webhook_format: "generic" | "slack" | "discord";
  events: AlertEventType[];
  updated_at: number;
}

export interface IpPoolRecord {
  id: string;
  network_id: string;
  name: string;
  cidr: string;
  tag_match: string | null;
  created_at: number;
}

export interface IpReservationRecord {
  id: string;
  network_id: string;
  pool_id: string | null;
  ipv4: string;
  hostname: string;
  tags: string[];
  owner_email: string | null;
  assigned_node_id: string | null;
  created_at: number;
}

export interface ApiTokenRecord {
  id: string;
  network_id: string;
  name: string;
  scopes: string[];
  last_used_at: number | null;
  expires_at: number | null;
  created_by: string | null;
  created_at: number;
}

export interface FleetWebhookRecord {
  id: string;
  network_id: string;
  url: string;
  events: string[];
  enabled: boolean;
  created_at: number;
}

export type OrgSsoProviderType = "google_workspace" | "microsoft_entra" | "okta" | "custom_oidc";

export interface OrgSsoProviderRecord {
  id: string;
  network_id: string;
  provider: OrgSsoProviderType;
  domain: string;
  issuer_url: string;
  client_id: string;
  enforce_sso: boolean;
  default_role: "admin" | "member";
  enabled: boolean;
  created_at: number;
}

export interface FleetConfigExport {
  version: 1;
  network: {
    id: string;
    name: string;
    dns_suffix: string;
    cidr_prefix: string;
  };
  default_action: "allow" | "deny";
  rules: Array<{
    description: string;
    src_tag: string;
    dst_tag: string;
    protocol: "any" | "tcp" | "udp" | "icmp";
    port_range: string;
    action: "allow" | "deny";
    enabled: boolean;
    priority: number;
  }>;
  ipam: {
    pools: Array<{ name: string; cidr: string; tag_match: string | null }>;
    reservations: Array<{ ipv4: string; hostname: string; tags: string[]; owner_email: string | null }>;
  };
  fleet_policy: Omit<FleetPolicyRecord, "network_id" | "updated_at">;
}
