export type Tier = "free" | "paid";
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

export const PAID_LIMITS: PlanLimits = {
  device_limit: 0, // 0 = unlimited
  user_limit: 0,   // 0 = unlimited
  turn_quota_bytes: 100 * 1024 * 1024 * 1024, // 100 GB/mo hosted relay cap
};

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
}

export interface PeerMapPayload {
  self_ipv4: string;
  self_tags: string[];
  self_is_exit_node?: boolean;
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
  scope: "user" | "device" | "stream" | "tunnel" | "tunnel_handoff";
  tv?: number;
  network_id?: string;
  node_id?: string;
  tunnel_id?: string;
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
  created_by: string;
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
  body_b64: string;
}

export interface TunnelHttpProxyResult {
  ok: boolean;
  status: number;
  headers: Array<[string, string]>;
  body_b64: string;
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
