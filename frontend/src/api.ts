/** Typed API client cho backend FastAPI Săn tận nguồn. */

export type DataOrigin = "LIVE" | "DEMO" | "TEST";

export interface UserInfo {
  id: number;
  username: string;
  full_name: string;
  role: "admin" | "analyst" | "viewer";
  is_active: boolean;
}

export interface OverviewResponse {
  totals: { domains: number; apks: number; campaigns: number; pending_cases: number };
  domains_by_status: Record<string, number>;
  domains_by_verdict: Record<string, number>;
  apks_by_severity: Record<string, number>;
  ct_listener: {
    heartbeat: { ts?: string; certs_last_minute?: number } | null;
    today: { certs?: number; names?: number; prefiltered?: number; stored?: number; candidates?: number; last_flush?: string } | null;
  };
  ai: { provider: string; model: string; configured: boolean };
}

export interface DomainItem {
  id: number;
  name: string;
  defanged: string;
  unicode_name: string | null;
  source: string;
  first_seen: string;
  cert_not_before: string | null;
  suspected_brand_id: number | null;
  suspected_brand: string | null;
  lookalike_score: number;
  risk_score: number | null;
  risk_level: string | null;
  status: string;
  site_status: string;
  verdict: string | null;
  data_origin: DataOrigin;
}

export interface DomainDetail extends DomainItem {
  scoring: Record<string, unknown>;
  latest_snapshot: {
    id: number;
    collected_at: string;
    url: string;
    final_url: string | null;
    http_status: number | null;
    title: string | null;
    site_status: string;
    screenshot_path: string | null;
    has_screenshot?: boolean;
    favicon_hash: string | null;
    html_sha256: string | null;
    apk_links: Array<{ url?: string; source?: string }>;
    infra: {
      ips?: string[];
      asn?: { asn?: string; as_name?: string };
      behind_cloudflare?: boolean;
      nameservers?: string[];
      rdap?: { registrar?: string; registered?: string };
    };
    error: string | null;
  } | null;
  latest_analysis: {
    id: number;
    provider: string;
    model: string;
    validated_output: {
      impersonated_brand?: string;
      scam_scenario?: string;
      asks_for?: string[];
      summary_vi?: string;
      phishing_indicators?: Array<{ indicator: string; evidence_type: string; quote: string; verified_by_code?: boolean }>;
    };
    dropped_indicators: Array<{ indicator?: string; quote?: string; reason?: string }>;
    risk_score: number;
    verdict: string;
    confidence: number | null;
  } | null;
  apks: Array<{ id: number; sha256: string; package_name: string | null; app_name: string | null; severity: string | null; analysis_status: string }>;
}

export interface ApkItem {
  id: number;
  sha256: string;
  source: string;
  source_url: string | null;
  first_seen_domain_id: number | null;
  file_size: number;
  package_name: string | null;
  app_name: string | null;
  version_name: string | null;
  signing_cert_sha256: string | null;
  severity: string | null;
  obfuscated: boolean;
  analysis_status: string;
  analyzed_at: string | null;
  data_origin: DataOrigin;
}

export interface ApkDetail extends ApkItem {
  limitations: string[];
  static_profile: {
    targeted_apps?: Record<string, string>;
    urls?: string[];
    ips?: string[];
    official_check?: { status?: string; brand_name?: string; note?: string };
  };
  verdict: {
    c2?: string[];
    source?: string;
    report?: {
      impersonates?: string | null;
      severity?: string;
      technical_summary?: string;
      plain_vietnamese?: string;
      iocs?: string[];
    };
  };
  permissions: Array<{ permission: string; dangerous: boolean; description_vi: string | null }>;
  behaviors: Array<{
    id: number;
    behavior_key: string;
    hypothesis: string;
    proposed_by: string;
    verification_status: string;
    evidence: string[];
    missing_evidence: string[];
    confidence: number;
  }>;
  indicators: Array<{ type: string; value: string }>;
}

export interface GraphNode {
  id: string;
  type: string;
  label: string;
}

export interface GraphEdge {
  id: number;
  src: string;
  dst: string;
  type: string;
  strength: "STRONG" | "MEDIUM" | "WEAK";
  weight: number;
  evidence: Record<string, unknown>;
}

export interface CampaignItem {
  id: number;
  name: string;
  summary: string | null;
  ai_generated_name: boolean;
  brand_id: number | null;
  status: string;
  first_seen: string | null;
  last_seen: string | null;
  stats: {
    cluster_key?: string;
    domain_count?: number;
    apk_count?: number;
    shared_features?: string[];
    infra_backed?: boolean;
    targeted_apps?: string[];
  };
  pivot_suggestions: string[];
  data_origin: DataOrigin;
}

export interface CampaignDetail extends CampaignItem {
  entities: Array<{ type: string; key: string }>;
  graph: { nodes: GraphNode[]; edges: GraphEdge[] };
}

export interface CaseItem {
  id: number;
  title: string;
  status: string;
  priority_score: number;
  domain_id: number | null;
  apk_id: number | null;
  campaign_id: number | null;
  reviewer_notes: string | null;
  detected_at: string | null;
  reviewed_at: string | null;
  submitted_at: string | null;
  takedown_verified_at: string | null;
  data_origin: DataOrigin;
}

export interface CaseDetail extends CaseItem {
  actions: Array<{ ts: string; user: string; from: string; to: string; notes?: string }>;
  evidence: Array<{ id: number; kind: string; summary: string }>;
  reports: Array<{ id: number; kind: string; title: string; content_md: string; approved: boolean; created_at: string }>;
}

const TOKEN_KEY = "stn_jwt_token";

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string | null): void {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers = new Headers(init.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (!(init.body instanceof FormData) && init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(path, { ...init, headers });
  if (resp.status === 401) {
    setToken(null);
    throw new Error("Phiên đăng nhập đã hết hạn. Đăng nhập lại để tiếp tục.");
  }
  if (!resp.ok) {
    let detail = `Lỗi máy chủ (HTTP ${resp.status})`;
    try {
      const body = await resp.json();
      if (body?.detail) detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {
      /* giữ thông điệp mặc định */
    }
    throw new Error(detail);
  }
  return resp.json() as Promise<T>;
}

export const api = {
  login: (username: string, password: string) =>
    request<{ access_token: string; user: UserInfo }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  me: () => request<UserInfo>("/api/auth/me"),
  overview: (origin?: DataOrigin) =>
    request<OverviewResponse>(`/api/dashboard/overview${origin ? `?origin=${origin}` : ""}`),
  listDomains: (params: Record<string, string | number | undefined>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    return request<{ items: DomainItem[]; total: number }>(`/api/domains?${qs.toString()}`);
  },
  getDomain: (id: number) => request<DomainDetail>(`/api/domains/${id}`),
  scoreDomain: (domain: string) =>
    request<{
      defanged: string;
      domain: string;
      lookalike_score: number;
      suspected_brand: string | null;
      whitelisted: boolean;
      matched_keywords: string[];
      suspicious_patterns: string[];
      filtering_explanation: string;
    }>("/api/domains/score", { method: "POST", body: JSON.stringify({ domain }) }),
  updateDomainStatus: (id: number, status: string, note?: string) =>
    request<{ id: number; status: string }>(`/api/domains/${id}/status`, {
      method: "POST",
      body: JSON.stringify({ status, note }),
    }),
  addManualDomain: (domain: string, origin: DataOrigin = "LIVE") =>
    request<DomainDetail>("/api/domains/manual", {
      method: "POST",
      body: JSON.stringify({ domain, origin }),
    }),
  collectAnalyzeDomain: (id: number, profile: "android" | "desktop" = "android", runAi = true) =>
    request<{
      scan: {
        snapshot_id: number;
        analysis_id: number | null;
        site_status: string;
        verdict: string | null;
        risk_score: number | null;
        apk_links_found: number;
        ai_note: string | null;
      };
      domain: DomainDetail;
    }>(`/api/domains/${id}/collect-analyze`, {
      method: "POST",
      body: JSON.stringify({ profile, run_ai: runAi }),
    }),
  screenshotUrl: (id: number, snapId?: number) => {
    const tok = getToken();
    const qs = new URLSearchParams();
    if (tok) qs.set("token", tok);
    if (snapId) qs.set("s", String(snapId));
    return `/api/domains/${id}/screenshot?${qs.toString()}`;
  },
  listApks: (params: Record<string, string | number | undefined>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "") qs.set(k, String(v));
    });
    return request<{ items: ApkItem[]; total: number }>(`/api/apks?${qs.toString()}`);
  },
  getApk: (id: number) => request<ApkDetail>(`/api/apks/${id}`),
  uploadApk: (file: File, origin: DataOrigin, useAi: boolean) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("origin", origin);
    fd.append("use_ai", String(useAi));
    return request<ApkDetail>("/api/apks/upload", { method: "POST", body: fd });
  },
  analyzeApkUrl: (url: string, origin: DataOrigin, useAi: boolean) =>
    request<ApkDetail>("/api/apks/from-url", {
      method: "POST",
      body: JSON.stringify({ url, origin, use_ai: useAi }),
    }),
  listCampaigns: (origin?: DataOrigin) =>
    request<{ items: CampaignItem[]; total: number }>(`/api/campaigns${origin ? `?origin=${origin}` : ""}`),
  getCampaign: (id: number) => request<CampaignDetail>(`/api/campaigns/${id}`),
  correlateCampaigns: (origin: DataOrigin, useAi: boolean) =>
    request<{ count: number; items: CampaignItem[] }>("/api/campaigns/correlate", {
      method: "POST",
      body: JSON.stringify({ origin, use_ai: useAi }),
    }),
  listCases: (origin?: DataOrigin) =>
    request<{ items: CaseItem[]; total: number }>(`/api/cases${origin ? `?origin=${origin}` : ""}`),
  getCase: (id: number) => request<CaseDetail>(`/api/cases/${id}`),
  createCase: (payload: { title: string; domain_id?: number; apk_id?: number; campaign_id?: number; priority_score: number; origin: DataOrigin }) =>
    request<CaseItem>("/api/cases", { method: "POST", body: JSON.stringify(payload) }),
  decideCase: (id: number, status: string, reviewer_notes: string) =>
    request<CaseItem>(`/api/cases/${id}/decision`, {
      method: "POST",
      body: JSON.stringify({ status, reviewer_notes }),
    }),
  generateReport: (id: number, kind: string) =>
    request<{ id: number; kind: string; title: string; content_md: string; approved: boolean }>(`/api/cases/${id}/reports`, {
      method: "POST",
      body: JSON.stringify({ kind }),
    }),
};
