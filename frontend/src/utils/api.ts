// utils/api.ts — Typed REST API client

const BASE = import.meta.env.VITE_API_URL ?? ''

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...options?.headers },
    ...options,
  })
  if (!res.ok) {
    const text = await res.text().catch(() => res.statusText)
    throw new Error(`API ${res.status}: ${text}`)
  }
  return res.json() as Promise<T>
}

// ── Types ─────────────────────────────────────────────────────────────────────

export interface Alert {
  id: number
  timestamp: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  sid: number | null
  rule_msg: string
  protocol: string
  src_ip: string
  src_port: number | null
  dst_ip: string
  dst_port: number | null
  classtype: string | null
  payload_snippet: string | null
  acknowledged: boolean
  acknowledged_at: string | null
  blocked: boolean
}

export interface AlertListResponse {
  total: number
  page: number
  page_size: number
  items: Alert[]
}

export interface BlockedIP {
  id: number
  ip: string
  reason: string | null
  blocked_at: string
  expires_at: string | null
  manual: boolean
  alert_count: number
}

export interface Rule {
  id: number
  sid: number
  enabled: boolean
  msg: string
  raw: string
  classtype: string | null
  protocol: string | null
  severity: string | null
  hit_count: number
  last_hit: string | null
  source_file: string | null
}

export interface Metrics {
  packets_per_sec: number
  bytes_per_sec: number
  alerts_total: number
  alerts_last_hour: number
  blocked_total: number
  rules_active: number
  uptime_seconds: number
  top_src_ips: { ip: string; count: number }[]
  severity_counts: Record<string, number>
}

// ── Alert endpoints ────────────────────────────────────────────────────────────

export const api = {
  alerts: {
    list: (page = 1, pageSize = 50, severity?: string) => {
      const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) })
      if (severity) params.set('severity', severity)
      return request<AlertListResponse>(`/api/alerts?${params}`)
    },
    get: (id: number) => request<Alert>(`/api/alerts/${id}`),
    acknowledge: (id: number) =>
      request<{ ok: boolean }>(`/api/alerts/${id}/acknowledge`, { method: 'POST' }),
  },

  metrics: {
    get: () => request<Metrics>('/api/metrics'),
  },

  rules: {
    list: () => request<Rule[]>('/api/rules'),
    toggle: (id: number) => request<{ sid: number; enabled: boolean }>(`/api/rules/${id}/toggle`, { method: 'POST' }),
  },

  blocked: {
    list: () => request<BlockedIP[]>('/api/blocked'),
    block: (ip: string, reason?: string, duration?: number) =>
      request<BlockedIP>('/api/blocked', {
        method: 'POST',
        body: JSON.stringify({ ip, reason, duration_seconds: duration ?? null }),
      }),
    unblock: (ip: string) =>
      request<{ ok: boolean }>(`/api/blocked/${encodeURIComponent(ip)}`, { method: 'DELETE' }),
  },

  simulate: {
    attack: (type: 'scan' | 'brute' | 'malware' | 'dos' | 'exploit' | 'full') =>
      request<{ ok: boolean; attack_type: string }>(`/api/simulate/${type}`, { method: 'POST' }),
  },
}
