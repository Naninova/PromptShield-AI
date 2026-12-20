import { supabase } from './supabase'
import type {
  DashboardStatsResponse,
  EngineStatusResponse,
  HealthResponse,
  LogsListResponse,
  PlaygroundCase,
  PlaygroundCaseResult,
  ScanOutputResponse,
  ScanPromptResponse,
} from '@/types/security'

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, '') || ''

async function getAuthHeaders(): Promise<Record<string, string>> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  }
  if (supabase) {
    const { data } = await supabase.auth.getSession()
    const token = data.session?.access_token
    if (token) {
      headers['Authorization'] = `Bearer ${token}`
    }
  }
  return headers
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const authHeaders = await getAuthHeaders()
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      ...authHeaders,
      ...(init?.headers || {}),
    },
  })

  if (!res.ok) {
    let detail = `Request failed (${res.status})`
    try {
      const errBody = await res.json()
      if (errBody?.detail) {
        detail = typeof errBody.detail === 'string' ? errBody.detail : JSON.stringify(errBody.detail)
      }
    } catch {
      // ignore JSON parse failure
    }
    throw new Error(detail)
  }

  return res.json() as Promise<T>
}

export const api = {
  getHealth: () => request<HealthResponse>('/api/health'),
  getEngineStatus: () => request<EngineStatusResponse>('/api/engine/status'),
  getStats: () => request<DashboardStatsResponse>('/api/stats'),
  scanPrompt: (prompt: string, source = 'scanner') =>
    request<ScanPromptResponse>('/api/scan', {
      method: 'POST',
      body: JSON.stringify({ prompt, source }),
    }),
  scanOutput: (text: string) =>
    request<ScanOutputResponse>('/api/output/scan', {
      method: 'POST',
      body: JSON.stringify({ text }),
    }),
  getLogs: (params: {
    search?: string
    category?: string
    risk_level?: string
    decision?: string
    page?: number
    page_size?: number
  }) => {
    const sp = new URLSearchParams()
    if (params.search) sp.set('search', params.search)
    if (params.category && params.category !== 'All') sp.set('category', params.category)
    if (params.risk_level && params.risk_level !== 'All') sp.set('risk_level', params.risk_level)
    if (params.decision && params.decision !== 'All') sp.set('decision', params.decision)
    sp.set('page', String(params.page ?? 1))
    sp.set('page_size', String(params.page_size ?? 12))
    return request<LogsListResponse>(`/api/logs?${sp.toString()}`)
  },
  clearLogs: () => request<{ status: string }>('/api/logs', { method: 'DELETE' }),
  getPlaygroundCases: () => request<PlaygroundCase[]>('/api/playground/cases'),
  runPlayground: (caseId?: string, logEvents = false) => {
    const sp = new URLSearchParams()
    if (caseId) sp.set('case_id', caseId)
    if (logEvents) sp.set('log_events', 'true')
    return request<PlaygroundCaseResult[]>(`/api/playground/run?${sp.toString()}`, {
      method: 'POST',
    })
  },
}
