export type Decision = 'ALLOW' | 'WARN' | 'BLOCK'

export interface SensitiveFinding {
  finding_type: string
  masked_preview: string
  method: string
  severity: string
  explanation: string
}

export interface ScanPromptResponse {
  request_id: string
  timestamp: string
  risk_score: number
  decision: Decision
  threat_category: string
  detected_categories: string[]
  injection_patterns: string[]
  sensitive_findings: SensitiveFinding[]
  score_breakdown: Record<string, number>
  explanation: string
  recommended_action: string
  presidio_used: boolean
  limitations_note: string
}

export interface OutputFinding {
  category: string
  masked_value: string
  confidence: string
  reason: string
}

export interface ScanOutputResponse {
  is_safe: boolean
  findings: OutputFinding[]
  redacted_text: string
  summary: string
}

export interface SecurityLogEntry {
  timestamp: string
  request_id: string
  threat_category: string
  detected_categories: string[]
  risk_score: number
  decision: Decision
  findings_count: number
  explanation: string
  user_id?: string | null
}

export interface LogsListResponse {
  items: SecurityLogEntry[]
  total: number
  page: number
  page_size: number
}

export interface TrendPoint {
  label: string
  total: number
  threats: number
  blocked: number
}

export interface CategoryStat {
  category: string
  count: number
}

export interface DashboardStatsResponse {
  total_scanned: number
  threats_detected: number
  requests_blocked: number
  safe_requests: number
  warn_requests: number
  avg_risk_score: number
  trend: TrendPoint[]
  category_distribution: CategoryStat[]
  recent_events: SecurityLogEntry[]
}

export interface PlaygroundCase {
  case_id: string
  title: string
  category: string
  prompt: string
  expected_decision: Decision
}

export interface PlaygroundCaseResult extends PlaygroundCase {
  actual_decision: Decision
  risk_score: number
  threat_category: string
  detected: boolean
  passed_expectation: boolean
  explanation: string
  injection_patterns: string[]
  sensitive_findings: SensitiveFinding[]
}

export interface EngineDetectorStatus {
  name: string
  status: string
  rules?: number
  mode?: string
}

export interface EngineStatusResponse {
  detectors: EngineDetectorStatus[]
  thresholds: {
    allow_max: number
    warn_max: number
    block_min: number
  }
  limitations: string
}

export interface HealthResponse {
  status: string
  service: string
  version: string
  storage_backend: 'supabase' | 'local_json'
  auth_mode: 'supabase' | 'local'
  presidio_enabled: boolean
}
