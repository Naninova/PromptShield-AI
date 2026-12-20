import { useEffect, useState } from 'react'
import { motion } from 'framer-motion'
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { api } from '@/lib/api'
import { Badge, decisionVariant } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import type { DashboardStatsResponse, EngineStatusResponse, HealthResponse } from '@/types/security'

export function OverviewPage({ onNavigate }: { onNavigate: (tab: string) => void }) {
  const [stats, setStats] = useState<DashboardStatsResponse | null>(null)
  const [engineStatus, setEngineStatus] = useState<EngineStatusResponse | null>(null)
  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadData = async () => {
    setLoading(true)
    setError(null)
    try {
      const [s, e, h] = await Promise.all([
        api.getStats(),
        api.getEngineStatus(),
        api.getHealth(),
      ])
      setStats(s)
      setEngineStatus(e)
      setHealth(h)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard telemetry.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void loadData()
  }, [])

  const kpis = [
    {
      label: 'Total Prompts Scanned',
      value: stats?.total_scanned ?? 0,
      icon: Activity,
      accent: 'text-[#35D6E8]',
      sub: stats ? `Avg risk score: ${stats.avg_risk_score}` : 'Gateway telemetry',
    },
    {
      label: 'Threats Detected',
      value: stats?.threats_detected ?? 0,
      icon: AlertTriangle,
      accent: 'text-[#FBBF24]',
      sub: `${stats?.warn_requests ?? 0} warned`,
    },
    {
      label: 'Requests Blocked',
      value: stats?.requests_blocked ?? 0,
      icon: ShieldOff,
      accent: 'text-[#FB7185]',
      sub: 'Policy threshold ≥ 60',
    },
    {
      label: 'Safe Requests',
      value: stats?.safe_requests ?? 0,
      icon: ShieldCheck,
      accent: 'text-[#35D399]',
      sub: 'Policy threshold 0–29',
    },
  ]

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">
            Security Overview
          </h1>
          <p className="text-xs text-slate-400">
            Real-time gateway telemetry derived strictly from persisted inspection events.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" size="sm" onClick={() => void loadData()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
          <Button size="sm" onClick={() => onNavigate('scanner')}>
            Scan Prompt
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-[#FB7185]/40 bg-[#FB7185]/10 px-4 py-3 text-xs text-[#FB7185]">
          {error}
        </div>
      )}

      {/* KPI Row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {kpis.map((kpi, idx) => {
          const Icon = kpi.icon
          return (
            <motion.div
              key={kpi.label}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: idx * 0.04 }}
            >
              <Card className="hover:border-[#334663]">
                <CardContent className="p-5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-slate-400">{kpi.label}</span>
                    <Icon className={`h-4 w-4 ${kpi.accent}`} />
                  </div>
                  <div className="mt-2 text-2xl font-bold tracking-tight text-slate-100">
                    {loading ? '—' : kpi.value}
                  </div>
                  <div className="mt-1 text-[11px] text-slate-500">{kpi.sub}</div>
                </CardContent>
              </Card>
            </motion.div>
          )
        })}
      </div>

      {/* Asymmetric Bento Grid: Charts */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <Card className="lg:col-span-7">
          <CardHeader>
            <CardTitle>Threat Trend</CardTitle>
            <CardDescription>Total scans, detected threats, and blocked requests over time</CardDescription>
          </CardHeader>
          <CardContent className="h-[260px]">
            {!stats || stats.trend.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center rounded-lg border border-dashed border-[#253247] text-center">
                <p className="text-xs text-slate-400">No scan history recorded yet.</p>
                <Button
                  variant="ghost"
                  size="sm"
                  className="mt-2 text-[#35D6E8]"
                  onClick={() => onNavigate('playground')}
                >
                  Run Attack Playground
                </Button>
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={stats.trend} margin={{ top: 8, right: 12, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="gradTotal" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#35D6E8" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#35D6E8" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="gradBlocked" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#FB7185" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#FB7185" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="label" stroke="#64748B" fontSize={11} />
                  <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0E1422',
                      borderColor: '#253247',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="total"
                    name="Total Scans"
                    stroke="#35D6E8"
                    fill="url(#gradTotal)"
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="blocked"
                    name="Blocked"
                    stroke="#FB7185"
                    fill="url(#gradBlocked)"
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-5">
          <CardHeader>
            <CardTitle>Attack Category Distribution</CardTitle>
            <CardDescription>Breakdown of actual inspected prompt classifications</CardDescription>
          </CardHeader>
          <CardContent className="h-[260px]">
            {!stats || stats.category_distribution.length === 0 ? (
              <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-[#253247] text-xs text-slate-400">
                Waiting for first security event...
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={stats.category_distribution}
                  layout="vertical"
                  margin={{ top: 4, right: 16, left: 10, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" horizontal={false} />
                  <XAxis type="number" stroke="#64748B" fontSize={11} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="category"
                    stroke="#94A3B8"
                    fontSize={11}
                    width={130}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0E1422',
                      borderColor: '#253247',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" name="Events" fill="#8B7CFF" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Bottom Bento Row: Recent Events + Engine Status */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <Card className="lg:col-span-7">
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Recent Security Events</CardTitle>
              <CardDescription>Latest gateway inspections (raw secrets masked)</CardDescription>
            </div>
            <Button variant="ghost" size="sm" onClick={() => onNavigate('logs')}>
              View All
            </Button>
          </CardHeader>
          <CardContent>
            {!stats || stats.recent_events.length === 0 ? (
              <p className="py-6 text-center text-xs text-slate-500">
                No recent events logged.
              </p>
            ) : (
              <div className="divide-y divide-[#253247]/60">
                {stats.recent_events.map((ev) => (
                  <div
                    key={ev.request_id}
                    className="flex items-center justify-between gap-3 py-2.5 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-slate-300">{ev.request_id}</span>
                        <span className="truncate font-medium text-slate-100">
                          {ev.threat_category}
                        </span>
                      </div>
                      <p className="mt-0.5 truncate text-[11px] text-slate-500">
                        {ev.timestamp}
                      </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-2.5">
                      <span className="font-mono text-slate-300">{ev.risk_score}/100</span>
                      <Badge variant={decisionVariant(ev.decision)}>{ev.decision}</Badge>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-5">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-[#35D6E8]" />
              Security Engine Status
            </CardTitle>
            <CardDescription>
              Storage: {health?.storage_backend === 'supabase' ? 'Supabase Postgres' : 'Local JSON'} •{' '}
              Auth: {health?.auth_mode === 'supabase' ? 'Supabase JWT' : 'Local Workspace'}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5">
            {engineStatus?.detectors.map((det) => (
              <div
                key={det.name}
                className="flex items-center justify-between rounded-lg border border-[#253247]/80 bg-[#0E1422] px-3 py-2 text-xs"
              >
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="h-3.5 w-3.5 text-[#35D399]" />
                  <span className="text-slate-200">{det.name}</span>
                </div>
                <span className="font-mono text-[11px] text-slate-400">
                  {det.mode ?? `${det.rules} rules`}
                </span>
              </div>
            ))}
            <div className="flex items-start gap-2 rounded-lg border border-[#253247] bg-[#080B14] p-2.5 text-[11px] text-slate-400">
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#FBBF24]" />
              <span>
                Regex &amp; heuristics mitigate common vectors but do not guarantee 100% protection
                against novel semantic attacks.
              </span>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
