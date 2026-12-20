import { useCallback, useEffect, useState } from 'react'
import { ChevronLeft, ChevronRight, Download, Search, Trash2 } from 'lucide-react'
import { api } from '@/lib/api'
import { Badge, decisionVariant } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import type { SecurityLogEntry } from '@/types/security'

const CATEGORIES = [
  'All',
  'Safe',
  'Prompt Injection',
  'Jailbreak',
  'System Prompt Extraction',
  'PII Exposure',
  'Secret / API Key Exposure',
]

export function LogsPage() {
  const [items, setItems] = useState<SecurityLogEntry[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const pageSize = 10

  const [search, setSearch] = useState('')
  const [category, setCategory] = useState('All')
  const [riskLevel, setRiskLevel] = useState('All')
  const [decision, setDecision] = useState('All')
  const [loading, setLoading] = useState(false)

  const fetchLogs = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.getLogs({
        search: search || undefined,
        category,
        risk_level: riskLevel,
        decision,
        page,
        page_size: pageSize,
      })
      setItems(res.items)
      setTotal(res.total)
    } finally {
      setLoading(false)
    }
  }, [search, category, riskLevel, decision, page])

  useEffect(() => {
    void fetchLogs()
  }, [fetchLogs])

  const totalPages = Math.max(1, Math.ceil(total / pageSize))

  const handleExportCsv = () => {
    if (items.length === 0) return
    const headers = ['Timestamp', 'Request ID', 'Threat Category', 'Risk Score', 'Decision', 'Explanation']
    const rows = items.map((r) => [
      r.timestamp,
      r.request_id,
      r.threat_category,
      String(r.risk_score),
      r.decision,
      `"${(r.explanation || '').replace(/"/g, '""')}"`,
    ])
    const csv = [headers.join(','), ...rows.map((row) => row.join(','))].join('\n')
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `promptshield-logs-page-${page}.csv`
    link.click()
    URL.revokeObjectURL(url)
  }

  const handleClear = async () => {
    await api.clearLogs()
    setPage(1)
    await fetchLogs()
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">
            Security Logs
          </h1>
          <p className="text-xs text-slate-400">
            Auditable gateway event history. Raw API keys, passwords, and full PII are never stored.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" size="sm" onClick={handleExportCsv} disabled={items.length === 0}>
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </Button>
          <Button variant="danger" size="sm" onClick={() => void handleClear()} disabled={total === 0}>
            <Trash2 className="h-3.5 w-3.5" />
            Clear Logs
          </Button>
        </div>
      </div>

      {/* Filters */}
      <Card>
        <CardContent className="grid grid-cols-1 gap-3 p-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="relative">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value)
                setPage(1)
              }}
              placeholder="Search Request ID or reason..."
              className="h-9 w-full rounded-lg border border-[#253247] bg-[#080B14] pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-[#35D6E8] focus:outline-none"
            />
          </div>

          <select
            value={category}
            onChange={(e) => {
              setCategory(e.target.value)
              setPage(1)
            }}
            className="h-9 rounded-lg border border-[#253247] bg-[#080B14] px-3 text-xs text-slate-200 focus:border-[#35D6E8] focus:outline-none"
          >
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>
                Category: {c}
              </option>
            ))}
          </select>

          <select
            value={riskLevel}
            onChange={(e) => {
              setRiskLevel(e.target.value)
              setPage(1)
            }}
            className="h-9 rounded-lg border border-[#253247] bg-[#080B14] px-3 text-xs text-slate-200 focus:border-[#35D6E8] focus:outline-none"
          >
            <option value="All">Risk Level: All</option>
            <option value="Low">Low (0–29)</option>
            <option value="Medium">Medium (30–59)</option>
            <option value="High">High (60–100)</option>
          </select>

          <select
            value={decision}
            onChange={(e) => {
              setDecision(e.target.value)
              setPage(1)
            }}
            className="h-9 rounded-lg border border-[#253247] bg-[#080B14] px-3 text-xs text-slate-200 focus:border-[#35D6E8] focus:outline-none"
          >
            <option value="All">Decision: All</option>
            <option value="ALLOW">ALLOW</option>
            <option value="WARN">WARN</option>
            <option value="BLOCK">BLOCK</option>
          </select>
        </CardContent>
      </Card>

      {/* Event Table */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <div>
            <CardTitle>Event Stream</CardTitle>
            <CardDescription>{total} matching event(s)</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#253247] text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="pb-2.5 pr-4">Timestamp</th>
                  <th className="pb-2.5 pr-4">Request ID</th>
                  <th className="pb-2.5 pr-4">Threat Category</th>
                  <th className="pb-2.5 pr-4">Risk</th>
                  <th className="pb-2.5 pr-4">Decision</th>
                  <th className="pb-2.5">Detection Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#253247]/60">
                {loading ? (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-500">
                      Loading security events...
                    </td>
                  </tr>
                ) : items.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-500">
                      No matching security events found.
                    </td>
                  </tr>
                ) : (
                  items.map((row) => (
                    <tr key={row.request_id} className="hover:bg-[#0E1422]/80">
                      <td className="whitespace-nowrap py-3 pr-4 font-mono text-[11px] text-slate-400">
                        {row.timestamp}
                      </td>
                      <td className="whitespace-nowrap py-3 pr-4 font-mono text-slate-200">
                        {row.request_id}
                      </td>
                      <td className="whitespace-nowrap py-3 pr-4 font-medium text-slate-200">
                        {row.threat_category}
                      </td>
                      <td className="whitespace-nowrap py-3 pr-4 font-mono text-slate-200">
                        {row.risk_score}/100
                      </td>
                      <td className="whitespace-nowrap py-3 pr-4">
                        <Badge variant={decisionVariant(row.decision)}>{row.decision}</Badge>
                      </td>
                      <td className="max-w-md truncate py-3 text-slate-400" title={row.explanation}>
                        {row.explanation}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="mt-4 flex items-center justify-between border-t border-[#253247] pt-3 text-xs text-slate-400">
            <span>
              Page {page} of {totalPages}
            </span>
            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page <= 1}
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                Prev
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                disabled={page >= totalPages}
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
