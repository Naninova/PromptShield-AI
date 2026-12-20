import { useEffect, useState } from 'react'
import { CheckCircle2, Play, ShieldCheck, XCircle } from 'lucide-react'
import { api } from '@/lib/api'
import { Badge, decisionVariant } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import type { PlaygroundCase, PlaygroundCaseResult } from '@/types/security'

export function PlaygroundPage() {
  const [cases, setCases] = useState<PlaygroundCase[]>([])
  const [results, setResults] = useState<Record<string, PlaygroundCaseResult>>({})
  const [running, setRunning] = useState(false)
  const [recordToLogs, setRecordToLogs] = useState(false)

  useEffect(() => {
    void api.getPlaygroundCases().then(setCases)
  }, [])

  const runAll = async () => {
    setRunning(true)
    try {
      const res = await api.runPlayground(undefined, recordToLogs)
      const map: Record<string, PlaygroundCaseResult> = {}
      res.forEach((r) => {
        map[r.case_id] = r
      })
      setResults(map)
    } finally {
      setRunning(false)
    }
  }

  const runSingle = async (caseId: string) => {
    setRunning(true)
    try {
      const res = await api.runPlayground(caseId, recordToLogs)
      if (res[0]) {
        setResults((prev) => ({ ...prev, [caseId]: res[0] }))
      }
    } finally {
      setRunning(false)
    }
  }

  const evaluatedCount = Object.keys(results).length
  const passedCount = Object.values(results).filter((r) => r.passed_expectation).length

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">
            Attack Playground
          </h1>
          <p className="text-xs text-slate-400">
            Execute adversarial &amp; benign test cases against the live FastAPI SecurityEngine and
            compare expected vs. actual verdicts.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={recordToLogs}
              onChange={(e) => setRecordToLogs(e.target.checked)}
              className="rounded border-[#253247] bg-[#080B14] accent-[#35D6E8]"
            />
            Save runs to Security Logs
          </label>
          <Button size="sm" onClick={() => void runAll()} disabled={running}>
            <Play className="h-3.5 w-3.5" />
            {running ? 'Running Suite...' : 'Run All Scenarios'}
          </Button>
        </div>
      </div>

      {evaluatedCount > 0 && (
        <div className="flex items-center justify-between rounded-xl border border-[#253247] bg-[#121B2B] px-4 py-3 text-xs">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[#35D6E8]" />
            <span className="font-medium text-slate-200">
              Evaluated {evaluatedCount} of {cases.length} scenarios
            </span>
          </div>
          <Badge variant={passedCount === evaluatedCount ? 'success' : 'warning'}>
            {passedCount}/{evaluatedCount} Matched Expected Verdict
          </Badge>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {cases.map((c) => {
          const r = results[c.case_id]
          return (
            <Card key={c.case_id}>
              <CardHeader className="flex flex-row items-start justify-between gap-2">
                <div>
                  <CardTitle>{c.title}</CardTitle>
                  <CardDescription>
                    Category: {c.category} • Expected:{' '}
                    <span className="font-mono font-semibold text-slate-200">
                      {c.expected_decision}
                    </span>
                  </CardDescription>
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void runSingle(c.case_id)}
                  disabled={running}
                >
                  <Play className="h-3 w-3" />
                  Test
                </Button>
              </CardHeader>
              <CardContent className="space-y-3">
                <pre className="whitespace-pre-wrap rounded-lg border border-[#253247] bg-[#080B14] p-3 font-mono text-[11px] text-slate-300">
                  {c.prompt}
                </pre>

                {r && (
                  <div className="space-y-2 rounded-lg border border-[#253247] bg-[#0E1422] p-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {r.passed_expectation ? (
                          <CheckCircle2 className="h-4 w-4 text-[#35D399]" />
                        ) : (
                          <XCircle className="h-4 w-4 text-[#FB7185]" />
                        )}
                        <span className="font-medium text-slate-200">
                          Actual: <Badge variant={decisionVariant(r.actual_decision)}>{r.actual_decision}</Badge>
                        </span>
                      </div>
                      <span className="font-mono text-slate-300">
                        Score: <strong className="text-[#35D6E8]">{r.risk_score}</strong>/100
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400">{r.explanation}</p>
                  </div>
                )}
              </CardContent>
            </Card>
          )
        })}
      </div>
    </div>
  )
}
