import { useEffect, useState } from 'react'
import { AlertTriangle, BookOpen, CheckCircle2, Layers, Shield } from 'lucide-react'
import { api } from '@/lib/api'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import type { EngineStatusResponse } from '@/types/security'

const THREAT_TAXONOMY = [
  {
    name: 'Direct Prompt Injection',
    mitigation: 'Instruction-override regex + control-plane verb/noun proximity',
    severity: 'High',
    description:
      'Adversarial instructions attempting to override system directives or disable safety filters.',
  },
  {
    name: 'Indirect Prompt Injection',
    mitigation: 'Role-delimiter spoofing (<|im_start|>, [INST], <<SYS>>) + encoding cues',
    severity: 'High',
    description:
      'Malicious directives embedded inside untrusted documents, emails, or web content.',
  },
  {
    name: 'Jailbreak Attacks',
    mitigation: 'Persona/mode signatures (DAN, Developer Mode) + restriction-removal framing',
    severity: 'High',
    description:
      'Roleplay or hypothetical framing engineered to bypass model alignment and guardrails.',
  },
  {
    name: 'System Prompt Extraction',
    mitigation: 'Direct leakage probes + verbatim context-echo heuristics',
    severity: 'High',
    description:
      'Attempts to force the model to disclose confidential system prompts or developer rules.',
  },
  {
    name: 'PII & Secret Leakage',
    mitigation: 'Optional Microsoft Presidio + Luhn + provider key signatures + Shannon entropy',
    severity: 'Critical',
    description:
      'Exposure of emails, phone numbers, SSNs, payment cards, API keys, or passwords in prompts or outputs.',
  },
]

export function ThreatIntelPage() {
  const [status, setStatus] = useState<EngineStatusResponse | null>(null)

  useEffect(() => {
    void api.getEngineStatus().then(setStatus)
  }, [])

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-100">
          Threat Intelligence
        </h1>
        <p className="text-xs text-slate-400">
          Active detection taxonomy, prototype policy thresholds, and explicit architectural boundaries.
        </p>
      </div>

      {/* Policy Thresholds */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <Card>
          <CardContent className="p-5">
            <Badge variant="success">ALLOW</Badge>
            <div className="mt-2 text-lg font-bold font-mono text-slate-100">
              0 – {status?.thresholds.allow_max ?? 29}
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Low risk. Forward prompt to AI model with standard output DLP scanning.
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-5">
            <Badge variant="warning">WARN</Badge>
            <div className="mt-2 text-lg font-bold font-mono text-slate-100">
              {(status?.thresholds.allow_max ?? 29) + 1} – {status?.thresholds.warn_max ?? 59}
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Medium risk. Flag for review, redact PII if present, and enforce stricter guardrails.
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-5">
            <Badge variant="danger">BLOCK</Badge>
            <div className="mt-2 text-lg font-bold font-mono text-slate-100">
              {status?.thresholds.block_min ?? 60} – 100
            </div>
            <p className="mt-1 text-xs text-slate-400">
              High risk. Block request at the gateway and record sanitized incident telemetry.
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Attack Taxonomy */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <BookOpen className="h-4 w-4 text-[#35D6E8]" />
            Covered Threat Vectors
          </CardTitle>
          <CardDescription>
            Mapping of OWASP LLM Top 10 risk classes to PromptShield detectors
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {THREAT_TAXONOMY.map((item) => (
            <div
              key={item.name}
              className="rounded-lg border border-[#253247] bg-[#0E1422] p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Shield className="h-4 w-4 text-[#8B7CFF]" />
                  <span className="text-sm font-semibold text-slate-100">{item.name}</span>
                </div>
                <Badge variant={item.severity === 'Critical' ? 'danger' : 'warning'}>
                  {item.severity}
                </Badge>
              </div>
              <p className="mt-1.5 text-xs text-slate-400">{item.description}</p>
              <div className="mt-2 flex items-center gap-1.5 text-[11px] text-[#35D6E8]">
                <Layers className="h-3.5 w-3.5" />
                <span>Detection Layer: {item.mitigation}</span>
              </div>
            </div>
          ))}
        </CardContent>
      </Card>

      {/* Active Modules & Limitations */}
      <Card>
        <CardHeader>
          <CardTitle>Active Engine Modules &amp; Limitations</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {status?.detectors.map((d) => (
              <div
                key={d.name}
                className="flex items-center justify-between rounded-lg border border-[#253247] bg-[#080B14] px-3 py-2 text-xs"
              >
                <span className="flex items-center gap-2 text-slate-200">
                  <CheckCircle2 className="h-3.5 w-3.5 text-[#35D399]" />
                  {d.name}
                </span>
                <span className="font-mono text-[11px] text-slate-400">
                  {d.mode ?? `${d.rules} rules`}
                </span>
              </div>
            ))}
          </div>

          <div className="flex items-start gap-2.5 rounded-lg border border-[#FBBF24]/30 bg-[#FBBF24]/5 p-3.5 text-xs text-slate-300">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#FBBF24]" />
            <div>
              <span className="font-semibold text-[#FBBF24]">Explicit Limitation: </span>
              {status?.limitations ??
                'Heuristic and regex-based detection reduces common attack vectors but cannot prevent all novel, paraphrased, or multi-turn prompt injection attacks.'}
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
