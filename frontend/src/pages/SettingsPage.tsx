import { useEffect, useState } from 'react'
import { Database, KeyRound, LogOut, Server, UserCheck } from 'lucide-react'
import { api } from '@/lib/api'
import { isSupabaseConfigured, supabase } from '@/lib/supabase'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import type { HealthResponse } from '@/types/security'

interface SettingsPageProps {
  userEmail: string | null
  compactMode: boolean
  onToggleCompact: () => void
  onAuthChanged: () => void
}

export function SettingsPage({
  userEmail,
  compactMode,
  onToggleCompact,
  onAuthChanged,
}: SettingsPageProps) {
  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [authMessage, setAuthMessage] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    void api.getHealth().then(setHealth).catch(() => setHealth(null))
  }, [])

  const handleSignIn = async () => {
    if (!supabase) return
    setBusy(true)
    setAuthMessage(null)
    const { error } = await supabase.auth.signInWithPassword({ email, password })
    setBusy(false)
    if (error) {
      setAuthMessage(error.message)
    } else {
      setAuthMessage('Signed in successfully.')
      onAuthChanged()
    }
  }

  const handleSignUp = async () => {
    if (!supabase) return
    setBusy(true)
    setAuthMessage(null)
    const { error } = await supabase.auth.signUp({ email, password })
    setBusy(false)
    setAuthMessage(error ? error.message : 'Account created. Check email if confirmation is enabled.')
  }

  const handleSignOut = async () => {
    if (!supabase) return
    await supabase.auth.signOut()
    onAuthChanged()
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-100">
          Settings &amp; Integrations
        </h1>
        <p className="text-xs text-slate-400">
          Manage backend connectivity, Supabase authentication, and workspace display preferences.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Connection Status */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Server className="h-4 w-4 text-[#35D6E8]" />
              Gateway Connection Status
            </CardTitle>
            <CardDescription>Live FastAPI &amp; storage diagnostics</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="flex items-center justify-between rounded-lg border border-[#253247] bg-[#0E1422] px-3 py-2.5">
              <span className="text-slate-300">FastAPI Backend</span>
              <Badge variant={health?.status === 'healthy' ? 'success' : 'danger'}>
                {health?.status === 'healthy' ? 'Connected' : 'Unreachable'}
              </Badge>
            </div>
            <div className="flex items-center justify-between rounded-lg border border-[#253247] bg-[#0E1422] px-3 py-2.5">
              <span className="flex items-center gap-2 text-slate-300">
                <Database className="h-3.5 w-3.5 text-[#8B7CFF]" />
                Event Storage
              </span>
              <span className="font-mono text-slate-200">
                {health?.storage_backend === 'supabase' ? 'Supabase Postgres' : 'Local JSON'}
              </span>
            </div>
            <div className="flex items-center justify-between rounded-lg border border-[#253247] bg-[#0E1422] px-3 py-2.5">
              <span className="text-slate-300">Presidio PII Engine</span>
              <span className="font-mono text-slate-200">
                {health?.presidio_enabled ? 'Enabled' : 'Regex + Luhn Fallback'}
              </span>
            </div>
          </CardContent>
        </Card>

        {/* Theme & Interface */}
        <Card>
          <CardHeader>
            <CardTitle>Interface Preferences</CardTitle>
            <CardDescription>Dark cybersecurity theme is active (#080B14)</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="flex items-center justify-between rounded-lg border border-[#253247] bg-[#0E1422] px-3 py-2.5">
              <div>
                <div className="font-medium text-slate-200">Compact Layout Density</div>
                <div className="text-[11px] text-slate-400">
                  Tighter card spacing for SOC analyst monitors
                </div>
              </div>
              <Button variant="secondary" size="sm" onClick={onToggleCompact}>
                {compactMode ? 'Enabled' : 'Standard'}
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Supabase Authentication */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-[#8B7CFF]" />
            Supabase Authentication
          </CardTitle>
          <CardDescription>
            User-scoped security logs and persistent dashboard statistics. Uses public anon key only.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 text-xs">
          {!isSupabaseConfigured ? (
            <div className="rounded-lg border border-[#253247] bg-[#0E1422] p-4 text-slate-300">
              <div className="font-semibold text-slate-100">Running in Local Workspace Mode</div>
              <p className="mt-1 text-slate-400">
                Supabase client variables (<code>VITE_SUPABASE_URL</code> and{' '}
                <code>VITE_SUPABASE_ANON_KEY</code>) are not configured. Events are stored locally
                in <code>data/security_logs.json</code>.
              </p>
            </div>
          ) : userEmail ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#35D399]/30 bg-[#35D399]/5 p-4">
              <div className="flex items-center gap-2.5">
                <UserCheck className="h-4 w-4 text-[#35D399]" />
                <div>
                  <div className="font-semibold text-slate-100">Signed in as {userEmail}</div>
                  <div className="text-[11px] text-slate-400">
                    Requests include your Supabase JWT for user-scoped logs.
                  </div>
                </div>
              </div>
              <Button variant="secondary" size="sm" onClick={() => void handleSignOut()}>
                <LogOut className="h-3.5 w-3.5" />
                Sign Out
              </Button>
            </div>
          ) : (
            <div className="grid max-w-md gap-3">
              <input
                type="email"
                placeholder="Email address"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="h-9 rounded-lg border border-[#253247] bg-[#080B14] px-3 text-xs text-slate-100 focus:border-[#35D6E8] focus:outline-none"
              />
              <input
                type="password"
                placeholder="Password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="h-9 rounded-lg border border-[#253247] bg-[#080B14] px-3 text-xs text-slate-100 focus:border-[#35D6E8] focus:outline-none"
              />
              <div className="flex items-center gap-2">
                <Button size="sm" onClick={() => void handleSignIn()} disabled={busy}>
                  Sign In
                </Button>
                <Button variant="secondary" size="sm" onClick={() => void handleSignUp()} disabled={busy}>
                  Create Account
                </Button>
              </div>
              {authMessage && <p className="text-[11px] text-[#35D6E8]">{authMessage}</p>}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
