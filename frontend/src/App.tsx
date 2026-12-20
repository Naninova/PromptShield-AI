import { useEffect, useState } from 'react'
import {
  Activity,
  FlaskConical,
  LayoutDashboard,
  Menu,
  Radar,
  ScanSearch,
  ScrollText,
  Settings,
  Shield,
  User,
  X,
} from 'lucide-react'
import { api } from '@/lib/api'
import { supabase } from '@/lib/supabase'
import { cn } from '@/lib/utils'
import { LogsPage } from '@/pages/LogsPage'
import { OverviewPage } from '@/pages/OverviewPage'
import { PlaygroundPage } from '@/pages/PlaygroundPage'
import { ScannerPage } from '@/pages/ScannerPage'
import { SettingsPage } from '@/pages/SettingsPage'
import { ThreatIntelPage } from '@/pages/ThreatIntelPage'

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'scanner', label: 'Prompt Scanner', icon: ScanSearch },
  { id: 'playground', label: 'Attack Playground', icon: FlaskConical },
  { id: 'intel', label: 'Threat Intelligence', icon: Radar },
  { id: 'logs', label: 'Security Logs', icon: ScrollText },
  { id: 'settings', label: 'Settings', icon: Settings },
]

export default function App() {
  const [activeTab, setActiveTab] = useState('overview')
  const [mobileOpen, setMobileOpen] = useState(false)
  const [compactMode, setCompactMode] = useState(false)
  const [online, setOnline] = useState<boolean | null>(null)
  const [userEmail, setUserEmail] = useState<string | null>(null)

  const refreshConnectionAndUser = async () => {
    try {
      const h = await api.getHealth()
      setOnline(h.status === 'healthy')
    } catch {
      setOnline(false)
    }

    if (supabase) {
      const { data } = await supabase.auth.getUser()
      setUserEmail(data.user?.email ?? null)
    }
  }

  useEffect(() => {
    void refreshConnectionAndUser()
  }, [])

  const renderPage = () => {
    switch (activeTab) {
      case 'overview':
        return <OverviewPage onNavigate={setActiveTab} />
      case 'scanner':
        return <ScannerPage />
      case 'playground':
        return <PlaygroundPage />
      case 'intel':
        return <ThreatIntelPage />
      case 'logs':
        return <LogsPage />
      case 'settings':
        return (
          <SettingsPage
            userEmail={userEmail}
            compactMode={compactMode}
            onToggleCompact={() => setCompactMode((v) => !v)}
            onAuthChanged={() => void refreshConnectionAndUser()}
          />
        )
      default:
        return <OverviewPage onNavigate={setActiveTab} />
    }
  }

  return (
    <div className="min-h-screen bg-[#080B14] text-slate-100 flex">
      {/* Soft ambient background gradient */}
      <div className="pointer-events-none fixed inset-0 bg-[radial-gradient(ellipse_at_top_right,rgba(53,214,232,0.06),transparent_45%),radial-gradient(ellipse_at_bottom_left,rgba(139,124,255,0.05),transparent_45%)]" />

      {/* Mobile Backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 backdrop-blur-xs lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Responsive Sidebar */}
      <aside
        className={cn(
          'fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-[#253247] bg-[#0E1422]/95 backdrop-blur-md transition-transform duration-200 lg:static lg:translate-x-0',
          mobileOpen ? 'translate-x-0' : '-translate-x-full',
        )}
      >
        {/* Brand Header */}
        <div className="flex items-center justify-between border-b border-[#253247] px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#35D6E8]/40 bg-[#35D6E8]/10 text-[#35D6E8]">
              <Shield className="h-4 w-4" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-tight text-slate-100">PromptShield</div>
              <div className="text-[10px] text-slate-400">AI Security Platform</div>
            </div>
          </div>
          <button
            type="button"
            className="rounded p-1 text-slate-400 hover:text-slate-100 lg:hidden"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation */}
        <nav className="flex-1 space-y-1 p-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const active = activeTab === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id)
                  setMobileOpen(false)
                }}
                className={cn(
                  'flex w-full items-center gap-3 rounded-lg px-3 py-2 text-xs font-medium transition-colors cursor-pointer',
                  active
                    ? 'border border-[#35D6E8]/30 bg-[#35D6E8]/10 text-[#35D6E8]'
                    : 'border border-transparent text-slate-400 hover:bg-[#121B2B] hover:text-slate-100',
                )}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {item.label}
              </button>
            )
          })}
        </nav>

        {/* Sidebar Footer: Connection Status & Profile */}
        <div className="space-y-2.5 border-t border-[#253247] p-4 text-xs">
          <div className="flex items-center justify-between rounded-lg border border-[#253247] bg-[#080B14] px-3 py-2">
            <span className="flex items-center gap-2 text-slate-400">
              <Activity className="h-3.5 w-3.5" />
              Gateway
            </span>
            <span className="flex items-center gap-1.5 font-medium">
              <span
                className={cn(
                  'h-2 w-2 rounded-full',
                  online === true
                    ? 'bg-[#35D399]'
                    : online === false
                      ? 'bg-[#FB7185]'
                      : 'bg-[#FBBF24]',
                )}
              />
              <span className="text-[11px] text-slate-200">
                {online === true ? 'Online' : online === false ? 'Offline' : 'Checking'}
              </span>
            </span>
          </div>

          <div className="flex items-center gap-2.5 rounded-lg border border-[#253247] bg-[#121B2B] px-3 py-2">
            <div className="flex h-7 w-7 items-center justify-center rounded-full bg-[#8B7CFF]/15 text-[#8B7CFF]">
              <User className="h-3.5 w-3.5" />
            </div>
            <div className="min-w-0">
              <div className="truncate text-xs font-medium text-slate-200">
                {userEmail ?? 'Local Analyst'}
              </div>
              <div className="text-[10px] text-slate-500">
                {userEmail ? 'Supabase Auth' : 'Workspace Mode'}
              </div>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="relative z-10 flex min-w-0 flex-1 flex-col">
        {/* Top Header Bar */}
        <header className="flex items-center justify-between border-b border-[#253247] bg-[#0E1422]/80 px-4 py-3 backdrop-blur-md sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="rounded-lg border border-[#253247] bg-[#121B2B] p-1.5 text-slate-300 lg:hidden"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>
            <span className="hidden text-xs text-slate-400 sm:inline">
              Secure Every Prompt. Protect Every Interaction.
            </span>
          </div>
          <div className="flex items-center gap-2 text-[11px] text-slate-400">
            <span className="rounded-md border border-[#253247] bg-[#121B2B] px-2.5 py-1 font-mono text-slate-300">
              Policy: 0-29 ALLOW | 30-59 WARN | 60-100 BLOCK
            </span>
          </div>
        </header>

        <main
          className={cn(
            'mx-auto w-full max-w-7xl flex-1',
            compactMode ? 'p-3 sm:p-4' : 'p-4 sm:p-6 lg:p-8',
          )}
        >
          {renderPage()}
        </main>
      </div>
    </div>
  )
}
