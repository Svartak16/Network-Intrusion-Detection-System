// components/Sidebar.tsx

import React from 'react'
import clsx from 'clsx'

export type Page = 'dashboard' | 'alerts' | 'traffic' | 'rules' | 'blocked' | 'response'

interface Props {
  current: Page
  onChange: (p: Page) => void
  alertCount?: number
  connected: boolean
}

const NAV: { id: Page; label: string; icon: React.ReactNode }[] = [
  {
    id: 'dashboard',
    label: 'Dashboard',
    icon: (
      <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5">
        <rect x="1" y="1" width="6" height="6" rx="1"/>
        <rect x="9" y="1" width="6" height="6" rx="1"/>
        <rect x="1" y="9" width="6" height="6" rx="1"/>
        <rect x="9" y="9" width="6" height="6" rx="1"/>
      </svg>
    ),
  },
  {
    id: 'alerts',
    label: 'Live Alerts',
    icon: (
      <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5">
        <path d="M8 1L10 6H15L11 9.5L12.5 14.5L8 11.5L3.5 14.5L5 9.5L1 6H6L8 1Z"/>
      </svg>
    ),
  },
  {
    id: 'traffic',
    label: 'Traffic',
    icon: (
      <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5">
        <polyline points="1,12 5,7 8,9 12,4 15,6"/>
      </svg>
    ),
  },
  {
    id: 'rules',
    label: 'Detection Rules',
    icon: (
      <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5">
        <path d="M2 4h12M2 8h8M2 12h5"/>
        <circle cx="13" cy="11" r="2.5"/>
        <line x1="15" y1="13" x2="16" y2="14"/>
      </svg>
    ),
  },
  {
    id: 'blocked',
    label: 'Blocked IPs',
    icon: (
      <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5">
        <circle cx="8" cy="8" r="6.5"/>
        <line x1="3.5" y1="3.5" x2="12.5" y2="12.5"/>
      </svg>
    ),
  },
  {
    id: 'response',
    label: 'Response & Logs',
    icon: (
      <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5">
        <rect x="1" y="3" width="14" height="10" rx="1.5"/>
        <path d="M4 7l2 2 4-4"/>
      </svg>
    ),
  },
]

export default function Sidebar({ current, onChange, alertCount = 0, connected }: Props) {
  return (
    <aside className="w-56 flex-shrink-0 flex flex-col bg-surface-card border-r border-surface-border h-screen">
      {/* Logo */}
      <div className="h-14 flex items-center gap-2.5 px-4 border-b border-surface-border">
        <div className="relative">
          <div className={clsx('w-2.5 h-2.5 rounded-full', connected ? 'bg-accent-green status-pulse' : 'bg-slate-600')} />
        </div>
        <div>
          <div className="text-[11px] font-semibold tracking-widest text-slate-500 uppercase">Suricata</div>
          <div className="text-sm font-semibold text-white leading-none">NIDS</div>
        </div>
      </div>

      {/* Nav */}
      <nav className="flex-1 p-2 space-y-0.5 overflow-y-auto">
        {NAV.map(item => (
          <button
            key={item.id}
            onClick={() => onChange(item.id)}
            className={clsx('nav-item w-full text-left', current === item.id && 'active')}
          >
            <span className="flex-shrink-0">{item.icon}</span>
            <span className="flex-1">{item.label}</span>
            {item.id === 'alerts' && alertCount > 0 && (
              <span className="ml-auto flex h-4 min-w-[1rem] items-center justify-center rounded-full bg-red-500/20 px-1 text-[10px] font-bold text-red-400">
                {alertCount > 99 ? '99+' : alertCount}
              </span>
            )}
          </button>
        ))}
      </nav>

      {/* Footer */}
      <div className="p-3 border-t border-surface-border">
        <div className="text-[11px] text-slate-600 font-mono">v1.0.0</div>
        <div className={clsx('text-[11px] font-mono mt-0.5', connected ? 'text-accent-green' : 'text-slate-500')}>
          {connected ? '● LIVE' : '○ CONNECTING…'}
        </div>
      </div>
    </aside>
  )
}
