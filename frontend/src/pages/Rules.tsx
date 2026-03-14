// pages/Rules.tsx

import React, { useState, useEffect } from 'react'
import { api, Rule } from '../utils/api'
import { fmtRelative } from '../utils/formatters'
import SeverityBadge from '../components/SeverityBadge'
import clsx from 'clsx'

export default function Rules() {
  const [rules, setRules] = useState<Rule[]>([])
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [expanded, setExpanded] = useState<number | null>(null)
  const [toggling, setToggling] = useState<number | null>(null)

  const load = async () => {
    try {
      const data = await api.rules.list()
      setRules(data)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const toggle = async (rule: Rule) => {
    setToggling(rule.id)
    try {
      await api.rules.toggle(rule.id)
      setRules(rs => rs.map(r => r.id === rule.id ? { ...r, enabled: !r.enabled } : r))
    } finally {
      setToggling(null)
    }
  }

  const filtered = rules.filter(r => {
    if (!search) return true
    const q = search.toLowerCase()
    return r.msg.toLowerCase().includes(q) || String(r.sid).includes(q) || (r.classtype ?? '').includes(q)
  })

  const active = rules.filter(r => r.enabled).length

  return (
    <div className="p-6 space-y-4">
      {/* Header */}
      <div className="flex items-center gap-3 flex-wrap">
        <div className="flex items-center gap-2 bg-surface-card border border-surface-border rounded-lg px-3 py-2">
          <div className="w-2 h-2 rounded-full bg-accent-green" />
          <span className="text-xs text-slate-300">{active} active</span>
          <span className="text-xs text-slate-600">/</span>
          <span className="text-xs text-slate-500">{rules.length} total</span>
        </div>
        <input
          className="input flex-1 min-w-48"
          placeholder="Search by SID, message, classtype…"
          value={search}
          onChange={e => setSearch(e.target.value)}
        />
        <button className="btn text-xs" onClick={() => Promise.all(rules.filter(r => !r.enabled).map(r => toggle(r)))}>
          Enable all
        </button>
      </div>

      {/* Rules list */}
      {loading ? (
        <div className="card p-8 text-center text-slate-600">Loading rules…</div>
      ) : (
        <div className="card overflow-hidden">
          {filtered.map((rule, i) => (
            <div key={rule.id} className={clsx('border-b border-surface-border last:border-b-0', !rule.enabled && 'opacity-50')}>
              {/* Row */}
              <div
                className="flex items-start gap-3 px-4 py-3 hover:bg-surface-hover/40 cursor-pointer transition-colors"
                onClick={() => setExpanded(expanded === rule.id ? null : rule.id)}
              >
                {/* Toggle */}
                <div className="flex-shrink-0 pt-0.5" onClick={e => { e.stopPropagation(); toggle(rule) }}>
                  <div className={clsx(
                    'relative w-9 h-5 rounded-full transition-colors cursor-pointer',
                    rule.enabled ? 'bg-accent-green/30 border border-accent-green/50' : 'bg-slate-800 border border-slate-700'
                  )}>
                    <div className={clsx(
                      'absolute top-0.5 w-4 h-4 rounded-full transition-transform bg-white shadow-sm',
                      rule.enabled ? 'translate-x-4 bg-accent-green' : 'translate-x-0.5 bg-slate-500'
                    )} />
                    {toggling === rule.id && (
                      <div className="absolute inset-0 rounded-full bg-white/5 animate-pulse" />
                    )}
                  </div>
                </div>

                {/* Content */}
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-mono text-[11px] text-slate-600 flex-shrink-0">SID:{rule.sid}</span>
                    <span className="text-sm text-slate-200 font-medium truncate">{rule.msg}</span>
                    {rule.severity && <SeverityBadge severity={rule.severity} />}
                  </div>
                  <div className="flex items-center gap-3 mt-1 flex-wrap">
                    {rule.classtype && (
                      <span className="text-[11px] text-slate-500">{rule.classtype}</span>
                    )}
                    {rule.protocol && (
                      <span className="font-mono text-[10px] bg-surface px-1.5 py-0.5 rounded border border-surface-border text-slate-400">
                        {rule.protocol.toUpperCase()}
                      </span>
                    )}
                    {rule.source_file && (
                      <span className="text-[11px] text-slate-600">{rule.source_file}</span>
                    )}
                  </div>
                </div>

                {/* Hit count */}
                <div className="flex-shrink-0 text-right">
                  <div className={clsx('text-sm font-semibold tabular-nums', rule.hit_count > 0 ? 'text-amber-400' : 'text-slate-700')}>
                    {rule.hit_count}
                  </div>
                  <div className="text-[10px] text-slate-600">hits</div>
                </div>

                {/* Expand chevron */}
                <div className={clsx('flex-shrink-0 text-slate-600 transition-transform', expanded === rule.id && 'rotate-180')}>
                  <svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.5">
                    <polyline points="2,4 6,8 10,4"/>
                  </svg>
                </div>
              </div>

              {/* Expanded: raw rule */}
              {expanded === rule.id && (
                <div className="px-4 pb-3 pt-0 border-t border-surface-border/50 bg-black/20">
                  <div className="text-[11px] text-slate-500 mb-1.5 mt-2">Raw rule</div>
                  <pre className="terminal text-[11px] text-slate-400 bg-black/30 p-3 rounded overflow-x-auto whitespace-pre-wrap break-all">
                    {rule.raw}
                  </pre>
                  {rule.last_hit && (
                    <div className="text-[11px] text-slate-500 mt-2">
                      Last triggered: {fmtRelative(rule.last_hit)}
                    </div>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
