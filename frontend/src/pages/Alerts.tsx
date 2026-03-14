// pages/Alerts.tsx

import React, { useState } from 'react'
import { Alert } from '../utils/api'
import { fmtDatetime, fmtRelative } from '../utils/formatters'
import SeverityBadge from '../components/SeverityBadge'
import clsx from 'clsx'

interface Props {
  alerts: Alert[]
  total: number
  loading: boolean
  page: number
  pageSize: number
  onPageChange: (p: number) => void
  onAcknowledge: (id: number) => void
  onBlock: (ip: string) => void
}

const SEVERITY_FILTERS = ['all', 'critical', 'high', 'medium', 'low'] as const

export default function Alerts({ alerts, total, loading, page, pageSize, onPageChange, onAcknowledge, onBlock }: Props) {
  const [sevFilter, setSevFilter] = useState<string>('all')
  const [search, setSearch] = useState('')
  const [expanded, setExpanded] = useState<number | null>(null)

  const filtered = alerts.filter(a => {
    if (sevFilter !== 'all' && a.severity !== sevFilter) return false
    if (search) {
      const q = search.toLowerCase()
      return a.rule_msg.toLowerCase().includes(q) || a.src_ip.includes(q) || a.dst_ip.includes(q) || a.protocol.toLowerCase().includes(q)
    }
    return true
  })

  const totalPages = Math.ceil(total / pageSize)

  return (
    <div className="p-6 space-y-4">
      {/* Filters */}
      <div className="flex items-center gap-3 flex-wrap">
        <div className="flex gap-1 bg-surface-card border border-surface-border rounded-lg p-1">
          {SEVERITY_FILTERS.map(f => (
            <button
              key={f}
              onClick={() => setSevFilter(f)}
              className={clsx(
                'px-3 py-1 rounded-md text-xs font-medium transition-colors capitalize',
                sevFilter === f ? 'bg-surface-hover text-white' : 'text-slate-500 hover:text-slate-300'
              )}
            >
              {f}
            </button>
          ))}
        </div>
        <input
          className="input flex-1 min-w-48"
          placeholder="Search IP, signature, protocol…"
          value={search}
          onChange={e => setSearch(e.target.value)}
        />
        <span className="text-xs text-slate-500 whitespace-nowrap">{total} total</span>
      </div>

      {/* Table */}
      <div className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-surface-border">
                {['#', 'Time', 'Sev', 'Signature', 'Source', 'Destination', 'Proto', 'Status', ''].map(h => (
                  <th key={h} className="px-3 py-2.5 text-left text-[11px] font-medium text-slate-500 uppercase tracking-wider whitespace-nowrap">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={9} className="px-3 py-8 text-center text-slate-600">Loading…</td></tr>
              ) : filtered.length === 0 ? (
                <tr><td colSpan={9} className="px-3 py-8 text-center text-slate-600">No alerts match filter</td></tr>
              ) : filtered.map(a => (
                <React.Fragment key={a.id}>
                  <tr
                    className={clsx('table-row cursor-pointer', expanded === a.id && 'bg-surface-hover/80')}
                    onClick={() => setExpanded(expanded === a.id ? null : a.id)}
                  >
                    <td className="px-3 py-2 font-mono text-slate-600">{a.id}</td>
                    <td className="px-3 py-2 font-mono text-slate-500 whitespace-nowrap">{fmtDatetime(a.timestamp)}</td>
                    <td className="px-3 py-2"><SeverityBadge severity={a.severity} /></td>
                    <td className="px-3 py-2 text-slate-300 max-w-[220px] truncate">{a.rule_msg}</td>
                    <td className="px-3 py-2 font-mono text-red-400 whitespace-nowrap">
                      {a.src_ip}{a.src_port ? `:${a.src_port}` : ''}
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-400 whitespace-nowrap">
                      {a.dst_ip}{a.dst_port ? `:${a.dst_port}` : ''}
                    </td>
                    <td className="px-3 py-2">
                      <span className="font-mono text-[10px] bg-surface px-1.5 py-0.5 rounded border border-surface-border text-slate-400">
                        {a.protocol}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      {a.blocked ? (
                        <span className="text-[11px] text-red-400 font-medium">Blocked</span>
                      ) : a.acknowledged ? (
                        <span className="text-[11px] text-slate-500">Acked</span>
                      ) : (
                        <span className="text-[11px] text-amber-400 font-medium">New</span>
                      )}
                    </td>
                    <td className="px-3 py-2">
                      <div className="flex gap-1" onClick={e => e.stopPropagation()}>
                        {!a.acknowledged && (
                          <button onClick={() => onAcknowledge(a.id)} className="btn text-[10px] py-0.5 px-2">
                            Ack
                          </button>
                        )}
                        {!a.blocked && (
                          <button onClick={() => onBlock(a.src_ip)} className="btn-danger text-[10px] py-0.5 px-2">
                            Block
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                  {expanded === a.id && (
                    <tr className="bg-black/20">
                      <td colSpan={9} className="px-4 py-3">
                        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 text-[11px]">
                          <div>
                            <div className="text-slate-500 mb-0.5">SID</div>
                            <div className="font-mono text-slate-300">{a.sid ?? '—'}</div>
                          </div>
                          <div>
                            <div className="text-slate-500 mb-0.5">Classtype</div>
                            <div className="text-slate-300">{a.classtype ?? '—'}</div>
                          </div>
                          <div>
                            <div className="text-slate-500 mb-0.5">Acknowledged</div>
                            <div className="text-slate-300">{a.acknowledged_at ? fmtRelative(a.acknowledged_at) : '—'}</div>
                          </div>
                          <div>
                            <div className="text-slate-500 mb-0.5">Detected</div>
                            <div className="text-slate-300">{fmtRelative(a.timestamp)}</div>
                          </div>
                        </div>
                        {a.payload_snippet && (
                          <div className="mt-3">
                            <div className="text-[11px] text-slate-500 mb-1">Payload (hex)</div>
                            <div className="font-mono text-[11px] text-slate-400 bg-black/30 p-2 rounded break-all">
                              {a.payload_snippet}
                            </div>
                          </div>
                        )}
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              ))}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {totalPages > 1 && (
          <div className="flex items-center justify-between px-4 py-3 border-t border-surface-border">
            <span className="text-xs text-slate-500">Page {page} of {totalPages}</span>
            <div className="flex gap-2">
              <button
                className="btn text-xs"
                disabled={page <= 1}
                onClick={() => onPageChange(page - 1)}
              >
                ← Prev
              </button>
              <button
                className="btn text-xs"
                disabled={page >= totalPages}
                onClick={() => onPageChange(page + 1)}
              >
                Next →
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
