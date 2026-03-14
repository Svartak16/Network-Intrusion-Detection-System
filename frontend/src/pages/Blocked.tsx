// pages/Blocked.tsx

import React, { useState, useEffect } from 'react'
import { api, BlockedIP } from '../utils/api'
import { fmtDatetime, fmtRelative } from '../utils/formatters'
import clsx from 'clsx'

interface Props {
  onBlock?: (ip: string) => void
}

export default function Blocked({ onBlock }: Props) {
  const [blocked, setBlocked] = useState<BlockedIP[]>([])
  const [loading, setLoading] = useState(true)
  const [unblocking, setUnblocking] = useState<string | null>(null)
  const [manualIP, setManualIP] = useState('')
  const [manualReason, setManualReason] = useState('')
  const [addError, setAddError] = useState('')

  const load = async () => {
    try {
      const data = await api.blocked.list()
      setBlocked(data)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const unblock = async (ip: string) => {
    setUnblocking(ip)
    try {
      await api.blocked.unblock(ip)
      setBlocked(bs => bs.filter(b => b.ip !== ip))
    } finally {
      setUnblocking(null)
    }
  }

  const addBlock = async () => {
    if (!manualIP.match(/^\d{1,3}(\.\d{1,3}){3}$/)) {
      setAddError('Invalid IPv4 address')
      return
    }
    setAddError('')
    try {
      const row = await api.blocked.block(manualIP, manualReason || 'Manual block')
      setBlocked(bs => [row, ...bs])
      setManualIP('')
      setManualReason('')
    } catch (e) {
      setAddError(String(e))
    }
  }

  return (
    <div className="p-6 space-y-4">
      {/* Manual block form */}
      <div className="card p-4">
        <h3 className="text-sm font-semibold text-white mb-3">Manual IP Block</h3>
        <div className="flex gap-2 flex-wrap">
          <input
            className="input w-48"
            placeholder="IP address (e.g. 1.2.3.4)"
            value={manualIP}
            onChange={e => setManualIP(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && addBlock()}
          />
          <input
            className="input flex-1 min-w-48"
            placeholder="Reason (optional)"
            value={manualReason}
            onChange={e => setManualReason(e.target.value)}
          />
          <button className="btn-danger" onClick={addBlock}>
            Block IP
          </button>
        </div>
        {addError && <p className="text-xs text-red-400 mt-2">{addError}</p>}
      </div>

      {/* Blocked list */}
      <div className="card overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-surface-border">
          <h3 className="text-sm font-semibold text-white">Blocked IPs</h3>
          <span className="text-xs text-slate-500">{blocked.length} blocked</span>
        </div>

        {loading ? (
          <div className="p-8 text-center text-slate-600">Loading…</div>
        ) : blocked.length === 0 ? (
          <div className="p-8 text-center text-slate-600">No IPs are currently blocked</div>
        ) : (
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-surface-border">
                {['IP Address', 'Reason', 'Blocked At', 'Expires', 'Source', 'Alerts', ''].map(h => (
                  <th key={h} className="px-4 py-2.5 text-left text-[11px] font-medium text-slate-500 uppercase tracking-wider whitespace-nowrap">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {blocked.map(b => (
                <tr key={b.id} className="table-row">
                  <td className="px-4 py-3 font-mono text-red-400 font-semibold">{b.ip}</td>
                  <td className="px-4 py-3 text-slate-400 max-w-[240px] truncate">{b.reason ?? '—'}</td>
                  <td className="px-4 py-3 text-slate-500 whitespace-nowrap">{fmtDatetime(b.blocked_at)}</td>
                  <td className="px-4 py-3 text-slate-500 whitespace-nowrap">
                    {b.expires_at ? fmtRelative(b.expires_at) : <span className="text-amber-400">Permanent</span>}
                  </td>
                  <td className="px-4 py-3">
                    <span className={clsx(
                      'text-[11px] px-1.5 py-0.5 rounded font-medium',
                      b.manual ? 'bg-blue-950 text-blue-400' : 'bg-red-950 text-red-400'
                    )}>
                      {b.manual ? 'Manual' : 'Auto'}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-slate-400 tabular-nums">{b.alert_count}</td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => unblock(b.ip)}
                      disabled={unblocking === b.ip}
                      className="btn text-[11px] py-0.5 px-2"
                    >
                      {unblocking === b.ip ? '…' : 'Unblock'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
