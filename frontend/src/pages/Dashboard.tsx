// pages/Dashboard.tsx

import React, { useMemo } from 'react'
import {
  AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer,
  BarChart, Bar, PieChart, Pie, Cell, Legend,
} from 'recharts'
import MetricCard from '../components/MetricCard'
import { Metrics, Alert } from '../utils/api'
import { MetricsHistory } from '../hooks/useMetrics'
import { fmtBytes, fmtNumber, fmtUptime, fmtTimestamp, severityColor } from '../utils/formatters'
import SeverityBadge from '../components/SeverityBadge'
import { api } from '../utils/api'

interface Props {
  metrics: Metrics | null
  history: MetricsHistory
  recentAlerts: Alert[]
  onSimulate: (type: string) => void
}

const TOOLTIP_STYLE = {
  backgroundColor: '#161b27',
  border: '1px solid #1e2638',
  borderRadius: 6,
  fontSize: 12,
  color: '#e2e8f0',
}

const SEV_COLORS: Record<string, string> = {
  critical: '#ef4444',
  high:     '#f97316',
  medium:   '#f59e0b',
  low:      '#22c55e',
}

export default function Dashboard({ metrics, history, recentAlerts, onSimulate }: Props) {
  const timelineData = useMemo(() =>
    history.labels.map((label, i) => ({
      time: label,
      pps: Math.round(history.pps[i]),
      alerts: history.alertRate[i],
    })),
    [history]
  )

  const sevPieData = useMemo(() => {
    if (!metrics?.severity_counts) return []
    return Object.entries(metrics.severity_counts)
      .filter(([, v]) => v > 0)
      .map(([k, v]) => ({ name: k, value: v, color: SEV_COLORS[k] ?? '#64748b' }))
  }, [metrics])

  const topIPs = metrics?.top_src_ips?.slice(0, 8) ?? []
  const maxCount = topIPs[0]?.count ?? 1

  return (
    <div className="p-6 space-y-5">
      {/* Metrics row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          label="Packets / sec"
          value={fmtNumber(metrics?.packets_per_sec ?? 0)}
          sub="live capture"
          accent="blue"
        />
        <MetricCard
          label="Alerts (total)"
          value={fmtNumber(metrics?.alerts_total ?? 0)}
          sub={`${fmtNumber(metrics?.alerts_last_hour ?? 0)} last hour`}
          accent={(metrics?.alerts_last_hour ?? 0) > 10 ? 'red' : 'default'}
          pulse={(metrics?.alerts_last_hour ?? 0) > 10}
        />
        <MetricCard
          label="Blocked IPs"
          value={fmtNumber(metrics?.blocked_total ?? 0)}
          sub="firewall rules active"
          accent="amber"
        />
        <MetricCard
          label="Uptime"
          value={fmtUptime(metrics?.uptime_seconds ?? 0)}
          sub={`${metrics?.rules_active ?? 0} rules active`}
          accent="green"
        />
      </div>

      {/* Traffic timeline */}
      <div className="card p-4">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-white">Live Traffic &amp; Alert Timeline</h3>
          <div className="flex gap-4 text-[11px] text-slate-500">
            <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-blue-500 inline-block" />Packets/s</span>
            <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-red-500 inline-block" />Alerts</span>
          </div>
        </div>
        <ResponsiveContainer width="100%" height={160}>
          <AreaChart data={timelineData} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
            <defs>
              <linearGradient id="gradPps" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.25}/>
                <stop offset="100%" stopColor="#3b82f6" stopOpacity={0}/>
              </linearGradient>
              <linearGradient id="gradAlerts" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#ef4444" stopOpacity={0.35}/>
                <stop offset="100%" stopColor="#ef4444" stopOpacity={0}/>
              </linearGradient>
            </defs>
            <XAxis dataKey="time" tick={{ fontSize: 10, fill: '#64748b' }} tickLine={false} interval={9} />
            <YAxis yAxisId="pps" tick={{ fontSize: 10, fill: '#64748b' }} tickLine={false} axisLine={false} />
            <YAxis yAxisId="alerts" orientation="right" tick={{ fontSize: 10, fill: '#ef4444' }} tickLine={false} axisLine={false} width={30} />
            <Tooltip contentStyle={TOOLTIP_STYLE} labelStyle={{ color: '#94a3b8' }} />
            <Area yAxisId="pps" type="monotone" dataKey="pps" stroke="#3b82f6" fill="url(#gradPps)" strokeWidth={1.5} dot={false} name="Packets/s" />
            <Area yAxisId="alerts" type="monotone" dataKey="alerts" stroke="#ef4444" fill="url(#gradAlerts)" strokeWidth={1.5} dot={false} name="Alerts" />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Severity breakdown */}
        <div className="card p-4">
          <h3 className="text-sm font-semibold text-white mb-3">Alert Severity</h3>
          {sevPieData.length === 0 ? (
            <div className="flex items-center justify-center h-32 text-slate-600 text-sm">No alerts yet</div>
          ) : (
            <ResponsiveContainer width="100%" height={160}>
              <PieChart>
                <Pie data={sevPieData} cx="50%" cy="50%" innerRadius={40} outerRadius={65} dataKey="value" strokeWidth={0}>
                  {sevPieData.map((entry, i) => (
                    <Cell key={i} fill={entry.color} />
                  ))}
                </Pie>
                <Legend
                  formatter={(value) => <span style={{ fontSize: 11, color: '#94a3b8' }}>{value}</span>}
                  iconSize={8}
                />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>

        {/* Top attacker IPs */}
        <div className="card p-4 col-span-2">
          <h3 className="text-sm font-semibold text-white mb-3">Top Source IPs</h3>
          {topIPs.length === 0 ? (
            <div className="flex items-center justify-center h-32 text-slate-600 text-sm">No data yet</div>
          ) : (
            <div className="space-y-2">
              {topIPs.map(({ ip, count }) => (
                <div key={ip} className="flex items-center gap-3">
                  <span className="font-mono text-xs text-slate-400 w-36 flex-shrink-0">{ip}</span>
                  <div className="flex-1 h-1.5 bg-surface rounded-full overflow-hidden">
                    <div
                      className="h-full bg-accent-red rounded-full transition-all duration-500"
                      style={{ width: `${(count / maxCount) * 100}%` }}
                    />
                  </div>
                  <span className="text-xs text-slate-500 w-10 text-right tabular-nums">{count}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Recent alerts */}
      <div className="card">
        <div className="flex items-center justify-between px-4 py-3 border-b border-surface-border">
          <h3 className="text-sm font-semibold text-white">Recent Alerts</h3>
          <span className="text-xs text-slate-500">{recentAlerts.length} shown</span>
        </div>
        <div className="overflow-x-auto">
          {recentAlerts.length === 0 ? (
            <div className="flex items-center justify-center h-24 text-slate-600 text-sm">No alerts — system monitoring</div>
          ) : (
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-surface-border">
                  {['Time', 'Severity', 'Signature', 'Source IP', 'Dst Port', 'Proto'].map(h => (
                    <th key={h} className="px-3 py-2 text-left text-[11px] font-medium text-slate-500 uppercase tracking-wider whitespace-nowrap">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {recentAlerts.slice(0, 8).map(a => (
                  <tr key={a.id} className="table-row animate-fade-in">
                    <td className="px-3 py-2 font-mono text-slate-500">{fmtTimestamp(a.timestamp)}</td>
                    <td className="px-3 py-2"><SeverityBadge severity={a.severity} /></td>
                    <td className="px-3 py-2 text-slate-300 max-w-[260px] truncate">{a.rule_msg}</td>
                    <td className="px-3 py-2 font-mono text-red-400">{a.src_ip}</td>
                    <td className="px-3 py-2 font-mono text-slate-400">{a.dst_port ?? '—'}</td>
                    <td className="px-3 py-2">
                      <span className="font-mono text-[10px] bg-surface px-1.5 py-0.5 rounded border border-surface-border text-slate-400">
                        {a.protocol}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Simulate attacks */}
      <div className="card p-4">
        <h3 className="text-sm font-semibold text-white mb-3">Attack Simulation</h3>
        <p className="text-xs text-slate-500 mb-3">Inject synthetic attack traffic to test detection rules and response mechanisms.</p>
        <div className="flex flex-wrap gap-2">
          {(['scan', 'brute', 'malware', 'dos', 'exploit'] as const).map(type => (
            <button key={type} onClick={() => onSimulate(type)} className="btn text-xs capitalize">
              {type}
            </button>
          ))}
          <button onClick={() => onSimulate('full')} className="btn-danger text-xs">
            Full Attack Wave
          </button>
        </div>
      </div>
    </div>
  )
}
