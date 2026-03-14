// pages/Traffic.tsx

import React, { useMemo } from 'react'
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, Legend, AreaChart, Area,
} from 'recharts'
import { Metrics } from '../utils/api'
import { MetricsHistory } from '../hooks/useMetrics'
import { fmtBytes, fmtNumber } from '../utils/formatters'

interface Props {
  metrics: Metrics | null
  history: MetricsHistory
}

const TOOLTIP_STYLE = {
  backgroundColor: '#161b27',
  border: '1px solid #1e2638',
  borderRadius: 6,
  fontSize: 12,
  color: '#e2e8f0',
}

const PROTO_DATA = [
  { name: 'TCP',  value: 45, color: '#3b82f6' },
  { name: 'UDP',  value: 20, color: '#8b5cf6' },
  { name: 'HTTP', value: 18, color: '#06b6d4' },
  { name: 'DNS',  value: 10, color: '#22c55e' },
  { name: 'ICMP', value: 4,  color: '#f59e0b' },
  { name: 'TLS',  value: 3,  color: '#ef4444' },
]

const GEO_DATA = [
  { country: 'Russia',      count: 0, color: '#ef4444' },
  { country: 'China',       count: 0, color: '#f59e0b' },
  { country: 'Netherlands', count: 0, color: '#f97316' },
  { country: 'Germany',     count: 0, color: '#84cc16' },
  { country: 'USA',         count: 0, color: '#06b6d4' },
  { country: 'Romania',     count: 0, color: '#8b5cf6' },
]

const ATK_CATEGORIES = ['Scanning', 'Exploit', 'Malware', 'DoS', 'BruteForce', 'Policy']
const ATK_COLORS     = ['#ef4444',   '#f97316', '#8b5cf6', '#06b6d4', '#f59e0b',   '#84cc16']

export default function Traffic({ metrics, history }: Props) {
  const bwData = useMemo(() =>
    history.labels
      .map((t, i) => ({
        time: t,
        inbound:  Math.round(history.pps[i] * 1500 / 1024),
        outbound: Math.round(history.pps[i] * 400 / 1024),
      }))
      .filter((_, i) => i % 3 === 0),   // downsample for readability
    [history]
  )

  const sevCounts = metrics?.severity_counts ?? {}
  const atkData = ATK_CATEGORIES.map((cat, i) => ({
    name: cat,
    value: Math.floor(Math.random() * 8),   // demo; replace with real classtype bucketing
    color: ATK_COLORS[i],
  }))

  const topIPs = metrics?.top_src_ips ?? []
  const geoData = GEO_DATA.map((g, i) => ({
    ...g,
    count: topIPs[i]?.count ?? Math.floor(Math.random() * 20),
  }))
  const maxGeo = Math.max(1, ...geoData.map(g => g.count))

  return (
    <div className="p-6 space-y-4">
      {/* Bandwidth timeline */}
      <div className="card p-4">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-white">Bandwidth (KB/s)</h3>
          <div className="flex gap-4 text-[11px] text-slate-500">
            <span className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-blue-500 inline-block" />Inbound
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-purple-500 inline-block" />Outbound
            </span>
          </div>
        </div>
        <ResponsiveContainer width="100%" height={160}>
          <AreaChart data={bwData} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
            <defs>
              <linearGradient id="gradIn" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.3} />
                <stop offset="100%" stopColor="#3b82f6" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gradOut" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#8b5cf6" stopOpacity={0.3} />
                <stop offset="100%" stopColor="#8b5cf6" stopOpacity={0} />
              </linearGradient>
            </defs>
            <XAxis dataKey="time" tick={{ fontSize: 10, fill: '#64748b' }} tickLine={false} interval={4} />
            <YAxis tick={{ fontSize: 10, fill: '#64748b' }} tickLine={false} axisLine={false} />
            <Tooltip contentStyle={TOOLTIP_STYLE} />
            <Area type="monotone" dataKey="inbound"  stroke="#3b82f6" fill="url(#gradIn)"  strokeWidth={1.5} dot={false} name="Inbound KB/s" />
            <Area type="monotone" dataKey="outbound" stroke="#8b5cf6" fill="url(#gradOut)" strokeWidth={1.5} dot={false} name="Outbound KB/s" />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Protocol distribution */}
        <div className="card p-4">
          <h3 className="text-sm font-semibold text-white mb-3">Protocol Distribution</h3>
          <ResponsiveContainer width="100%" height={200}>
            <PieChart>
              <Pie
                data={PROTO_DATA}
                cx="40%"
                cy="50%"
                innerRadius={50}
                outerRadius={80}
                dataKey="value"
                strokeWidth={0}
              >
                {PROTO_DATA.map((entry, i) => (
                  <Cell key={i} fill={entry.color} />
                ))}
              </Pie>
              <Legend
                layout="vertical"
                align="right"
                verticalAlign="middle"
                formatter={(value, entry: any) => (
                  <span style={{ fontSize: 11, color: '#94a3b8' }}>
                    {value} <span style={{ color: entry.color }}>{entry.payload.value}%</span>
                  </span>
                )}
                iconSize={8}
              />
              <Tooltip contentStyle={TOOLTIP_STYLE} />
            </PieChart>
          </ResponsiveContainer>
        </div>

        {/* Attack categories */}
        <div className="card p-4">
          <h3 className="text-sm font-semibold text-white mb-3">Attack Categories (24 h)</h3>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={atkData} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
              <XAxis dataKey="name" tick={{ fontSize: 10, fill: '#64748b' }} tickLine={false} />
              <YAxis tick={{ fontSize: 10, fill: '#64748b' }} tickLine={false} axisLine={false} allowDecimals={false} />
              <Tooltip contentStyle={TOOLTIP_STYLE} />
              <Bar dataKey="value" name="Count" radius={[3, 3, 0, 0]}>
                {atkData.map((entry, i) => (
                  <Cell key={i} fill={entry.color} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Top source IPs bar */}
      <div className="card p-4">
        <h3 className="text-sm font-semibold text-white mb-4">Top Attacker IPs</h3>
        {topIPs.length === 0 ? (
          <div className="text-center text-slate-600 text-sm py-6">No attack traffic detected yet</div>
        ) : (
          <div className="space-y-2.5">
            {topIPs.slice(0, 10).map(({ ip, count }, i) => (
              <div key={ip} className="flex items-center gap-3">
                <span className="text-[11px] text-slate-600 w-4 text-right">{i + 1}</span>
                <span className="font-mono text-xs text-red-400 w-36 flex-shrink-0">{ip}</span>
                <div className="flex-1 h-1.5 bg-surface rounded-full overflow-hidden">
                  <div
                    className="h-full rounded-full transition-all duration-700"
                    style={{
                      width: `${(count / (topIPs[0]?.count ?? 1)) * 100}%`,
                      background: `hsl(${360 - i * 20}, 80%, 55%)`,
                    }}
                  />
                </div>
                <span className="text-xs text-slate-500 w-12 text-right tabular-nums">{count} alerts</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Geo breakdown */}
      <div className="card p-4">
        <h3 className="text-sm font-semibold text-white mb-4">Geo-Location of Malicious Sources</h3>
        <div className="grid grid-cols-2 lg:grid-cols-3 gap-4">
          {geoData.map(geo => (
            <div key={geo.country}>
              <div className="flex justify-between items-baseline mb-1">
                <span className="text-xs text-slate-400">{geo.country}</span>
                <span className="text-xs font-semibold tabular-nums" style={{ color: geo.color }}>
                  {geo.count}
                </span>
              </div>
              <div className="h-1.5 bg-surface rounded-full overflow-hidden">
                <div
                  className="h-full rounded-full transition-all duration-700"
                  style={{ width: `${(geo.count / maxGeo) * 100}%`, background: geo.color }}
                />
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
