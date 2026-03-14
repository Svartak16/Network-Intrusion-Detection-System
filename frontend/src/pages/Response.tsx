// pages/Response.tsx

import React, { useState, useEffect, useRef } from 'react'
import { api } from '../utils/api'
import TerminalLog, { LogLine } from '../components/TerminalLog'
import { fmtDatetime } from '../utils/formatters'
import clsx from 'clsx'

interface Props {
  liveLogLines: LogLine[]
}

const RESPONSE_RULES = [
  { id: 'auto_block',  label: 'Auto-block critical threats',    desc: 'Instantly push iptables rule for critical-severity alerts', default: true },
  { id: 'auto_alert',  label: 'Send alert notifications',       desc: 'POST to configured webhook URL on high+ severity events',  default: true },
  { id: 'auto_log',    label: 'Log all events to SIEM',         desc: 'Forward events to configured syslog / SIEM endpoint',      default: true },
  { id: 'rate_limit',  label: 'Rate-limit suspicious IPs',      desc: 'Apply tc rate shaping before hard block threshold',        default: false },
  { id: 'scan_isolate',label: 'Isolate scanning sources',       desc: 'Redirect scan traffic to honeypot network',                default: false },
]

const ATTACK_TYPES = [
  { id: 'scan',    label: 'Port Scan',     color: 'text-amber-400' },
  { id: 'brute',   label: 'Brute Force',   color: 'text-orange-400' },
  { id: 'malware', label: 'Malware / C2',  color: 'text-red-400' },
  { id: 'dos',     label: 'DoS Flood',     color: 'text-red-500' },
  { id: 'exploit', label: 'Exploit',       color: 'text-purple-400' },
  { id: 'full',    label: 'Full Wave',     color: 'text-red-600' },
] as const

export default function Response({ liveLogLines }: Props) {
  const [settings, setSettings] = useState<Record<string, boolean>>(
    Object.fromEntries(RESPONSE_RULES.map(r => [r.id, r.default]))
  )
  const [threshold, setThreshold] = useState(3)
  const [simulating, setSimulating] = useState<string | null>(null)
  const [simResult, setSimResult] = useState<string | null>(null)

  const toggle = (id: string) => setSettings(s => ({ ...s, [id]: !s[id] }))

  const simulate = async (type: string) => {
    setSimulating(type)
    setSimResult(null)
    try {
      await api.simulate.attack(type as any)
      setSimResult(`✓ ${type} attack injected — check Live Alerts`)
    } catch (e) {
      setSimResult(`Error: ${String(e)}`)
    } finally {
      setSimulating(null)
      setTimeout(() => setSimResult(null), 4000)
    }
  }

  return (
    <div className="p-6 space-y-4">
      {/* Auto-response settings */}
      <div className="card p-4">
        <h3 className="text-sm font-semibold text-white mb-4">Auto-Response Configuration</h3>
        <div className="space-y-3">
          {RESPONSE_RULES.map(rule => (
            <div key={rule.id} className="flex items-start gap-3">
              <button
                onClick={() => toggle(rule.id)}
                className={clsx(
                  'relative flex-shrink-0 mt-0.5 w-9 h-5 rounded-full transition-colors border',
                  settings[rule.id]
                    ? 'bg-accent-green/20 border-accent-green/50'
                    : 'bg-slate-800 border-slate-700'
                )}
              >
                <div className={clsx(
                  'absolute top-0.5 w-4 h-4 rounded-full transition-transform shadow-sm',
                  settings[rule.id] ? 'translate-x-4 bg-accent-green' : 'translate-x-0.5 bg-slate-500'
                )} />
              </button>
              <div>
                <div className="text-sm text-slate-200 font-medium">{rule.label}</div>
                <div className="text-[11px] text-slate-500 mt-0.5">{rule.desc}</div>
              </div>
            </div>
          ))}
        </div>

        <div className="mt-4 pt-4 border-t border-surface-border">
          <div className="flex items-center gap-3">
            <label className="text-sm text-slate-300 flex-shrink-0">Block threshold</label>
            <input
              type="range"
              min={1}
              max={20}
              step={1}
              value={threshold}
              onChange={e => setThreshold(Number(e.target.value))}
              className="flex-1 accent-accent-blue"
            />
            <span className="text-sm font-semibold text-white w-16 text-right tabular-nums">
              {threshold} alert{threshold !== 1 ? 's' : ''}
            </span>
          </div>
          <div className="text-[11px] text-slate-500 mt-1">
            Auto-block fires after this many alerts from the same source within 60 seconds.
          </div>
        </div>
      </div>

      {/* Incident simulation */}
      <div className="card p-4">
        <h3 className="text-sm font-semibold text-white mb-1">Attack Simulation</h3>
        <p className="text-xs text-slate-500 mb-4">
          Inject synthetic attack traffic to verify detection rules and response pipelines.
        </p>
        <div className="grid grid-cols-3 lg:grid-cols-6 gap-2 mb-3">
          {ATTACK_TYPES.map(atk => (
            <button
              key={atk.id}
              onClick={() => simulate(atk.id)}
              disabled={!!simulating}
              className={clsx(
                'btn text-xs justify-center',
                atk.id === 'full' && 'btn-danger col-span-1',
                simulating === atk.id && 'opacity-50'
              )}
            >
              {simulating === atk.id ? '…' : atk.label}
            </button>
          ))}
        </div>
        {simResult && (
          <div className={clsx(
            'text-xs px-3 py-2 rounded-md border',
            simResult.startsWith('✓')
              ? 'text-green-400 bg-green-950/50 border-green-900/50'
              : 'text-red-400 bg-red-950/50 border-red-900/50'
          )}>
            {simResult}
          </div>
        )}
      </div>

      {/* Response playbook */}
      <div className="card p-4">
        <h3 className="text-sm font-semibold text-white mb-3">Response Playbooks</h3>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
          {[
            {
              title: 'Port Scan Response',
              steps: ['Detect SYN sweep (>20 pkts/10s)', 'Log source IP and timestamp', 'Rate-limit source traffic', 'Block if sustained >60s', 'Alert SOC via webhook'],
              color: 'border-amber-900/50 bg-amber-950/20',
            },
            {
              title: 'Malware / C2 Response',
              steps: ['Detect C2 beacon pattern', 'Immediately block source IP', 'Isolate affected host', 'Capture full packet dump', 'Escalate to incident team'],
              color: 'border-red-900/50 bg-red-950/20',
            },
            {
              title: 'DoS Flood Response',
              steps: ['Detect traffic anomaly (>1k pps)', 'Enable rate limiting via tc', 'Activate uplink scrubbing', 'Block top-N flood sources', 'Notify network team'],
              color: 'border-blue-900/50 bg-blue-950/20',
            },
          ].map(pb => (
            <div key={pb.title} className={clsx('rounded-lg border p-3', pb.color)}>
              <div className="text-xs font-semibold text-white mb-2">{pb.title}</div>
              <ol className="space-y-1">
                {pb.steps.map((step, i) => (
                  <li key={i} className="flex items-start gap-2 text-[11px] text-slate-400">
                    <span className="flex-shrink-0 w-4 text-slate-600 tabular-nums">{i + 1}.</span>
                    <span>{step}</span>
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </div>
      </div>

      {/* Live system log */}
      <div className="card p-4">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-white">System Event Log</h3>
          <span className="text-[11px] font-mono text-slate-600">{liveLogLines.length} lines</span>
        </div>
        <TerminalLog lines={liveLogLines} maxHeight="320px" />
      </div>
    </div>
  )
}
