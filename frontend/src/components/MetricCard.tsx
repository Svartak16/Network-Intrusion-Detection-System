// components/MetricCard.tsx

import React from 'react'
import clsx from 'clsx'

interface Props {
  label: string
  value: string | number
  sub?: string
  accent?: 'green' | 'red' | 'amber' | 'blue' | 'default'
  pulse?: boolean
}

const ACCENT_MAP = {
  green:   'text-accent-green',
  red:     'text-accent-red',
  amber:   'text-accent-amber',
  blue:    'text-accent-blue',
  default: 'text-white',
}

export default function MetricCard({ label, value, sub, accent = 'default', pulse }: Props) {
  return (
    <div className="card p-4">
      <div className="text-[11px] font-medium uppercase tracking-widest text-slate-500 mb-1.5">{label}</div>
      <div className={clsx('text-2xl font-semibold tabular-nums leading-none', ACCENT_MAP[accent], pulse && 'animate-pulse-fast')}>
        {value}
      </div>
      {sub && <div className="text-[11px] text-slate-500 mt-1">{sub}</div>}
    </div>
  )
}
