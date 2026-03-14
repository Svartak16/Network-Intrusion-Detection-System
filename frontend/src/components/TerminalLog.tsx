// components/TerminalLog.tsx

import React, { useEffect, useRef } from 'react'
import clsx from 'clsx'

export interface LogLine {
  ts: string
  level: 'info' | 'warn' | 'error' | 'ok' | 'debug'
  msg: string
}

interface Props {
  lines: LogLine[]
  maxHeight?: string
  autoScroll?: boolean
}

const LEVEL_COLOR: Record<string, string> = {
  info:  'text-slate-400',
  warn:  'text-amber-400',
  error: 'text-red-400',
  ok:    'text-green-400',
  debug: 'text-slate-600',
}

const LEVEL_TAG: Record<string, string> = {
  info:  'INFO ',
  warn:  'WARN ',
  error: 'ERROR',
  ok:    'OK   ',
  debug: 'DEBUG',
}

export default function TerminalLog({ lines, maxHeight = '240px', autoScroll = true }: Props) {
  const bottomRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (autoScroll) bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [lines, autoScroll])

  return (
    <div
      className="terminal bg-black/40 border border-surface-border rounded-lg p-3 overflow-y-auto"
      style={{ maxHeight }}
    >
      {lines.map((line, i) => (
        <div key={i} className="flex gap-2 leading-relaxed">
          <span className="text-slate-600 select-none flex-shrink-0">{line.ts}</span>
          <span className={clsx('flex-shrink-0 font-semibold', LEVEL_COLOR[line.level])}>
            [{LEVEL_TAG[line.level]}]
          </span>
          <span className={clsx(LEVEL_COLOR[line.level])}>{line.msg}</span>
        </div>
      ))}
      <div ref={bottomRef} />
      <span className="text-accent-green cursor">█</span>
    </div>
  )
}
