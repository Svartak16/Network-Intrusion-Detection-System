// components/SeverityBadge.tsx

import React from 'react'
import clsx from 'clsx'

interface Props {
  severity: string
  className?: string
}

const MAP: Record<string, string> = {
  critical: 'badge-critical',
  high:     'badge-high',
  medium:   'badge-medium',
  low:      'badge-low',
}

export default function SeverityBadge({ severity, className }: Props) {
  return (
    <span className={clsx(MAP[severity] ?? 'badge-low', className)}>
      {severity}
    </span>
  )
}
