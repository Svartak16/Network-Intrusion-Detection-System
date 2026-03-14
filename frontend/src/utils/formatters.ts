// utils/formatters.ts

import { formatDistanceToNow, format } from 'date-fns'

export function fmtTimestamp(iso: string): string {
  try {
    return format(new Date(iso), 'HH:mm:ss')
  } catch {
    return iso
  }
}

export function fmtDatetime(iso: string): string {
  try {
    return format(new Date(iso), 'MMM d, HH:mm:ss')
  } catch {
    return iso
  }
}

export function fmtRelative(iso: string): string {
  try {
    return formatDistanceToNow(new Date(iso), { addSuffix: true })
  } catch {
    return iso
  }
}

export function fmtBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B/s`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB/s`
  return `${(bytes / 1024 / 1024).toFixed(2)} MB/s`
}

export function fmtNumber(n: number): string {
  return new Intl.NumberFormat().format(Math.round(n))
}

export function fmtUptime(seconds: number): string {
  const h = Math.floor(seconds / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  const s = Math.floor(seconds % 60)
  if (h > 0) return `${h}h ${m}m`
  if (m > 0) return `${m}m ${s}s`
  return `${s}s`
}

export function severityColor(sev: string): string {
  switch (sev) {
    case 'critical': return '#ef4444'
    case 'high':     return '#f97316'
    case 'medium':   return '#f59e0b'
    case 'low':      return '#22c55e'
    default:         return '#64748b'
  }
}

export function severityOrder(sev: string): number {
  return { critical: 0, high: 1, medium: 2, low: 3 }[sev] ?? 99
}
