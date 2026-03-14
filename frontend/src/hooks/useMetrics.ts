// hooks/useMetrics.ts

import { useState, useEffect, useRef } from 'react'
import { api, Metrics } from '../utils/api'

const HISTORY_LEN = 60

export interface MetricsHistory {
  pps: number[]
  alertRate: number[]
  labels: string[]
}

export function useMetrics(pollInterval = 2000) {
  const [metrics, setMetrics] = useState<Metrics | null>(null)
  const [history, setHistory] = useState<MetricsHistory>({
    pps: Array(HISTORY_LEN).fill(0),
    alertRate: Array(HISTORY_LEN).fill(0),
    labels: Array(HISTORY_LEN).fill(''),
  })
  const prevAlerts = useRef(0)

  useEffect(() => {
    let mounted = true

    const poll = async () => {
      try {
        const m = await api.metrics.get()
        if (!mounted) return
        setMetrics(m)

        const now = new Date().toLocaleTimeString('en', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })
        const alertDelta = Math.max(0, m.alerts_total - prevAlerts.current)
        prevAlerts.current = m.alerts_total

        setHistory(h => ({
          pps: [...h.pps.slice(1), m.packets_per_sec],
          alertRate: [...h.alertRate.slice(1), alertDelta],
          labels: [...h.labels.slice(1), now],
        }))
      } catch {
        // silent — backend may not be running yet
      }
    }

    poll()
    const id = setInterval(poll, pollInterval)
    return () => { mounted = false; clearInterval(id) }
  }, [pollInterval])

  // update from WS push
  const updateFromWS = (wsData: { pps?: number; bps?: number; packets_total?: number }) => {
    setMetrics(prev => prev ? { ...prev, packets_per_sec: wsData.pps ?? prev.packets_per_sec, bytes_per_sec: wsData.bps ?? prev.bytes_per_sec } : prev)
  }

  return { metrics, history, updateFromWS }
}
