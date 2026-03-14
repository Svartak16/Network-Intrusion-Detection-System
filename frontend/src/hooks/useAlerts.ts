// hooks/useAlerts.ts

import { useState, useEffect, useCallback } from 'react'
import { api, Alert, AlertListResponse } from '../utils/api'

interface UseAlertsOptions {
  pageSize?: number
  severity?: string
  autoRefresh?: boolean
}

export function useAlerts({ pageSize = 50, severity, autoRefresh = true }: UseAlertsOptions = {}) {
  const [data, setData] = useState<AlertListResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [page, setPage] = useState(1)

  const fetch = useCallback(async () => {
    try {
      const res = await api.alerts.list(page, pageSize, severity)
      setData(res)
      setError(null)
    } catch (e) {
      setError(String(e))
    } finally {
      setLoading(false)
    }
  }, [page, pageSize, severity])

  useEffect(() => {
    fetch()
  }, [fetch])

  useEffect(() => {
    if (!autoRefresh) return
    const id = setInterval(fetch, 5000)
    return () => clearInterval(id)
  }, [fetch, autoRefresh])

  const acknowledge = useCallback(async (id: number) => {
    await api.alerts.acknowledge(id)
    await fetch()
  }, [fetch])

  // prepend a live alert received via WebSocket
  const prependAlert = useCallback((alert: Alert) => {
    setData(prev => {
      if (!prev) return prev
      const exists = prev.items.some(a => a.id === alert.id)
      if (exists) return prev
      return {
        ...prev,
        total: prev.total + 1,
        items: [alert, ...prev.items].slice(0, pageSize),
      }
    })
  }, [pageSize])

  return { data, loading, error, page, setPage, refetch: fetch, acknowledge, prependAlert }
}
