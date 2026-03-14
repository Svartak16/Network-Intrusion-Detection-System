// App.tsx — root component: WebSocket hub, routing, shared state

import React, { useState, useCallback, useEffect, useRef } from 'react'
import Sidebar, { Page } from './components/Sidebar'
import Dashboard from './pages/Dashboard'
import Alerts from './pages/Alerts'
import Traffic from './pages/Traffic'
import Rules from './pages/Rules'
import Blocked from './pages/Blocked'
import Response from './pages/Response'
import { useWebSocket, WSMessage } from './hooks/useWebSocket'
import { useAlerts } from './hooks/useAlerts'
import { useMetrics } from './hooks/useMetrics'
import { api, Alert } from './utils/api'
import { LogLine } from './components/TerminalLog'
import { fmtTimestamp } from './utils/formatters'

const MAX_LOG_LINES = 200

export default function App() {
  const [page, setPage] = useState<Page>('dashboard')
  const [logLines, setLogLines] = useState<LogLine[]>([
    { ts: fmtTimestamp(new Date().toISOString()), level: 'ok',   msg: 'Suricata IDS engine initialized' },
    { ts: fmtTimestamp(new Date().toISOString()), level: 'ok',   msg: 'ET/Open ruleset loaded' },
    { ts: fmtTimestamp(new Date().toISOString()), level: 'info', msg: 'Capture interface ready — awaiting traffic' },
  ])
  const [newAlertCount, setNewAlertCount] = useState(0)

  // ── Metrics ──────────────────────────────────────────────────────────────
  const { metrics, history, updateFromWS } = useMetrics(3000)

  // ── Alerts ───────────────────────────────────────────────────────────────
  const { data: alertData, loading: alertsLoading, page: alertPage, setPage: setAlertPage, acknowledge, prependAlert } = useAlerts({ pageSize: 50 })

  // ── Live blocked list refresh trigger ─────────────────────────────────────
  const [blockedVersion, setBlockedVersion] = useState(0)

  // ── Log helper ────────────────────────────────────────────────────────────
  const appendLog = useCallback((level: LogLine['level'], msg: string) => {
    const line: LogLine = {
      ts: fmtTimestamp(new Date().toISOString()),
      level,
      msg,
    }
    setLogLines(prev => [...prev.slice(-(MAX_LOG_LINES - 1)), line])
  }, [])

  // ── WebSocket ─────────────────────────────────────────────────────────────
  const onMessage = useCallback((msg: WSMessage) => {
    if (msg.event === 'alert') {
      const a = msg.data as any
      const partial: Alert = {
        id: 0,           // temporary — real id comes from DB fetch
        timestamp: a.timestamp ?? new Date().toISOString(),
        severity: a.severity,
        sid: a.sid ?? null,
        rule_msg: a.rule_msg,
        protocol: a.protocol,
        src_ip: a.src_ip,
        src_port: a.src_port ?? null,
        dst_ip: a.dst_ip,
        dst_port: a.dst_port ?? null,
        classtype: a.classtype ?? null,
        payload_snippet: null,
        acknowledged: false,
        acknowledged_at: null,
        blocked: false,
      }
      prependAlert(partial)
      setNewAlertCount(c => c + 1)

      const lvl = a.severity === 'critical' || a.severity === 'high' ? 'error' : 'warn'
      appendLog(lvl, `[ALERT] ${a.severity.toUpperCase()} | ${a.src_ip} → ${a.dst_ip}:${a.dst_port ?? '*'} | ${a.rule_msg}`)
    }

    if (msg.event === 'block') {
      const { ip, reason } = msg.data as { ip: string; reason: string }
      appendLog('error', `[BLOCK] Auto-blocked ${ip} — ${reason}`)
      setBlockedVersion(v => v + 1)
    }

    if (msg.event === 'metrics') {
      updateFromWS(msg.data as any)
    }

    if (msg.event === 'connected') {
      appendLog('ok', 'WebSocket connected — live event stream active')
    }
  }, [prependAlert, appendLog, updateFromWS])

  const { connected } = useWebSocket('/ws/live', { onMessage, reconnectDelay: 3000 })

  // Reset new-alert badge when switching to alerts page
  useEffect(() => {
    if (page === 'alerts') setNewAlertCount(0)
  }, [page])

  // ── Manual block (from alerts page) ──────────────────────────────────────
  const handleBlock = useCallback(async (ip: string) => {
    try {
      await api.blocked.block(ip, 'Manual block from UI')
      appendLog('error', `[BLOCK] Manual block: ${ip}`)
      setBlockedVersion(v => v + 1)
    } catch (e) {
      appendLog('warn', `Block failed for ${ip}: ${String(e)}`)
    }
  }, [appendLog])

  // ── Simulate attack ───────────────────────────────────────────────────────
  const handleSimulate = useCallback(async (type: string) => {
    try {
      await api.simulate.attack(type as any)
      appendLog('warn', `[SIM] Injected attack: ${type}`)
    } catch (e) {
      appendLog('warn', `Simulation error: ${String(e)}`)
    }
  }, [appendLog])

  // ── Render ────────────────────────────────────────────────────────────────
  return (
    <div className="flex h-screen overflow-hidden">
      <Sidebar
        current={page}
        onChange={setPage}
        alertCount={newAlertCount}
        connected={connected}
      />

      <main className="flex-1 overflow-y-auto bg-surface">
        {/* Page header */}
        <div className="sticky top-0 z-10 bg-surface/90 backdrop-blur border-b border-surface-border px-6 py-3 flex items-center justify-between">
          <div>
            <h1 className="text-sm font-semibold text-white capitalize">
              {page === 'dashboard' ? 'Overview Dashboard' :
               page === 'alerts'   ? 'Live Alerts' :
               page === 'traffic'  ? 'Traffic Analysis' :
               page === 'rules'    ? 'Detection Rules' :
               page === 'blocked'  ? 'Blocked IPs' : 'Response & Logs'}
            </h1>
            <p className="text-[11px] text-slate-500">
              {metrics ? `${Math.round(metrics.packets_per_sec).toLocaleString()} pps · ${metrics.alerts_total} alerts · ${metrics.blocked_total} blocked` : 'Connecting…'}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <div className={`w-1.5 h-1.5 rounded-full ${connected ? 'bg-accent-green status-pulse' : 'bg-slate-600'}`} />
            <span className="text-[11px] text-slate-500 font-mono">
              {connected ? 'LIVE' : 'OFFLINE'}
            </span>
          </div>
        </div>

        {/* Page content */}
        {page === 'dashboard' && (
          <Dashboard
            metrics={metrics}
            history={history}
            recentAlerts={alertData?.items ?? []}
            onSimulate={handleSimulate}
          />
        )}
        {page === 'alerts' && (
          <Alerts
            alerts={alertData?.items ?? []}
            total={alertData?.total ?? 0}
            loading={alertsLoading}
            page={alertPage}
            pageSize={50}
            onPageChange={setAlertPage}
            onAcknowledge={acknowledge}
            onBlock={handleBlock}
          />
        )}
        {page === 'traffic' && (
          <Traffic metrics={metrics} history={history} />
        )}
        {page === 'rules' && (
          <Rules />
        )}
        {page === 'blocked' && (
          <Blocked key={blockedVersion} />
        )}
        {page === 'response' && (
          <Response liveLogLines={logLines} />
        )}
      </main>
    </div>
  )
}
