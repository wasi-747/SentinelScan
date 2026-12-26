import React, { useEffect, useState } from 'react'
import { Shield, History, Download, AlertCircle } from 'lucide-react'
import { api } from './api'
import ScanLauncher from './components/ScanLauncher'
import RiskOverview from './components/RiskOverview'
import ServicesTable from './components/ServicesTable'
import VulnerabilityList from './components/VulnerabilityList'
import VulnerabilityDrawer from './components/VulnerabilityDrawer'
import HistoryDrawer from './components/HistoryDrawer'

const RISK_PILL = {
  CRITICAL: 'bg-red-50 text-red-700 ring-red-600/20',
  HIGH: 'bg-orange-50 text-orange-700 ring-orange-600/20',
  MEDIUM: 'bg-amber-50 text-amber-800 ring-amber-600/20',
  LOW: 'bg-blue-50 text-blue-700 ring-blue-600/20',
  CLEAN: 'bg-emerald-50 text-emerald-700 ring-emerald-600/20',
}

export default function App() {
  const [health, setHealth] = useState(null)
  const [report, setReport] = useState(null)
  const [history, setHistory] = useState([])
  const [cacheEntries, setCacheEntries] = useState([])
  const [activeTab, setActiveTab] = useState('overview')
  const [selectedVuln, setSelectedVuln] = useState(null)
  const [historyOpen, setHistoryOpen] = useState(false)
  const [isScanning, setIsScanning] = useState(false)
  const [error, setError] = useState('')

  const refreshMetadata = async () => {
    try {
      const [h, scans, cache] = await Promise.all([
        api.health(),
        api.listScans(),
        api.listCache(),
      ])
      setHealth(h)
      setHistory(scans)
      setCacheEntries(cache)
    } catch (err) {
      setError(`Unable to reach scanner backend (${err.message}). Make sure FastAPI is running on 127.0.0.1:8000.`)
    }
  }

  useEffect(() => {
    refreshMetadata()
  }, [])

  const handleLaunchScan = async (payload) => {
    setError('')
    setIsScanning(true)
    try {
      const res = await api.runScan(payload)
      setReport(res)
      setActiveTab('overview')
      await refreshMetadata()
    } catch (err) {
      setError(err.message)
    } finally {
      setIsScanning(false)
    }
  }

  const handleSelectScan = async (scanId) => {
    setError('')
    try {
      const res = await api.getScan(scanId)
      setReport(res)
      setActiveTab('overview')
    } catch (err) {
      setError(err.message)
    }
  }

  const handleDeleteScan = async (scanId) => {
    try {
      await api.deleteScan(scanId)
      if (report?.scan_id === scanId) {
        setReport(null)
      }
      await refreshMetadata()
    } catch (err) {
      setError(err.message)
    }
  }

  const handleClearCache = async () => {
    try {
      await api.clearCache()
      await refreshMetadata()
    } catch (err) {
      setError(err.message)
    }
  }

  const online = health?.status === 'ok'

  return (
    <div className="min-h-screen bg-zinc-50 text-zinc-900">
      {/* Minimal Top Navbar */}
      <header className="sticky top-0 z-20 border-b border-zinc-200/80 bg-white/90 backdrop-blur">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-2.5">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-zinc-900 text-white">
              <Shield className="h-4 w-4" />
            </div>
            <span className="text-sm font-semibold tracking-tight text-zinc-950">
              SentinelScan
            </span>
          </div>

          <div className="flex items-center gap-2">
            <span className="hidden items-center gap-1.5 text-xs text-zinc-500 sm:inline-flex">
              <span
                className={`h-1.5 w-1.5 rounded-full ${online ? 'bg-emerald-500' : 'bg-red-500'}`}
              />
              {online ? 'Ready' : 'Offline'}
            </span>

            <button
              type="button"
              onClick={() => setHistoryOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-200 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 transition hover:bg-zinc-50 hover:text-zinc-950"
            >
              <History className="h-3.5 w-3.5 text-zinc-500" />
              History
              {history.length > 0 && (
                <span className="rounded bg-zinc-100 px-1.5 py-0.5 font-mono text-[10px] text-zinc-600">
                  {history.length}
                </span>
              )}
            </button>

            {report && (
              <>
                <a
                  href={api.exportJsonUrl(report.scan_id)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-200 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 transition hover:bg-zinc-50"
                >
                  <Download className="h-3.5 w-3.5 text-zinc-500" />
                  JSON
                </a>
                <a
                  href={api.exportPdfUrl(report.scan_id)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-900 px-3 py-1.5 text-xs font-medium text-white transition hover:bg-zinc-800"
                >
                  <Download className="h-3.5 w-3.5" />
                  PDF Report
                </a>
              </>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-4 py-6 sm:px-6">
        {error && (
          <div className="mb-5 flex items-start gap-2.5 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-600" />
            <span>{error}</span>
          </div>
        )}

        {/* Scan Input Bar */}
        <ScanLauncher onLaunch={handleLaunchScan} isScanning={isScanning} compact={Boolean(report)} />

        {/* Results Workspace */}
        {report && (
          <div className="mt-7 space-y-6">
            {/* Compact Target Verdict Strip */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="font-mono text-lg font-semibold text-zinc-950">
                  {report.target}
                </h1>
                <span
                  className={`rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${
                    RISK_PILL[report.summary.overall_risk] || RISK_PILL.CLEAN
                  }`}
                >
                  {report.summary.overall_risk === 'CLEAN'
                    ? 'Clean'
                    : `${report.summary.overall_risk.charAt(0) + report.summary.overall_risk.slice(1).toLowerCase()} Risk`}
                </span>
              </div>

              <div className="text-xs text-zinc-500 tabular-nums">
                Scanned in <strong className="font-medium text-zinc-800">{report.duration_ms} ms</strong>
                {' · '}
                {report.summary.cache_hits > 0 && report.summary.live_nvd_queries === 0
                  ? 'Served from local cache'
                  : `${report.summary.live_nvd_queries} live NVD ${report.summary.live_nvd_queries === 1 ? 'query' : 'queries'}`}
              </div>
            </div>

            {/* Unified 4-Metric Stat Strip */}
            <div className="grid grid-cols-2 divide-y divide-zinc-100 rounded-2xl border border-zinc-200 bg-white shadow-[0_1px_2px_rgba(0,0,0,0.03)] sm:grid-cols-4 sm:divide-x sm:divide-y-0">
              <div className="p-4 sm:px-5">
                <div className="text-xs text-zinc-500">Highest CVSS</div>
                <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-zinc-950">
                  {report.summary.max_cvss.toFixed(1)}
                  <span className="text-xs font-normal text-zinc-400"> / 10</span>
                </div>
              </div>

              <div className="p-4 sm:px-5">
                <div className="text-xs text-zinc-500">Vulnerabilities</div>
                <div className="mt-1 flex items-baseline gap-2">
                  <span className="font-mono text-2xl font-semibold tabular-nums text-zinc-950">
                    {report.summary.total_cves}
                  </span>
                  {report.summary.critical_count > 0 && (
                    <span className="text-xs font-medium text-red-600">
                      {report.summary.critical_count} critical
                    </span>
                  )}
                </div>
              </div>

              <div className="p-4 sm:px-5">
                <div className="text-xs text-zinc-500">Open Ports</div>
                <div className="mt-1 flex items-baseline gap-2">
                  <span className="font-mono text-2xl font-semibold tabular-nums text-zinc-950">
                    {report.summary.open_ports_count}
                  </span>
                  <span className="text-xs text-zinc-400">
                    of {report.summary.total_ports_scanned}
                  </span>
                </div>
              </div>

              <div className="p-4 sm:px-5">
                <div className="text-xs text-zinc-500">Cache Hits</div>
                <div className="mt-1 flex items-baseline gap-2">
                  <span className="font-mono text-2xl font-semibold tabular-nums text-zinc-950">
                    {report.summary.cache_hits}
                  </span>
                  <span className="text-xs text-zinc-400">
                    {report.summary.live_nvd_queries > 0
                      ? `+ ${report.summary.live_nvd_queries} live`
                      : 'all cached'}
                  </span>
                </div>
              </div>
            </div>

            {/* Clean Navigation Tabs */}
            <nav className="flex items-center gap-6 border-b border-zinc-200 text-sm">
              {[
                { id: 'overview', label: 'Overview' },
                {
                  id: 'vulnerabilities',
                  label: 'Vulnerabilities',
                  count: report.summary.total_cves,
                },
                {
                  id: 'ports',
                  label: 'Open Ports & Engine',
                  count: report.summary.open_ports_count,
                },
              ].map((tab) => {
                const active = activeTab === tab.id
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveTab(tab.id)}
                    className={`relative flex items-center gap-2 pb-3 text-xs font-medium transition sm:text-sm ${
                      active ? 'text-zinc-950' : 'text-zinc-500 hover:text-zinc-800'
                    }`}
                  >
                    {tab.label}
                    {typeof tab.count === 'number' && (
                      <span
                        className={`rounded-full px-2 py-0.5 font-mono text-[11px] tabular-nums ${
                          active
                            ? 'bg-zinc-900 text-white'
                            : 'bg-zinc-200/70 text-zinc-600'
                        }`}
                      >
                        {tab.count}
                      </span>
                    )}
                    {active && (
                      <span className="absolute inset-x-0 -bottom-px h-0.5 rounded-full bg-zinc-950" />
                    )}
                  </button>
                )
              })}
            </nav>

            {/* Active Tab View */}
            {activeTab === 'overview' && (
              <RiskOverview
                report={report}
                onSelectVuln={setSelectedVuln}
                onSwitchTab={setActiveTab}
              />
            )}

            {activeTab === 'vulnerabilities' && (
              <VulnerabilityList
                vulnerabilities={report.vulnerabilities}
                onSelectVuln={setSelectedVuln}
              />
            )}

            {activeTab === 'ports' && (
              <ServicesTable
                report={report}
                cacheEntries={cacheEntries}
                onClearCache={handleClearCache}
              />
            )}
          </div>
        )}
      </main>

      {/* Slide-over Drawers */}
      <VulnerabilityDrawer vuln={selectedVuln} onClose={() => setSelectedVuln(null)} />
      <HistoryDrawer
        open={historyOpen}
        onClose={() => setHistoryOpen(false)}
        history={history}
        activeScanId={report?.scan_id}
        onSelectScan={handleSelectScan}
        onDeleteScan={handleDeleteScan}
      />
    </div>
  )
}
