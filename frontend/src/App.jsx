import React, { useEffect, useState } from 'react'
import { Shield, FileJson, FileText, Activity, AlertTriangle } from 'lucide-react'
import { api } from './api'
import ScanLauncher from './components/ScanLauncher'
import PipelineStatus from './components/PipelineStatus'
import RiskOverview from './components/RiskOverview'
import ServicesTable from './components/ServicesTable'
import VulnerabilityList from './components/VulnerabilityList'
import HistoryAndCache from './components/HistoryAndCache'

export default function App() {
  const [health, setHealth] = useState(null)
  const [report, setReport] = useState(null)
  const [history, setHistory] = useState([])
  const [cacheEntries, setCacheEntries] = useState([])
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
      setError(`Backend unreachable: ${err.message}. Start FastAPI on 127.0.0.1:8000.`)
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

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Header */}
      <header className="sticky top-0 z-20 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/15 ring-1 ring-cyan-500/40">
              <Shield className="h-5 w-5 text-cyan-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight text-white">SentinelScan</h1>
                <span className="rounded-md border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                  CSE 4531 • Computer Security
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Automated Network Vulnerability Scanner • Wasiur Rahman Sakib &amp; Md. Annan
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                health?.status === 'ok'
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
              }`}
            >
              <Activity className="h-3.5 w-3.5" />
              {health?.status === 'ok' ? 'Engine Online' : 'Engine Offline'}
            </span>

            {report && (
              <>
                <a
                  href={api.exportJsonUrl(report.scan_id)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/60 hover:text-cyan-300"
                >
                  <FileJson className="h-3.5 w-3.5" />
                  Export JSON
                </a>
                <a
                  href={api.exportPdfUrl(report.scan_id)}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-500 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-indigo-400"
                >
                  <FileText className="h-3.5 w-3.5" />
                  Export PDF
                </a>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl space-y-5 px-4 py-6 sm:px-6">
        {error && (
          <div className="flex items-start gap-2.5 rounded-2xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        <ScanLauncher onLaunch={handleLaunchScan} isScanning={isScanning} health={health} />

        {report && (
          <>
            <PipelineStatus report={report} />
            <RiskOverview report={report} />
            <ServicesTable ports={report.ports} />
            <VulnerabilityList vulnerabilities={report.vulnerabilities} />
          </>
        )}

        <HistoryAndCache
          history={history}
          cacheEntries={cacheEntries}
          activeScanId={report?.scan_id}
          onSelectScan={handleSelectScan}
          onDeleteScan={handleDeleteScan}
          onClearCache={handleClearCache}
        />
      </main>
    </div>
  )
}
