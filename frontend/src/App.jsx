import React, { useEffect, useState } from 'react'
import { Shield, History, Download, FileText, AlertCircle } from 'lucide-react'
import { api } from './api'
import ScanLauncher from './components/ScanLauncher'
import RiskHeroCard from './components/RiskHeroCard'
import RiskOverview from './components/RiskOverview'
import ServicesTable from './components/ServicesTable'
import VulnerabilityList from './components/VulnerabilityList'
import VulnerabilityDrawer from './components/VulnerabilityDrawer'
import HistoryDrawer from './components/HistoryDrawer'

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
      setError(`Unable to reach scanner backend (${err.message}). Make sure FastAPI is running.`)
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
    <div className="min-h-screen bg-[#F5F5F1] text-[#18181B]">
      {/* Full-Width Top Navigation (No Sidebar) */}
      <header className="sticky top-0 z-20 border-b border-[#E4E4DF] bg-[#F8F8F5]/95 backdrop-blur">
        <div className="mx-auto flex h-14 max-w-[1280px] items-center justify-between px-5 sm:px-8">
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2.5">
              <Shield className="h-5 w-5 text-[#18181B]" strokeWidth={2.2} />
              <span className="text-base font-bold tracking-tight text-[#18181B]">
                SentinelScan
              </span>
            </div>

            <span className="hidden h-4 w-px bg-[#DCDCD6] sm:inline-block" />

            <span className="hidden items-center gap-1.5 text-xs text-[#52525B] sm:inline-flex">
              <span
                className={`h-2 w-2 rounded-full ${online ? 'bg-[#2A7A4B]' : 'bg-[#A61B29]'}`}
              />
              Engine:{' '}
              <strong className={online ? 'font-semibold text-[#2A7A4B]' : 'font-semibold text-[#A61B29]'}>
                {online ? 'Ready' : 'Offline'}
              </strong>
            </span>
          </div>

          <div className="flex items-center gap-3 text-xs font-medium text-[#27272A]">
            <button
              type="button"
              onClick={() => setHistoryOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 transition hover:bg-[#ECECE7] hover:text-[#18181B]"
            >
              <History className="h-4 w-4 text-[#52525B]" />
              <span>History</span>
              {history.length > 0 && (
                <span className="font-mono text-[11px] text-[#24483D]">({history.length})</span>
              )}
            </button>

            {report && (
              <>
                <span className="h-4 w-px bg-[#DCDCD6]" />
                <a
                  href={api.exportJsonUrl(report.scan_id)}
                  className="inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 transition hover:bg-[#ECECE7] hover:text-[#18181B]"
                >
                  <Download className="h-4 w-4 text-[#52525B]" />
                  <span>Export JSON</span>
                </a>
                <span className="h-4 w-px bg-[#DCDCD6]" />
                <a
                  href={api.exportPdfUrl(report.scan_id)}
                  className="inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 transition hover:bg-[#ECECE7] hover:text-[#18181B]"
                >
                  <FileText className="h-4 w-4 text-[#52525B]" />
                  <span>PDF Report</span>
                </a>
              </>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1280px] space-y-5 px-5 py-5 sm:px-8">
        {error && (
          <div className="flex items-start gap-2.5 rounded-xl border border-[#A61B29]/25 bg-[#FDF2F3] px-4 py-3 text-xs text-[#A61B29]">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {/* Compact Single-Row Scan Launcher */}
        <ScanLauncher onLaunch={handleLaunchScan} isScanning={isScanning} />

        {/* Empty Landing Prompt (Before First Scan) */}
        {!report && !isScanning && (
          <section className="rounded-xl border border-[#E4E4DF] bg-white px-6 py-14 text-center shadow-[0_1px_2px_rgba(24,24,20,0.03)]">
            <h1 className="text-xl font-semibold tracking-tight text-[#18181B]">
              Ready to audit your authorized lab target
            </h1>
            <p className="mx-auto mt-2 max-w-lg text-sm text-[#52525B]">
              Click <strong className="font-medium text-[#24483D]">Run Scan</strong> above to
              discover open ports, extract service banners and HTTP headers, and correlate
              version-based CVE findings ranked by CVSS score.
            </p>
          </section>
        )}

        {/* Scan Results Workspace */}
        {report && (
          <>
            <RiskHeroCard report={report} />

            {/* Clean Underline Tabs */}
            <nav className="flex items-center gap-7 border-b border-[#E0E0DA] pt-1">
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
                    className={`relative flex items-center gap-2 pb-2.5 text-sm transition ${
                      active
                        ? 'font-semibold text-[#18181B]'
                        : 'font-medium text-[#52525B] hover:text-[#18181B]'
                    }`}
                  >
                    <span>{tab.label}</span>
                    {typeof tab.count === 'number' && (
                      <span className="rounded-md bg-[#EAEAE4] px-2 py-0.5 font-mono text-xs font-semibold text-[#27272A] tabular-nums">
                        {tab.count}
                      </span>
                    )}
                    {active && (
                      <span className="absolute inset-x-0 -bottom-px h-0.5 bg-[#24483D]" />
                    )}
                  </button>
                )
              })}
            </nav>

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
          </>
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
