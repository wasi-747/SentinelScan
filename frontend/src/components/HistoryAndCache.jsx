import React from 'react'
import { History, Database, Trash2, Clock } from 'lucide-react'

export default function HistoryAndCache({
  history,
  cacheEntries,
  activeScanId,
  onSelectScan,
  onDeleteScan,
  onClearCache,
}) {
  return (
    <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      {/* Scan History */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
            <History className="h-4 w-4 text-cyan-400" />
            Recent Scan History (SQLite)
          </h3>
          <span className="text-xs text-slate-400">{history.length} saved</span>
        </div>

        {history.length === 0 ? (
          <p className="rounded-xl border border-dashed border-slate-800 p-6 text-center text-xs text-slate-400">
            No scans recorded yet. Run your first authorized lab scan above.
          </p>
        ) : (
          <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
            {history.map((item) => {
              const isSelected = item.scan_id === activeScanId
              return (
                <div
                  key={item.scan_id}
                  onClick={() => onSelectScan(item.scan_id)}
                  className={`flex cursor-pointer items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5 transition ${
                    isSelected
                      ? 'border-cyan-500/60 bg-cyan-500/10'
                      : 'border-slate-800 bg-slate-950/70 hover:border-slate-700'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-semibold text-white">
                        {item.target}
                      </span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold text-slate-300">
                        {item.overall_risk}
                      </span>
                      <span className="text-[11px] text-slate-400">
                        {item.open_ports_count} ports • {item.total_cves} CVEs
                      </span>
                    </div>
                    <div className="mt-1 flex items-center gap-2 text-[11px] text-slate-500">
                      <Clock className="h-3 w-3" />
                      <span>{new Date(item.created_at).toLocaleString()}</span>
                      <span>•</span>
                      <span>{item.duration_ms} ms</span>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation()
                      onDeleteScan(item.scan_id)
                    }}
                    className="rounded-lg p-1.5 text-slate-500 transition hover:bg-rose-500/10 hover:text-rose-400"
                    title="Delete scan"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              )
            })}
          </div>
        )}
      </div>

      {/* SQLite CVE Cache Inspector */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="mb-3 flex items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
            <Database className="h-4 w-4 text-emerald-400" />
            Local SQLite CVE Cache ((service, version) → CVEs)
          </h3>
          {cacheEntries.length > 0 && (
            <button
              type="button"
              onClick={onClearCache}
              className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 transition hover:bg-rose-500/20"
            >
              <Trash2 className="h-3 w-3" />
              Clear Cache
            </button>
          )}
        </div>

        {cacheEntries.length === 0 ? (
          <p className="rounded-xl border border-dashed border-slate-800 p-6 text-center text-xs text-slate-400">
            SQLite CVE cache is empty. Running a scan populates entries from NIST NVD API v2.0 automatically.
          </p>
        ) : (
          <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
            {cacheEntries.map((entry) => (
              <div
                key={`${entry.service_name}-${entry.version}`}
                className="flex items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/70 px-3.5 py-2.5"
              >
                <div>
                  <div className="font-mono text-xs font-semibold text-emerald-300">
                    ({entry.service_name}, {entry.version})
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-400">
                    Query: &ldquo;{entry.query_used}&rdquo; • Cached{' '}
                    {new Date(entry.fetched_at).toLocaleTimeString()}
                  </div>
                </div>
                <div className="text-right font-mono text-xs">
                  <div className="font-semibold text-white">{entry.cve_count} CVEs</div>
                  <div className="text-[11px] text-amber-300">
                    Max CVSS {entry.max_cvss.toFixed(1)}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  )
}
