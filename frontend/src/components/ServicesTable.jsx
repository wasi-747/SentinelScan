import React from 'react'
import { Trash2, Info } from 'lucide-react'

const METHOD_LABELS = {
  banner_grab: 'Banner read',
  http_header_extraction: 'HTTP header',
  none: 'No response',
}

export default function ServicesTable({ report, cacheEntries, onClearCache }) {
  const { ports, stages, warnings } = report

  return (
    <div className="space-y-6">
      {/* Open Ports & Detected Software */}
      <div className="rounded-2xl border border-zinc-200 bg-white shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
        <div className="border-b border-zinc-100 px-5 py-4">
          <h2 className="text-sm font-semibold text-zinc-950">Discovered open ports</h2>
          <p className="mt-0.5 text-xs text-zinc-500">
            Services identified via socket banners and HTTP headers. Services hiding their version are skipped to prevent false positives.
          </p>
        </div>

        {ports.length === 0 ? (
          <div className="px-6 py-12 text-center text-xs text-zinc-500">
            No open ports found in the scanned range.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[680px] text-left">
              <thead>
                <tr className="border-b border-zinc-100 text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                  <th className="py-3 pl-5 pr-3">Port</th>
                  <th className="py-3 px-3">Detected Software</th>
                  <th className="py-3 px-3">Captured Banner</th>
                  <th className="py-3 px-3">CVE Lookup</th>
                  <th className="py-3 pl-3 pr-5 text-right">Issues</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 text-xs">
                {ports.map((p) => (
                  <tr key={p.port} className="align-top">
                    <td className="whitespace-nowrap py-3.5 pl-5 pr-3">
                      <span className="font-mono font-semibold text-zinc-950">{p.port}</span>
                      <span className="ml-1 text-zinc-400">/{p.protocol}</span>
                      <div className="mt-0.5 text-[11px] text-zinc-500">
                        {METHOD_LABELS[p.fingerprint_method] || p.fingerprint_method}
                      </div>
                    </td>
                    <td className="py-3.5 px-3">
                      <div className="font-medium text-zinc-900">
                        {p.product || 'Unknown service'}
                        {p.version ? (
                          <span className="ml-1.5 font-mono text-zinc-600">{p.version}</span>
                        ) : null}
                      </div>
                      {!p.version_detected && (
                        <p className="mt-0.5 text-[11px] text-amber-700">
                          Version hidden — skipped to avoid false positives
                        </p>
                      )}
                    </td>
                    <td className="max-w-xs py-3.5 px-3">
                      {p.raw_banner ? (
                        <code className="block break-all rounded-lg bg-zinc-50 px-2.5 py-1.5 font-mono text-[11px] text-zinc-700 ring-1 ring-inset ring-zinc-200/80">
                          {p.raw_banner}
                        </code>
                      ) : (
                        <span className="text-zinc-400">—</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap py-3.5 px-3 text-zinc-600">
                      {p.cve_status === 'skipped_no_version' ? (
                        <span className="text-zinc-400">Skipped</span>
                      ) : p.cache_hit ? (
                        <span className="text-emerald-700">
                          Local cache · {p.cve_lookup_ms ?? 0} ms
                        </span>
                      ) : (
                        <span>NIST NVD · {p.cve_lookup_ms ?? 0} ms</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap py-3.5 pl-3 pr-5 text-right font-mono font-semibold tabular-nums">
                      <span className={p.cves.length > 0 ? 'text-red-600' : 'text-zinc-400'}>
                        {p.cves.length}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Pipeline Execution & Local SQLite Cache side by side */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Scan Execution Details */}
        <div className="rounded-2xl border border-zinc-200 bg-white p-5 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <h3 className="text-sm font-semibold text-zinc-950">Scan pipeline timing</h3>
          <p className="mt-0.5 text-xs text-zinc-500">
            Method: <span className="font-mono text-zinc-700">{report.scan_method_used}</span>
          </p>

          <ol className="mt-4 space-y-3">
            {stages.map((st) => (
              <li key={st.stage} className="flex items-start justify-between gap-3 text-xs">
                <div>
                  <div className="font-medium text-zinc-900">{st.stage}</div>
                  <div className="mt-0.5 text-zinc-500">{st.detail}</div>
                </div>
                <span className="shrink-0 font-mono text-zinc-500 tabular-nums">
                  {st.duration_ms} ms
                </span>
              </li>
            ))}
          </ol>

          {warnings?.length > 0 && (
            <div className="mt-4 space-y-2 border-t border-zinc-100 pt-3.5">
              {warnings.map((w, i) => (
                <div key={i} className="flex items-start gap-2 text-xs text-zinc-600">
                  <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-zinc-400" />
                  <span>{w}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Local SQLite Cache */}
        <div className="rounded-2xl border border-zinc-200 bg-white p-5 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-zinc-950">Local SQLite CVE cache</h3>
              <p className="mt-0.5 text-xs text-zinc-500">
                Cached lookups prevent NVD API rate limits on repeat scans.
              </p>
            </div>
            {cacheEntries.length > 0 && (
              <button
                type="button"
                onClick={onClearCache}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-200 px-2.5 py-1 text-xs font-medium text-zinc-600 transition hover:border-red-200 hover:bg-red-50 hover:text-red-700"
              >
                <Trash2 className="h-3 w-3" />
                Clear
              </button>
            )}
          </div>

          {cacheEntries.length === 0 ? (
            <p className="mt-6 text-center text-xs text-zinc-400">
              Cache is empty. Run a scan to populate entries from NIST NVD.
            </p>
          ) : (
            <ul className="mt-4 divide-y divide-zinc-100">
              {cacheEntries.map((entry) => (
                <li
                  key={`${entry.service_name}-${entry.version}`}
                  className="flex items-center justify-between py-2.5 text-xs"
                >
                  <div>
                    <span className="font-mono font-medium text-zinc-900">
                      {entry.service_name} {entry.version}
                    </span>
                    <div className="text-[11px] text-zinc-400">
                      Cached {new Date(entry.fetched_at).toLocaleTimeString()}
                    </div>
                  </div>
                  <div className="text-right font-mono tabular-nums">
                    <span className="font-medium text-zinc-900">{entry.cve_count} CVEs</span>
                    <div className="text-[11px] text-zinc-500">
                      max {entry.max_cvss.toFixed(1)}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  )
}
