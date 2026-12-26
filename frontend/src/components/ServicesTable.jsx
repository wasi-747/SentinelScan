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
    <div className="space-y-5">
      {/* Open Ports & Detected Software */}
      <div className="rounded-xl border border-[#E4E4DF] bg-white shadow-[0_1px_2px_rgba(24,24,20,0.03)]">
        <div className="border-b border-[#ECECE7] px-5 py-4">
          <h2 className="text-base font-semibold text-[#18181B]">Discovered open ports</h2>
          <p className="mt-0.5 text-xs text-[#6B6B66]">
            Services identified via socket banners and HTTP headers. Services hiding their version are skipped to prevent false positives.
          </p>
        </div>

        {ports.length === 0 ? (
          <div className="px-6 py-12 text-center text-xs text-[#6B6B66]">
            No open ports found in the scanned range.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[700px] text-left">
              <thead>
                <tr className="border-b border-[#ECECE7] bg-[#F8F8F5] text-xs font-medium text-[#52525B]">
                  <th className="py-3 pl-5 pr-3">Port</th>
                  <th className="py-3 px-3">Detected software</th>
                  <th className="py-3 px-3">Captured banner</th>
                  <th className="py-3 px-3">CVE lookup</th>
                  <th className="py-3 pl-3 pr-5 text-right">Issues</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFEFEA] text-xs">
                {ports.map((p) => (
                  <tr key={p.port} className="align-top hover:bg-[#FAFAF7]">
                    <td className="whitespace-nowrap py-3.5 pl-5 pr-3">
                      <span className="font-mono font-semibold text-[#18181B]">{p.port}</span>
                      <span className="ml-1 text-[#71717A]">/{p.protocol}</span>
                      <div className="mt-0.5 text-[11px] text-[#6B6B66]">
                        {METHOD_LABELS[p.fingerprint_method] || p.fingerprint_method}
                      </div>
                    </td>
                    <td className="py-3.5 px-3">
                      <div className="font-semibold text-[#18181B]">
                        {p.product || 'Unknown service'}
                        {p.version ? (
                          <span className="ml-1.5 font-mono font-normal text-[#3F3F46]">
                            {p.version}
                          </span>
                        ) : null}
                      </div>
                      {!p.version_detected && (
                        <span className="mt-1 inline-block rounded bg-[#F2F2ED] px-1.5 py-0.5 text-[11px] text-[#6B6B66]">
                          Version hidden — skipped to avoid false positives
                        </span>
                      )}
                    </td>
                    <td className="max-w-xs py-3.5 px-3">
                      {p.raw_banner ? (
                        <code className="block break-all rounded-lg bg-[#F8F8F5] px-2.5 py-1.5 font-mono text-[11px] text-[#3F3F46] ring-1 ring-inset ring-[#E4E4DF]">
                          {p.raw_banner}
                        </code>
                      ) : (
                        <span className="text-[#9CA3AF]">—</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap py-3.5 px-3 text-[#52525B]">
                      {p.cve_status === 'skipped_no_version' ? (
                        <span className="text-[#71717A]">Skipped</span>
                      ) : p.cache_hit ? (
                        <span className="font-medium text-[#24483D]">
                          Local cache · {p.cve_lookup_ms ?? 0} ms
                        </span>
                      ) : (
                        <span>NIST NVD · {p.cve_lookup_ms ?? 0} ms</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap py-3.5 pl-3 pr-5 text-right font-mono font-bold tabular-nums">
                      <span className={p.cves.length > 0 ? 'text-[#A61B29]' : 'text-[#71717A]'}>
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

      {/* Pipeline Execution & Local SQLite Cache */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="rounded-xl border border-[#E4E4DF] bg-white p-5 shadow-[0_1px_2px_rgba(24,24,20,0.03)]">
          <h3 className="text-base font-semibold text-[#18181B]">Scan pipeline timing</h3>
          <p className="mt-0.5 text-xs text-[#6B6B66]">
            Method: <span className="font-mono text-[#27272A]">{report.scan_method_used}</span>
          </p>

          <ol className="mt-4 space-y-3">
            {stages.map((st) => (
              <li key={st.stage} className="flex items-start justify-between gap-3 text-xs">
                <div>
                  <div className="font-semibold text-[#18181B]">{st.stage}</div>
                  <div className="mt-0.5 text-[#52525B]">{st.detail}</div>
                </div>
                <span className="shrink-0 font-mono text-[#52525B] tabular-nums">
                  {st.duration_ms} ms
                </span>
              </li>
            ))}
          </ol>

          {warnings?.length > 0 && (
            <div className="mt-4 space-y-2 border-t border-[#ECECE7] pt-3.5">
              {warnings.map((w, i) => (
                <div key={i} className="flex items-start gap-2 text-xs text-[#52525B]">
                  <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#71717A]" />
                  <span>{w}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-[#E4E4DF] bg-white p-5 shadow-[0_1px_2px_rgba(24,24,20,0.03)]">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-base font-semibold text-[#18181B]">Local SQLite CVE cache</h3>
              <p className="mt-0.5 text-xs text-[#6B6B66]">
                Cached lookups prevent NVD API rate limits on repeat scans.
              </p>
            </div>
            {cacheEntries.length > 0 && (
              <button
                type="button"
                onClick={onClearCache}
                className="inline-flex items-center gap-1 rounded-lg border border-[#D8D8D2] px-2.5 py-1 text-xs font-medium text-[#3F3F46] transition hover:border-[#A61B29]/40 hover:bg-[#FDF2F3] hover:text-[#A61B29]"
              >
                <Trash2 className="h-3 w-3" />
                Clear
              </button>
            )}
          </div>

          {cacheEntries.length === 0 ? (
            <p className="mt-6 text-center text-xs text-[#71717A]">
              Cache is empty. Run a scan to populate entries from NIST NVD.
            </p>
          ) : (
            <ul className="mt-4 divide-y divide-[#EFEFEA]">
              {cacheEntries.map((entry) => (
                <li
                  key={`${entry.service_name}-${entry.version}`}
                  className="flex items-center justify-between py-2.5 text-xs"
                >
                  <div>
                    <span className="font-mono font-semibold text-[#18181B]">
                      {entry.service_name} {entry.version}
                    </span>
                    <div className="text-[11px] text-[#71717A]">
                      Cached {new Date(entry.fetched_at).toLocaleTimeString()}
                    </div>
                  </div>
                  <div className="text-right font-mono tabular-nums">
                    <span className="font-semibold text-[#18181B]">{entry.cve_count} CVEs</span>
                    <div className="text-[11px] text-[#6B6B66]">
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
