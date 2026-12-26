import React from 'react'
import { ArrowRight, Info } from 'lucide-react'

function shortStageTitle(stageName) {
  const cleaned = stageName.replace(/^\d+\.\s*/, '').trim()
  if (cleaned.toLowerCase().includes('cve')) return 'CVE Engine'
  if (cleaned.toLowerCase().includes('report') || cleaned.toLowerCase().includes('risk')) return 'Reporting'
  return cleaned
}

export default function ServicesTable({ report, cacheEntries, onClearCache }) {
  const { ports, stages, warnings, summary } = report

  return (
    <div className="space-y-5">
      {/* Top Full-Width Card: Discovered Open Ports */}
      <section className="rounded-xl border border-[#E4E4DF] bg-white shadow-[0_1px_2px_rgba(24,24,20,0.03)]">
        <div className="flex flex-wrap items-center justify-between gap-2 px-5 pt-5 pb-3.5">
          <h2 className="text-lg font-bold tracking-tight text-[#18181B]">
            Discovered open ports
          </h2>
          <span className="text-xs font-semibold text-[#24483D] tabular-nums">
            {summary.open_ports_count} of {summary.total_ports_scanned} ports open
          </span>
        </div>

        {ports.length === 0 ? (
          <div className="border-t border-[#ECECE7] px-6 py-12 text-center text-xs text-[#6B6B66]">
            No open ports found in the scanned range.
          </div>
        ) : (
          <div className="overflow-x-auto px-5 pb-4">
            <table className="w-full min-w-[700px] text-left">
              <thead>
                <tr className="border-y border-[#ECECE7] bg-[#F4F4EF] text-xs font-semibold text-[#3F3F46]">
                  <th className="py-2.5 pl-3 pr-4">Port</th>
                  <th className="py-2.5 px-4">Captured banner / HTTP header</th>
                  <th className="py-2.5 px-4">Detected product</th>
                  <th className="py-2.5 pl-4 pr-3">Version</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFEFEA] text-[13px]">
                {ports.map((p) => (
                  <tr key={p.port} className="transition hover:bg-[#FAFAF7]">
                    <td className="whitespace-nowrap py-3 pl-3 pr-4 font-mono text-xs font-bold text-[#18181B]">
                      {p.port}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-[#27272A]">
                      {p.raw_banner || <span className="font-sans text-[#9CA3AF]">No banner emitted</span>}
                    </td>
                    <td className="whitespace-nowrap py-3 px-4 text-xs font-medium text-[#18181B]">
                      {p.product || <span className="text-[#71717A]">{p.service_guess}</span>}
                    </td>
                    <td className="py-3 pl-4 pr-3 text-xs">
                      {p.version_detected && p.version ? (
                        <span className="font-mono text-[#27272A]">{p.version}</span>
                      ) : (
                        <span className="italic text-[#52525B]">
                          Version hidden — skipped to avoid false positives
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Bottom 2-Column Row: Engine Timing + Local SQLite CVE Cache */}
      <div className="grid grid-cols-1 items-stretch gap-5 lg:grid-cols-12">
        {/* Left: Horizontal 4-Stage Engine Timing */}
        <section className="flex flex-col justify-between rounded-xl border border-[#E4E4DF] bg-white p-5 shadow-[0_1px_2px_rgba(24,24,20,0.03)] lg:col-span-7">
          <div>
            <h3 className="text-base font-bold text-[#18181B]">Engine timing</h3>

            <div className="mt-4 flex flex-wrap items-center gap-2 sm:flex-nowrap">
              {stages.map((st, idx) => (
                <React.Fragment key={st.stage}>
                  <div
                    title={st.detail}
                    className="min-w-[100px] flex-1 rounded-[10px] border border-[#E4E4DF] bg-[#F8F8F4] px-3 py-3 text-center"
                  >
                    <div className="text-[11px] font-medium text-[#3F3F46]">
                      {shortStageTitle(st.stage)}
                    </div>
                    <div className="mt-1 font-mono text-base font-bold text-[#24483D] tabular-nums">
                      {st.duration_ms} ms
                    </div>
                  </div>
                  {idx < stages.length - 1 && (
                    <ArrowRight className="hidden h-4 w-4 shrink-0 text-[#71717A] sm:block" />
                  )}
                </React.Fragment>
              ))}

              {/* Total Duration */}
              <div className="pl-2 text-left sm:pl-3">
                <div className="text-xs font-medium text-[#52525B]">Total</div>
                <div className="font-mono text-xl font-bold text-[#18181B] tabular-nums">
                  {report.duration_ms} ms
                </div>
              </div>
            </div>
          </div>

          <div className="mt-4 space-y-1.5 border-t border-[#EFEFEA] pt-3 text-xs text-[#6B6B66]">
            <div>
              Probe method: <span className="font-mono text-[#3F3F46]">{report.scan_method_used}</span>
            </div>
            {warnings?.length > 0 &&
              warnings.map((w, i) => (
                <div key={i} className="flex items-start gap-1.5 text-[11px] text-[#52525B]">
                  <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#71717A]" />
                  <span>{w}</span>
                </div>
              ))}
          </div>
        </section>

        {/* Right: Local SQLite CVE Cache */}
        <section className="flex flex-col rounded-xl border border-[#E4E4DF] bg-white p-5 shadow-[0_1px_2px_rgba(24,24,20,0.03)] lg:col-span-5">
          <div className="flex items-center justify-between gap-3">
            <h3 className="text-base font-bold text-[#18181B]">Local SQLite CVE Cache</h3>
            <div className="flex items-center gap-2.5">
              <span className="text-xs text-[#52525B] tabular-nums">
                {cacheEntries.length} cached {cacheEntries.length === 1 ? 'entry' : 'entries'}
              </span>
              {cacheEntries.length > 0 && (
                <button
                  type="button"
                  onClick={onClearCache}
                  className="rounded-lg border border-[#24483D]/45 bg-white px-3 py-1 text-xs font-semibold text-[#24483D] transition hover:border-[#24483D] hover:bg-[#F5F8F6]"
                >
                  Clear
                </button>
              )}
            </div>
          </div>

          {cacheEntries.length === 0 ? (
            <p className="my-auto py-8 text-center text-xs text-[#71717A]">
              Cache is empty. Run a scan to populate entries from NIST NVD.
            </p>
          ) : (
            <ul className="mt-3 divide-y divide-[#EFEFEA] text-xs">
              {cacheEntries.map((entry) => (
                <li
                  key={`${entry.service_name}-${entry.version}`}
                  className="flex items-center justify-between py-2.5"
                >
                  <span className="font-medium text-[#18181B]">
                    {entry.service_name}{' '}
                    <span className="font-mono font-normal text-[#3F3F46]">{entry.version}</span>
                  </span>
                  <span className="font-mono text-[11px] text-[#6B6B66] tabular-nums">
                    {entry.cve_count} {entry.cve_count === 1 ? 'CVE' : 'CVEs'}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  )
}
