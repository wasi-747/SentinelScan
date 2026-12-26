import React from 'react'
import { ChevronRight, ShieldCheck } from 'lucide-react'

const SCORE_TEXT = {
  CRITICAL: 'text-[#A61B29]',
  HIGH: 'text-[#E66A1F]',
  MEDIUM: 'text-[#B57B00]',
  LOW: 'text-[#52525B]',
  NONE: 'text-[#71717A]',
}

function shortServiceName(service) {
  if (service === 'Apache HTTP Server') return 'Apache'
  return service
}

export default function RiskOverview({ report, onSelectVuln, onSwitchTab }) {
  const { summary, vulnerabilities, ports } = report
  const topIssues = vulnerabilities.slice(0, 4)
  const total = summary.total_cves

  const segments = [
    { key: 'CRITICAL', label: 'Critical', count: summary.critical_count, bg: 'bg-[#A61B29]' },
    { key: 'HIGH', label: 'High', count: summary.high_count, bg: 'bg-[#E66A1F]' },
    { key: 'MEDIUM', label: 'Medium', count: summary.medium_count, bg: 'bg-[#F0B429]' },
    { key: 'LOW', label: 'Low', count: summary.low_count, bg: 'bg-[#D9D9D4]', darkText: true },
  ]

  return (
    <div className="grid grid-cols-1 items-stretch gap-5 lg:grid-cols-12">
      {/* Left: Top Priority Issues Table */}
      <div className="flex flex-col rounded-xl border border-[#E4E4DF] bg-white shadow-[0_1px_2px_rgba(24,24,20,0.03)] lg:col-span-7">
        <div className="px-5 pt-5 pb-3.5">
          <h2 className="text-base font-semibold text-[#18181B]">Top priority issues</h2>
        </div>

        {topIssues.length === 0 ? (
          <div className="flex flex-1 flex-col items-center justify-center px-6 py-14 text-center">
            <div className="flex h-10 w-10 items-center justify-center rounded-full bg-[#EBF2EE] text-[#24483D]">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <p className="mt-3 text-sm font-medium text-[#18181B]">No known vulnerabilities matched</p>
            <p className="mt-1 max-w-sm text-xs text-[#6B6B66]">
              None of the detected service versions matched known CVEs in NIST NVD.
            </p>
          </div>
        ) : (
          <div className="flex-1 overflow-x-auto px-5">
            <table className="w-full min-w-[540px] text-left">
              <thead>
                <tr className="border-y border-[#ECECE7] bg-[#F8F8F5] text-xs font-medium text-[#52525B]">
                  <th className="py-2.5 pl-3 pr-3">CVE ID</th>
                  <th className="py-2.5 px-3">Description</th>
                  <th className="py-2.5 px-3">Affected service</th>
                  <th className="py-2.5 pl-3 pr-2 text-right">CVSS</th>
                  <th className="w-7 py-2.5 pr-2" />
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFEFEA] text-[13px]">
                {topIssues.map((v, idx) => (
                  <tr
                    key={`${v.cve_id}-${v.port}-${idx}`}
                    onClick={() => onSelectVuln(v)}
                    className="cursor-pointer transition hover:bg-[#FAFAF7]"
                  >
                    <td className="whitespace-nowrap py-3.5 pl-3 pr-3 font-mono text-xs font-semibold text-[#18181B]">
                      {v.cve_id}
                    </td>
                    <td className="max-w-[260px] py-3.5 px-3 text-xs leading-relaxed text-[#3F3F46]">
                      <p className="line-clamp-2">{v.description}</p>
                    </td>
                    <td className="whitespace-nowrap py-3.5 px-3 font-mono text-xs text-[#27272A]">
                      {shortServiceName(v.affected_service)} {v.affected_version}{' '}
                      <span className="text-[#71717A]">:{v.port}</span>
                    </td>
                    <td
                      className={`whitespace-nowrap py-3.5 pl-3 pr-2 text-right font-mono text-sm font-bold tabular-nums ${
                        SCORE_TEXT[v.severity] || SCORE_TEXT.NONE
                      }`}
                    >
                      {v.cvss_score.toFixed(1)}
                    </td>
                    <td className="py-3.5 pr-2 text-right text-[#71717A]">
                      <ChevronRight className="inline h-4 w-4" />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Footer with Disclaimer */}
        <div className="mt-auto flex flex-wrap items-center justify-between gap-3 border-t border-[#ECECE7] px-5 py-3.5 text-xs">
          {total > 0 ? (
            <button
              type="button"
              onClick={() => onSwitchTab('vulnerabilities')}
              className="font-medium text-[#24483D] underline decoration-[#24483D]/50 underline-offset-4 transition hover:text-[#1B372E] hover:decoration-[#24483D]"
            >
              View all {total} vulnerabilities →
            </button>
          ) : (
            <span className="text-[#71717A]">0 version-based CVE matches</span>
          )}
          <span className="text-[#6B6B66]">
            Version-based matches only; exploitability is not verified.
          </span>
        </div>
      </div>

      {/* Right Column: Severity Breakdown + Open Services */}
      <div className="flex flex-col gap-5 lg:col-span-5">
        {/* Severity Breakdown Card */}
        <div className="rounded-xl border border-[#E4E4DF] bg-white p-5 shadow-[0_1px_2px_rgba(24,24,20,0.03)]">
          <h2 className="text-base font-semibold text-[#18181B]">Severity breakdown</h2>

          {/* Segmented Horizontal Bar */}
          <div className="mt-3.5 flex h-7 w-full gap-0.5 overflow-hidden rounded-md bg-[#ECECE7]">
            {total > 0 &&
              segments.map((seg) => {
                if (seg.count === 0) return null
                const pct = (seg.count / total) * 100
                return (
                  <div
                    key={seg.key}
                    style={{ width: `${pct}%` }}
                    className={`flex items-center justify-center font-mono text-[11px] font-semibold tabular-nums ${seg.bg} ${
                      seg.darkText ? 'text-[#27272A]' : 'text-white'
                    }`}
                    title={`${seg.label}: ${seg.count} / ${total}`}
                  >
                    {pct >= 12 ? `${seg.count} / ${total}` : ''}
                  </div>
                )
              })}
          </div>

          {/* Legend Row */}
          <div className="mt-3.5 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 text-xs text-[#3F3F46]">
            {segments.map((seg) => (
              <span key={seg.key} className="inline-flex items-center gap-1.5 tabular-nums">
                <span className={`h-2.5 w-2.5 rounded-[3px] ${seg.bg}`} />
                {seg.label}: <strong className="font-medium text-[#18181B]">{seg.count}</strong>
              </span>
            ))}
          </div>
        </div>

        {/* Open Services Card (Single Details Link beside Heading) */}
        <div className="flex flex-1 flex-col rounded-xl border border-[#E4E4DF] bg-white p-5 shadow-[0_1px_2px_rgba(24,24,20,0.03)]">
          <div className="flex items-center justify-between gap-2 pb-2">
            <h2 className="text-base font-semibold text-[#18181B]">Open services</h2>
            <button
              type="button"
              onClick={() => onSwitchTab('ports')}
              className="text-xs font-medium text-[#24483D] underline decoration-[#24483D]/50 underline-offset-4 transition hover:text-[#1B372E] hover:decoration-[#24483D]"
            >
              Details →
            </button>
          </div>

          {ports.length === 0 ? (
            <p className="py-6 text-center text-xs text-[#6B6B66]">No open ports detected.</p>
          ) : (
            <ul className="divide-y divide-[#EFEFEA] text-xs">
              {ports.map((p) => {
                const count = p.cves.length
                return (
                  <li
                    key={p.port}
                    onClick={() => onSwitchTab('ports')}
                    className="grid cursor-pointer grid-cols-12 items-center gap-2 py-2.5 transition hover:bg-[#FAFAF7]"
                  >
                    <div className="col-span-7 flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-[#18181B]">
                        {p.product || p.service_guess}
                      </span>
                      {p.version ? (
                        <span className="font-mono text-[#3F3F46]">{p.version}</span>
                      ) : (
                        <span className="rounded bg-[#F2F2ED] px-1.5 py-0.5 text-[11px] text-[#6B6B66]">
                          Version hidden — skipped
                        </span>
                      )}
                    </div>
                    <div className="col-span-2 text-right font-mono text-[#3F3F46]">
                      :{p.port}
                    </div>
                    <div className="col-span-3 text-right font-medium tabular-nums text-[#27272A]">
                      {count === 0 ? (
                        <span className="text-[#71717A]">0</span>
                      ) : (
                        <span>
                          {count} {count === 1 ? 'issue' : 'issues'}
                        </span>
                      )}
                    </div>
                  </li>
                )
              })}
            </ul>
          )}
        </div>
      </div>
    </div>
  )
}
