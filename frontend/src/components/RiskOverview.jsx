import React from 'react'
import { ArrowRight, ShieldCheck } from 'lucide-react'

const SEV_META = {
  CRITICAL: { label: 'Critical', dot: 'bg-red-600', bar: 'bg-red-500', pill: 'bg-red-50 text-red-700 ring-red-600/15' },
  HIGH: { label: 'High', dot: 'bg-orange-500', bar: 'bg-orange-500', pill: 'bg-orange-50 text-orange-700 ring-orange-600/15' },
  MEDIUM: { label: 'Medium', dot: 'bg-amber-500', bar: 'bg-amber-400', pill: 'bg-amber-50 text-amber-800 ring-amber-600/15' },
  LOW: { label: 'Low', dot: 'bg-blue-500', bar: 'bg-blue-400', pill: 'bg-blue-50 text-blue-700 ring-blue-600/15' },
  NONE: { label: 'Info', dot: 'bg-zinc-400', bar: 'bg-zinc-300', pill: 'bg-zinc-100 text-zinc-700 ring-zinc-500/15' },
}

export default function RiskOverview({ report, onSelectVuln, onSwitchTab }) {
  const { summary, vulnerabilities, ports } = report
  const topIssues = vulnerabilities.slice(0, 6)
  const total = Math.max(summary.total_cves, 1)

  const breakdown = [
    { key: 'CRITICAL', count: summary.critical_count },
    { key: 'HIGH', count: summary.high_count },
    { key: 'MEDIUM', count: summary.medium_count },
    { key: 'LOW', count: summary.low_count },
  ]

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
      {/* Left: Top Priority Issues */}
      <div className="lg:col-span-8">
        <div className="rounded-2xl border border-zinc-200 bg-white shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <div className="flex items-center justify-between border-b border-zinc-100 px-5 py-4">
            <div>
              <h2 className="text-sm font-semibold text-zinc-950">Top priority issues</h2>
              <p className="mt-0.5 text-xs text-zinc-500">
                Highest-risk vulnerabilities first. Click any item to inspect full details.
              </p>
            </div>
            {vulnerabilities.length > topIssues.length && (
              <button
                type="button"
                onClick={() => onSwitchTab('vulnerabilities')}
                className="inline-flex items-center gap-1 text-xs font-medium text-zinc-600 transition hover:text-zinc-950"
              >
                View all {vulnerabilities.length}
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          {topIssues.length === 0 ? (
            <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
              <div className="flex h-10 w-10 items-center justify-center rounded-full bg-emerald-50 text-emerald-600">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <p className="mt-3 text-sm font-medium text-zinc-900">No known vulnerabilities matched</p>
              <p className="mt-1 max-w-sm text-xs text-zinc-500">
                None of the fingerprinted services matched known CVEs in NIST NVD.
              </p>
            </div>
          ) : (
            <ul className="divide-y divide-zinc-100">
              {topIssues.map((v, idx) => {
                const meta = SEV_META[v.severity] || SEV_META.NONE
                return (
                  <li key={`${v.cve_id}-${v.port}-${idx}`}>
                    <button
                      type="button"
                      onClick={() => onSelectVuln(v)}
                      className="flex w-full items-start justify-between gap-4 px-5 py-3.5 text-left transition hover:bg-zinc-50"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`h-2 w-2 rounded-full ${meta.dot}`} />
                          <span className="font-mono text-xs font-semibold text-zinc-950">
                            {v.cve_id}
                          </span>
                          <span className="text-xs text-zinc-400">·</span>
                          <span className="text-xs font-medium text-zinc-700">
                            {v.affected_service} {v.affected_version}
                          </span>
                          <span className="font-mono text-[11px] text-zinc-400">:{v.port}</span>
                        </div>
                        <p className="mt-1 line-clamp-1 text-xs text-zinc-500">{v.description}</p>
                      </div>

                      <span
                        className={`shrink-0 rounded-full px-2.5 py-0.5 font-mono text-xs font-medium tabular-nums ring-1 ring-inset ${meta.pill}`}
                      >
                        {v.cvss_score.toFixed(1)}
                      </span>
                    </button>
                  </li>
                )
              })}
            </ul>
          )}
        </div>
      </div>

      {/* Right: Severity Distribution + Services Summary */}
      <div className="space-y-6 lg:col-span-4">
        {/* Severity Breakdown */}
        <div className="rounded-2xl border border-zinc-200 bg-white p-5 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <h3 className="text-sm font-semibold text-zinc-950">Severity breakdown</h3>
          <p className="mt-0.5 text-xs text-zinc-500">CVSS v3 risk distribution</p>

          {/* Stacked Progress Bar */}
          <div className="mt-4 flex h-2.5 w-full overflow-hidden rounded-full bg-zinc-100">
            {summary.total_cves > 0 &&
              breakdown.map((item) =>
                item.count > 0 ? (
                  <div
                    key={item.key}
                    style={{ width: `${(item.count / total) * 100}%` }}
                    className={SEV_META[item.key].bar}
                    title={`${SEV_META[item.key].label}: ${item.count}`}
                  />
                ) : null,
              )}
          </div>

          <dl className="mt-4 space-y-2.5">
            {breakdown.map((item) => {
              const meta = SEV_META[item.key]
              return (
                <div key={item.key} className="flex items-center justify-between text-xs">
                  <dt className="flex items-center gap-2 text-zinc-600">
                    <span className={`h-2 w-2 rounded-full ${meta.dot}`} />
                    {meta.label}
                  </dt>
                  <dd className="font-mono font-medium tabular-nums text-zinc-900">
                    {item.count}
                  </dd>
                </div>
              )
            })}
          </dl>
        </div>

        {/* Exposed Services Mini-Card */}
        <div className="rounded-2xl border border-zinc-200 bg-white p-5 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-zinc-950">Open services</h3>
            <button
              type="button"
              onClick={() => onSwitchTab('ports')}
              className="text-xs font-medium text-zinc-500 hover:text-zinc-950"
            >
              Details
            </button>
          </div>

          {ports.length === 0 ? (
            <p className="mt-3 text-xs text-zinc-500">No open ports detected.</p>
          ) : (
            <ul className="mt-3 divide-y divide-zinc-100">
              {ports.map((p) => (
                <li key={p.port} className="flex items-center justify-between py-2 text-xs">
                  <div className="min-w-0">
                    <span className="font-mono font-medium text-zinc-900">:{p.port}</span>
                    <span className="ml-2 text-zinc-600">
                      {p.product || p.service_guess}
                      {p.version ? ` ${p.version}` : ''}
                    </span>
                  </div>
                  {p.cve_status === 'skipped_no_version' ? (
                    <span className="text-[11px] text-zinc-400">Version hidden</span>
                  ) : (
                    <span
                      className={`font-mono font-medium tabular-nums ${
                        p.cves.length > 0 ? 'text-red-600' : 'text-emerald-600'
                      }`}
                    >
                      {p.cves.length} {p.cves.length === 1 ? 'issue' : 'issues'}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  )
}
