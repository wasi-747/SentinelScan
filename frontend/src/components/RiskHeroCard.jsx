import React from 'react'

const VERDICT_META = {
  CRITICAL: {
    label: 'Critical risk',
    color: '#A61B29',
    textClass: 'text-[#A61B29]',
    barClass: 'bg-[#A61B29]',
  },
  HIGH: {
    label: 'High risk',
    color: '#E66A1F',
    textClass: 'text-[#E66A1F]',
    barClass: 'bg-[#E66A1F]',
  },
  MEDIUM: {
    label: 'Medium risk',
    color: '#D99B00',
    textClass: 'text-[#B57B00]',
    barClass: 'bg-[#F0B429]',
  },
  LOW: {
    label: 'Low risk',
    color: '#52525B',
    textClass: 'text-[#3F3F46]',
    barClass: 'bg-[#71717A]',
  },
  CLEAN: {
    label: 'No risks matched',
    color: '#24483D',
    textClass: 'text-[#24483D]',
    barClass: 'bg-[#24483D]',
  },
}

function CvssGauge({ score, color }) {
  const clamped = Math.max(0, Math.min(10, Number(score || 0)))
  const radius = 64
  const strokeWidth = 12
  const cx = 86
  const cy = 78
  const circumference = Math.PI * radius
  const dashOffset = circumference * (1 - clamped / 10)

  return (
    <div className="flex flex-col items-center">
      <svg
        width="172"
        height="102"
        viewBox="0 0 172 102"
        className="overflow-visible"
        role="img"
        aria-label={`Highest CVSS score ${clamped.toFixed(1)} out of 10`}
      >
        {/* Background Track */}
        <path
          d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
          fill="none"
          stroke="#E7E7E2"
          strokeWidth={strokeWidth}
          strokeLinecap="butt"
        />
        {/* Active Score Arc */}
        {clamped > 0 && (
          <path
            d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
            fill="none"
            stroke={color}
            strokeWidth={strokeWidth}
            strokeLinecap="butt"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
          />
        )}
        {/* Score Value */}
        <text
          x={cx}
          y={cy - 14}
          textAnchor="middle"
          className="fill-[#18181B] font-mono text-[24px] font-bold tabular-nums"
        >
          {clamped.toFixed(1)}
          <tspan className="fill-[#3F3F46] text-[14px] font-semibold"> / 10</tspan>
        </text>
        <text
          x={cx}
          y={cy + 6}
          textAnchor="middle"
          className="fill-[#6B6B66] text-[11px] font-medium"
        >
          Highest CVSS
        </text>
        {/* Endpoint Labels */}
        <text x={cx - radius} y={cy + 18} textAnchor="middle" className="fill-[#71717A] font-mono text-[11px]">
          0
        </text>
        <text x={cx + radius} y={cy + 18} textAnchor="middle" className="fill-[#71717A] font-mono text-[11px]">
          10
        </text>
      </svg>
    </div>
  )
}

export default function RiskHeroCard({ report }) {
  const { summary } = report
  const meta = VERDICT_META[summary.overall_risk] || VERDICT_META.CLEAN

  let subtitle = 'No version-based CVE matches found for detected services.'
  if (summary.critical_count > 0) {
    subtitle = `${summary.critical_count} critical version-based ${summary.critical_count === 1 ? 'match' : 'matches'} to review.`
  } else if (summary.total_cves > 0) {
    subtitle = `${summary.total_cves} version-based ${summary.total_cves === 1 ? 'match' : 'matches'} to review.`
  }

  const dataSourceLabel =
    summary.cache_hits > 0 && summary.live_nvd_queries === 0
      ? 'Local SQLite Cache'
      : summary.live_nvd_queries > 0 && summary.cache_hits > 0
        ? 'NIST NVD API + SQLite Cache'
        : summary.live_nvd_queries > 0
          ? 'Live NIST NVD API'
          : 'Local SQLite Cache'

  return (
    <section className="rounded-xl border border-[#E4E4DF] bg-white px-6 py-5 shadow-[0_1px_2px_rgba(24,24,20,0.03)]">
      <div className="grid grid-cols-1 items-center gap-6 lg:grid-cols-12">
        {/* Left: Target & Risk Verdict */}
        <div className="lg:col-span-4">
          <div className="font-mono text-base font-semibold text-[#3F3F46]">{report.target}</div>
          <div className="mt-2.5 flex items-stretch gap-3.5">
            <span className={`w-1.5 shrink-0 rounded-full ${meta.barClass}`} />
            <div>
              <h1 className={`text-3xl font-bold leading-tight tracking-tight ${meta.textClass}`}>
                {meta.label}
              </h1>
              <p className="mt-1 text-sm text-[#52525B]">{subtitle}</p>
            </div>
          </div>
        </div>

        {/* Center: Compact CVSS Gauge */}
        <div className="flex justify-center lg:col-span-4 lg:border-x lg:border-[#ECECE7] lg:px-4">
          <CvssGauge score={summary.max_cvss} color={meta.color} />
        </div>

        {/* Right: Timing + 3 Clean Metrics */}
        <div className="lg:col-span-4">
          <div className="text-xs text-[#6B6B66] tabular-nums">
            Scanned in <strong className="font-medium text-[#27272A]">{report.duration_ms} ms</strong>
            {' · '}
            {dataSourceLabel}
          </div>

          <div className="mt-4 grid grid-cols-3 divide-x divide-[#ECECE7]">
            <div className="pr-3">
              <div className="font-mono text-2xl font-bold tabular-nums text-[#18181B]">
                {summary.total_cves}
              </div>
              <div className="mt-0.5 text-xs text-[#52525B]">Vulnerabilities</div>
              {summary.critical_count > 0 && (
                <div className="mt-0.5 text-xs font-semibold text-[#A61B29]">
                  {summary.critical_count} critical
                </div>
              )}
            </div>

            <div className="px-3">
              <div className="font-mono text-2xl font-bold tabular-nums text-[#18181B]">
                {summary.open_ports_count}{' '}
                <span className="text-base font-semibold text-[#3F3F46]">
                  of {summary.total_ports_scanned}
                </span>
              </div>
              <div className="mt-0.5 text-xs text-[#52525B]">Open ports</div>
            </div>

            <div className="pl-3">
              <div className="font-mono text-2xl font-bold tabular-nums text-[#18181B]">
                {summary.cache_hits}
              </div>
              <div className="mt-0.5 text-xs text-[#52525B]">Cache hits</div>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
