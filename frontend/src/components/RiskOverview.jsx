import React from 'react'
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
} from 'recharts'
import { ShieldAlert, Server, Database, Bug } from 'lucide-react'

const SEVERITY_COLORS = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#38bdf8',
}

const RISK_BADGE_STYLES = {
  CRITICAL: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  HIGH: 'border-orange-500/40 bg-orange-500/15 text-orange-300',
  MEDIUM: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  LOW: 'border-sky-500/40 bg-sky-500/15 text-sky-300',
  CLEAN: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
}

export default function RiskOverview({ report }) {
  if (!report) return null
  const { summary, ports } = report

  const severityData = [
    { name: 'Critical', key: 'CRITICAL', value: summary.critical_count },
    { name: 'High', key: 'HIGH', value: summary.high_count },
    { name: 'Medium', key: 'MEDIUM', value: summary.medium_count },
    { name: 'Low', key: 'LOW', value: summary.low_count },
  ].filter((d) => d.value > 0)

  const portChartData = ports.map((p) => ({
    port: `:${p.port}`,
    service: p.product || p.service_guess,
    cves: p.cves.length,
    maxCvss: p.cves.reduce((m, c) => Math.max(m, c.cvss_score), 0),
  }))

  return (
    <section className="space-y-4">
      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Overall Host Risk
            </span>
            <ShieldAlert className="h-5 w-5 text-rose-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-3">
            <span
              className={`rounded-lg border px-2.5 py-1 text-lg font-bold ${
                RISK_BADGE_STYLES[summary.overall_risk] || RISK_BADGE_STYLES.CLEAN
              }`}
            >
              {summary.overall_risk}
            </span>
            <span className="font-mono text-sm text-slate-300">
              Max CVSS {summary.max_cvss.toFixed(1)}
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-400">{report.scope_classification}</p>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Open Ports Discovered
            </span>
            <Server className="h-5 w-5 text-cyan-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-white">{summary.open_ports_count}</span>
            <span className="text-xs text-slate-400">
              / {summary.total_ports_scanned} scanned
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-400">
            {summary.fingerprinted_services} versioned • {summary.version_hidden_count} hidden-version guarded
          </p>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Correlated CVEs
            </span>
            <Bug className="h-5 w-5 text-orange-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-white">{summary.total_cves}</span>
            <span className="text-xs text-rose-400 font-medium">
              {summary.critical_count} Critical
            </span>
            <span className="text-xs text-orange-400 font-medium">
              {summary.high_count} High
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-400">
            {summary.medium_count} Medium • {summary.low_count} Low (ranked by CVSS)
          </p>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              NVD + SQLite Cache
            </span>
            <Database className="h-5 w-5 text-emerald-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-3">
            <span className="text-3xl font-bold text-emerald-300">{summary.cache_hits}</span>
            <span className="text-xs text-slate-400">cache hits</span>
            <span className="text-slate-600">|</span>
            <span className="text-xl font-semibold text-cyan-300">{summary.live_nvd_queries}</span>
            <span className="text-xs text-slate-400">live NVD</span>
          </div>
          <p className="mt-2 text-xs text-slate-400">
            Re-run the same scan to observe instant SQLite cache acceleration.
          </p>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Severity Donut */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
          <h3 className="mb-3 text-sm font-semibold text-white">CVSS Severity Breakdown</h3>
          {severityData.length === 0 ? (
            <div className="flex h-56 items-center justify-center rounded-xl border border-dashed border-slate-800 text-sm text-slate-400">
              No CVEs detected on this target.
            </div>
          ) : (
            <div className="grid grid-cols-1 items-center gap-4 sm:grid-cols-2">
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={severityData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={52}
                      outerRadius={82}
                      paddingAngle={3}
                    >
                      {severityData.map((entry) => (
                        <Cell key={entry.key} fill={SEVERITY_COLORS[entry.key]} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#334155',
                        borderRadius: '0.75rem',
                        color: '#f8fafc',
                        fontSize: '12px',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="space-y-2.5">
                {severityData.map((item) => (
                  <div
                    key={item.key}
                    className="flex items-center justify-between rounded-lg bg-slate-950/70 px-3 py-2 text-xs"
                  >
                    <span className="flex items-center gap-2 font-medium text-slate-200">
                      <span
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: SEVERITY_COLORS[item.key] }}
                      />
                      {item.name}
                    </span>
                    <span className="font-mono font-semibold text-white">{item.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Port Risk Bar Chart */}
        <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
          <h3 className="mb-3 text-sm font-semibold text-white">CVEs &amp; Max CVSS by Open Port</h3>
          {portChartData.length === 0 ? (
            <div className="flex h-56 items-center justify-center rounded-xl border border-dashed border-slate-800 text-sm text-slate-400">
              No open ports to chart.
            </div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={portChartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="port" stroke="#94a3b8" fontSize={12} />
                  <YAxis stroke="#94a3b8" fontSize={12} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '0.75rem',
                      color: '#f8fafc',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="cves" name="CVE Count" fill="#06b6d4" radius={[6, 6, 0, 0]} />
                  <Bar dataKey="maxCvss" name="Max CVSS" fill="#f97316" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>
    </section>
  )
}
