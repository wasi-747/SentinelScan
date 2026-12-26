import React from 'react'
import { CheckCircle2, Clock, Info } from 'lucide-react'

export default function PipelineStatus({ report }) {
  if (!report) return null

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
          4-Stage Automated Pipeline Telemetry
        </h3>
        <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
          <span>
            Target: <strong className="font-mono text-slate-100">{report.target}</strong> ({report.resolved_ip})
          </span>
          <span>•</span>
          <span>
            Method: <strong className="font-mono text-cyan-300">{report.scan_method_used}</strong>
          </span>
          <span>•</span>
          <span className="inline-flex items-center gap-1 text-slate-200">
            <Clock className="h-3.5 w-3.5 text-cyan-400" />
            {report.duration_ms} ms total
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
        {report.stages.map((st) => (
          <div
            key={st.stage}
            className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-xs font-semibold text-white">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                {st.stage}
              </span>
              <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                {st.duration_ms} ms
              </span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">{st.detail}</p>
          </div>
        ))}
      </div>

      {report.warnings?.length > 0 && (
        <div className="mt-3 space-y-1.5">
          {report.warnings.map((w, idx) => (
            <div
              key={idx}
              className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-2 text-xs text-amber-200"
            >
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <span>{w}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  )
}
