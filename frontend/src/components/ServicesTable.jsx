import React from 'react'
import { Terminal, ShieldCheck, Database, Globe, AlertCircle } from 'lucide-react'

export default function ServicesTable({ ports }) {
  if (!ports) return null

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5">
      <div className="mb-4 flex items-center justify-between">
        <div>
          <h3 className="flex items-center gap-2 text-base font-semibold text-white">
            <Terminal className="h-4 w-4 text-cyan-400" />
            Discovered Open Ports &amp; Service Fingerprints
          </h3>
          <p className="mt-0.5 text-xs text-slate-400">
            Banner grabbing (socket.recv) and HTTP header parsing (Server / X-Powered-By) with missing-version false-positive protection.
          </p>
        </div>
        <span className="rounded-lg bg-slate-800 px-2.5 py-1 font-mono text-xs text-slate-300">
          {ports.length} open
        </span>
      </div>

      {ports.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-800 p-8 text-center text-sm text-slate-400">
          No open TCP ports detected in the scanned range. Make sure your lab target simulator is running (`python demo_target/lab_services.py`).
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[780px] text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                <th className="pb-3 pr-4">Port</th>
                <th className="pb-3 pr-4">Product &amp; Version</th>
                <th className="pb-3 pr-4">Method</th>
                <th className="pb-3 pr-4">Captured Banner / Headers</th>
                <th className="pb-3 pr-4">CVE Engine Source</th>
                <th className="pb-3 text-right">CVEs</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {ports.map((p) => (
                <tr key={p.port} className="align-top transition hover:bg-slate-800/40">
                  <td className="py-3.5 pr-4 font-mono text-sm font-semibold text-cyan-300">
                    {p.port}/{p.protocol}
                    <div className="text-[11px] font-normal text-slate-500">{p.service_guess}</div>
                  </td>
                  <td className="py-3.5 pr-4">
                    <div className="font-medium text-white">
                      {p.product || <span className="text-slate-400">Unidentified Service</span>}
                    </div>
                    {p.version_detected ? (
                      <span className="mt-1 inline-block rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-xs text-cyan-300">
                        v{p.version}
                      </span>
                    ) : (
                      <span className="mt-1 inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-300">
                        <ShieldCheck className="h-3 w-3" />
                        Version Hidden
                      </span>
                    )}
                  </td>
                  <td className="py-3.5 pr-4 font-mono text-xs text-slate-300">
                    {p.fingerprint_method}
                  </td>
                  <td className="max-w-xs py-3.5 pr-4">
                    {p.raw_banner ? (
                      <code className="block break-all rounded-lg bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-300">
                        {p.raw_banner}
                      </code>
                    ) : (
                      <span className="text-xs italic text-slate-500">No banner emitted</span>
                    )}
                    {p.note && (
                      <div className="mt-1.5 flex items-start gap-1.5 text-[11px] text-amber-300">
                        <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        <span>{p.note}</span>
                      </div>
                    )}
                  </td>
                  <td className="py-3.5 pr-4 text-xs">
                    {p.cve_status === 'skipped_no_version' ? (
                      <span className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-slate-800 px-2.5 py-1 text-slate-300">
                        False-Positive Guard
                      </span>
                    ) : p.cache_hit ? (
                      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-emerald-300">
                        <Database className="h-3 w-3" />
                        SQLite Cache ({p.cve_lookup_ms ?? 0} ms)
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-full border border-sky-500/30 bg-sky-500/10 px-2.5 py-1 text-sky-300">
                        <Globe className="h-3 w-3" />
                        Live NVD ({p.cve_lookup_ms ?? 0} ms)
                      </span>
                    )}
                  </td>
                  <td className="py-3.5 text-right font-mono font-semibold">
                    <span
                      className={`inline-block min-w-[2rem] rounded-lg px-2 py-1 text-center text-xs ${
                        p.cves.length > 0
                          ? 'bg-rose-500/20 text-rose-300'
                          : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {p.cves.length}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
