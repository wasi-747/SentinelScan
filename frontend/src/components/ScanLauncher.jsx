import React, { useState } from 'react'
import { Play, ShieldCheck, Cpu, SlidersHorizontal, RefreshCw, AlertTriangle } from 'lucide-react'

const PRESETS = [
  {
    id: 'demo',
    label: 'Lab Demo Target (5 Services)',
    target: '127.0.0.1',
    portsText: '18021, 18022, 18080, 18081, 18082',
    description: 'Scans local mock vsFTPd 2.3.4, OpenSSH 7.2p2, Apache 2.4.49, hardened nginx, and PHP 7.3.1.',
  },
  {
    id: 'common',
    label: 'Common Local Services',
    target: '127.0.0.1',
    portsText: '21, 22, 25, 80, 443, 445, 3000, 3306, 5173, 5432, 6379, 8000, 18021, 18022, 18080, 18081, 18082',
    description: 'Probes standard web, database, SSH/FTP, and demo lab ports.',
  },
  {
    id: 'range',
    label: 'Port Range (1-1024)',
    target: '127.0.0.1',
    portsText: '',
    portStart: 1,
    portEnd: 1024,
    description: 'Multi-threaded range sweep across well-known TCP ports 1 to 1024.',
  },
]

export default function ScanLauncher({ onLaunch, isScanning, health }) {
  const [target, setTarget] = useState('127.0.0.1')
  const [usePortList, setUsePortList] = useState(true)
  const [portsText, setPortsText] = useState('18021, 18022, 18080, 18081, 18082')
  const [portStart, setPortStart] = useState(1)
  const [portEnd, setPortEnd] = useState(1024)
  const [mode, setMode] = useState('auto')
  const [bypassCache, setBypassCache] = useState(false)
  const [localError, setLocalError] = useState('')

  const applyPreset = (preset) => {
    setTarget(preset.target)
    setLocalError('')
    if (preset.portsText) {
      setUsePortList(true)
      setPortsText(preset.portsText)
    } else {
      setUsePortList(false)
      setPortStart(preset.portStart)
      setPortEnd(preset.portEnd)
    }
  }

  const handleSubmit = (e) => {
    e.preventDefault()
    setLocalError('')

    const payload = {
      target: target.trim(),
      mode,
      bypass_cache: bypassCache,
      timeout: 0.8,
      max_workers: 64,
    }

    if (usePortList) {
      const parsed = portsText
        .split(/[\s,]+/)
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535)
      if (parsed.length === 0) {
        setLocalError('Enter at least one valid TCP port between 1 and 65535.')
        return
      }
      payload.ports = parsed
    } else {
      payload.port_start = Number(portStart)
      payload.port_end = Number(portEnd)
    }

    onLaunch(payload)
  }

  const synCap = health?.syn_capability

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-xl">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-white">
            <SlidersHorizontal className="h-5 w-5 text-cyan-400" />
            Configure Authorized Lab Scan
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Non-intrusive port discovery, banner/HTTP fingerprinting, and NIST NVD CVE correlation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 font-medium text-emerald-300">
            <ShieldCheck className="h-3.5 w-3.5" />
            Scope Guard: Localhost &amp; RFC 1918 Lab Only
          </span>
          {synCap && (
            <span
              title={synCap.reason}
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-medium ${
                synCap.supported_for_non_loopback
                  ? 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300'
                  : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
              }`}
            >
              <Cpu className="h-3.5 w-3.5" />
              {synCap.supported_for_non_loopback
                ? 'Scapy SYN Ready'
                : 'Socket Fallback Ready (Windows/Non-Admin)'}
            </span>
          )}
        </div>
      </div>

      {/* Quick Demo Presets */}
      <div className="mb-4 flex flex-wrap gap-2">
        {PRESETS.map((preset) => (
          <button
            key={preset.id}
            type="button"
            onClick={() => applyPreset(preset)}
            className="rounded-lg border border-slate-700/80 bg-slate-800/70 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/60 hover:bg-slate-800 hover:text-cyan-300"
            title={preset.description}
          >
            {preset.label}
          </button>
        ))}
      </div>

      <form onSubmit={handleSubmit} className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Target Input */}
        <div className="lg:col-span-3">
          <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
            Lab Target Host / IP
          </label>
          <input
            type="text"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="127.0.0.1 or 192.168.x.x"
            className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white outline-none transition focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/20"
            required
          />
        </div>

        {/* Ports Selection */}
        <div className="lg:col-span-5">
          <div className="mb-1.5 flex items-center justify-between">
            <label className="text-xs font-medium uppercase tracking-wider text-slate-400">
              {usePortList ? 'Target TCP Ports (Comma-Separated)' : 'TCP Port Range'}
            </label>
            <button
              type="button"
              onClick={() => setUsePortList((v) => !v)}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Switch to {usePortList ? 'Range' : 'Port List'}
            </button>
          </div>
          {usePortList ? (
            <input
              type="text"
              value={portsText}
              onChange={(e) => setPortsText(e.target.value)}
              placeholder="18021, 18022, 18080, 18081, 18082"
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-white outline-none transition focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/20"
            />
          ) : (
            <div className="grid grid-cols-2 gap-2">
              <input
                type="number"
                min={1}
                max={65535}
                value={portStart}
                onChange={(e) => setPortStart(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 font-mono text-sm text-white outline-none focus:border-cyan-500"
                placeholder="Start"
              />
              <input
                type="number"
                min={1}
                max={65535}
                value={portEnd}
                onChange={(e) => setPortEnd(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 font-mono text-sm text-white outline-none focus:border-cyan-500"
                placeholder="End"
              />
            </div>
          )}
        </div>

        {/* Probe Mode */}
        <div className="lg:col-span-2">
          <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
            Probe Strategy
          </label>
          <select
            value={mode}
            onChange={(e) => setMode(e.target.value)}
            className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm text-white outline-none focus:border-cyan-500"
          >
            <option value="auto">Auto (SYN → Socket)</option>
            <option value="connect">TCP Socket Connect</option>
            <option value="syn">Prefer Scapy SYN</option>
          </select>
        </div>

        {/* Submit Button */}
        <div className="flex items-end lg:col-span-2">
          <button
            type="submit"
            disabled={isScanning}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isScanning ? (
              <>
                <RefreshCw className="h-4 w-4 animate-spin" />
                Scanning...
              </>
            ) : (
              <>
                <Play className="h-4 w-4 fill-current" />
                Start Scan
              </>
            )}
          </button>
        </div>

        {/* Options row */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-1 lg:col-span-12">
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={bypassCache}
              onChange={(e) => setBypassCache(e.target.checked)}
              className="h-4 w-4 rounded border-slate-600 bg-slate-900 text-cyan-500 focus:ring-cyan-500"
            />
            Bypass local SQLite cache (force fresh NIST NVD API v2.0 lookup &amp; refresh cache)
          </label>

          {localError && (
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400">
              <AlertTriangle className="h-3.5 w-3.5" />
              {localError}
            </span>
          )}
        </div>
      </form>
    </section>
  )
}
