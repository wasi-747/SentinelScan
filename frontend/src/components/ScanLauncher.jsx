import React, { useState } from 'react'
import { Search, SlidersHorizontal, Loader2, ChevronDown, Lock } from 'lucide-react'

const PRESETS = [
  {
    id: 'demo',
    label: 'Lab Demo (5 services)',
    target: '127.0.0.1',
    portsText: '18021, 18022, 18080, 18081, 18082',
  },
  {
    id: 'common',
    label: 'Common Local Ports',
    target: '127.0.0.1',
    portsText: '21, 22, 25, 80, 443, 445, 3000, 3306, 5173, 5432, 6379, 8000, 18021, 18022, 18080, 18081, 18082',
  },
  {
    id: 'range',
    label: 'Port Range (1–1024)',
    target: '127.0.0.1',
    portsText: '',
    portStart: 1,
    portEnd: 1024,
  },
]

export default function ScanLauncher({ onLaunch, isScanning, compact = false }) {
  const [target, setTarget] = useState('127.0.0.1')
  const [presetId, setPresetId] = useState('demo')
  const [usePortList, setUsePortList] = useState(true)
  const [portsText, setPortsText] = useState('18021, 18022, 18080, 18081, 18082')
  const [portStart, setPortStart] = useState(1)
  const [portEnd, setPortEnd] = useState(1024)
  const [mode, setMode] = useState('auto')
  const [bypassCache, setBypassCache] = useState(false)
  const [showOptions, setShowOptions] = useState(false)
  const [localError, setLocalError] = useState('')

  const handlePresetChange = (id) => {
    setPresetId(id)
    const preset = PRESETS.find((p) => p.id === id)
    if (!preset) return
    setLocalError('')
    setTarget(preset.target)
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
        setLocalError('Please enter at least one valid port (1–65535).')
        setShowOptions(true)
        return
      }
      payload.ports = parsed
    } else {
      payload.port_start = Number(portStart)
      payload.port_end = Number(portEnd)
    }

    onLaunch(payload)
  }

  return (
    <section className={compact ? '' : 'py-10'}>
      {!compact && (
        <div className="mx-auto mb-7 max-w-2xl text-center">
          <h1 className="text-3xl font-semibold tracking-tight text-zinc-950 sm:text-4xl">
            Find exposed services and prioritized risks
          </h1>
          <p className="mt-3 text-sm leading-relaxed text-zinc-600 sm:text-base">
            Enter a local lab address to discover open ports, identify running software versions,
            and rank known vulnerabilities by severity.
          </p>
        </div>
      )}

      <form onSubmit={handleSubmit} className={compact ? '' : 'mx-auto max-w-3xl'}>
        {/* Main Unified Command Bar */}
        <div className="flex flex-col gap-2 rounded-2xl border border-zinc-200 bg-white p-2 shadow-[0_1px_3px_rgba(0,0,0,0.04)] transition focus-within:border-zinc-400 focus-within:ring-4 focus-within:ring-zinc-900/5 sm:flex-row sm:items-center">
          <div className="flex flex-1 items-center gap-2.5 px-2.5">
            <Search className="h-4 w-4 shrink-0 text-zinc-400" />
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="127.0.0.1 or 192.168.x.x"
              className="w-full bg-transparent py-2 font-mono text-sm text-zinc-950 placeholder:text-zinc-400 focus:outline-none"
              required
            />
          </div>

          <div className="hidden h-6 w-px bg-zinc-200 sm:block" />

          {/* Preset Selector */}
          <div className="relative px-1 sm:w-52">
            <select
              value={presetId}
              onChange={(e) => handlePresetChange(e.target.value)}
              aria-label="Port preset"
              style={{ appearance: 'none', WebkitAppearance: 'none', MozAppearance: 'none' }}
              className="w-full cursor-pointer appearance-none rounded-xl bg-zinc-50 py-2 pl-3 pr-8 text-xs font-medium text-zinc-700 transition hover:bg-zinc-100 focus:outline-none"
            >
              {PRESETS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
            <ChevronDown className="pointer-events-none absolute right-3.5 top-2.5 h-3.5 w-3.5 text-zinc-500" />
          </div>

          {/* Options Button */}
          <button
            type="button"
            onClick={() => setShowOptions((v) => !v)}
            className={`inline-flex items-center justify-center gap-1.5 rounded-xl px-3 py-2 text-xs font-medium transition ${
              showOptions
                ? 'bg-zinc-100 text-zinc-950'
                : 'text-zinc-600 hover:bg-zinc-100 hover:text-zinc-900'
            }`}
          >
            <SlidersHorizontal className="h-3.5 w-3.5" />
            Options
          </button>

          {/* Primary Action */}
          <button
            type="submit"
            disabled={isScanning}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-zinc-900 px-5 py-2.5 text-sm font-medium text-white transition hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isScanning ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Scanning
              </>
            ) : (
              'Run Scan'
            )}
          </button>
        </div>

        {/* Quiet Scope Footnote */}
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 px-1 text-xs text-zinc-500">
          <span className="inline-flex items-center gap-1.5">
            <Lock className="h-3 w-3 text-zinc-400" />
            Restricted to authorized lab targets (localhost &amp; private networks)
          </span>
          {localError && <span className="font-medium text-red-600">{localError}</span>}
        </div>

        {/* Progressive Disclosure: Advanced Options Panel */}
        {showOptions && (
          <div className="mt-3 rounded-2xl border border-zinc-200 bg-white p-4 shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-12">
              <div className="sm:col-span-7">
                <div className="mb-1.5 flex items-center justify-between">
                  <label className="text-xs font-medium text-zinc-700">
                    {usePortList ? 'Ports to check' : 'Port range'}
                  </label>
                  <button
                    type="button"
                    onClick={() => setUsePortList((v) => !v)}
                    className="text-xs font-medium text-zinc-500 underline-offset-2 hover:text-zinc-900 hover:underline"
                  >
                    Use {usePortList ? 'range' : 'list'} instead
                  </button>
                </div>
                {usePortList ? (
                  <input
                    type="text"
                    value={portsText}
                    onChange={(e) => setPortsText(e.target.value)}
                    placeholder="18021, 18022, 18080, 18081, 18082"
                    className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 font-mono text-xs text-zinc-900 focus:border-zinc-400 focus:bg-white focus:outline-none"
                  />
                ) : (
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={portStart}
                      onChange={(e) => setPortStart(e.target.value)}
                      className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 font-mono text-xs text-zinc-900 focus:border-zinc-400 focus:bg-white focus:outline-none"
                    />
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={portEnd}
                      onChange={(e) => setPortEnd(e.target.value)}
                      className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 font-mono text-xs text-zinc-900 focus:border-zinc-400 focus:bg-white focus:outline-none"
                    />
                  </div>
                )}
              </div>

              <div className="sm:col-span-5">
                <label className="mb-1.5 block text-xs font-medium text-zinc-700">
                  Scan method
                </label>
                <select
                  value={mode}
                  onChange={(e) => setMode(e.target.value)}
                  className="w-full rounded-xl border border-zinc-200 bg-zinc-50 px-3 py-2 text-xs text-zinc-900 focus:border-zinc-400 focus:bg-white focus:outline-none"
                >
                  <option value="auto">Automatic (SYN with Socket fallback)</option>
                  <option value="connect">Standard TCP Socket</option>
                  <option value="syn">Attempt Raw SYN (Scapy)</option>
                </select>
              </div>
            </div>

            <div className="mt-3.5 border-t border-zinc-100 pt-3">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-zinc-600">
                <input
                  type="checkbox"
                  checked={bypassCache}
                  onChange={(e) => setBypassCache(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-zinc-300 text-zinc-900 focus:ring-zinc-900"
                />
                Skip local cache and query NIST NVD live
              </label>
            </div>
          </div>
        )}
      </form>
    </section>
  )
}
