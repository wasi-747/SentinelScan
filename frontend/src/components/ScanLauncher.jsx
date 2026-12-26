import React, { useEffect, useRef, useState } from 'react'
import { Play, SlidersHorizontal, Loader2, ChevronDown, Lock, Check } from 'lucide-react'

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
    portsText:
      '21, 22, 25, 80, 443, 445, 3000, 3306, 5173, 5432, 6379, 8000, 18021, 18022, 18080, 18081, 18082',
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

export default function ScanLauncher({ onLaunch, isScanning }) {
  const [target, setTarget] = useState('127.0.0.1')
  const [presetId, setPresetId] = useState('demo')
  const [usePortList, setUsePortList] = useState(true)
  const [portsText, setPortsText] = useState('18021, 18022, 18080, 18081, 18082')
  const [portStart, setPortStart] = useState(1)
  const [portEnd, setPortEnd] = useState(1024)
  const [mode, setMode] = useState('auto')
  const [bypassCache, setBypassCache] = useState(false)
  const [showOptions, setShowOptions] = useState(false)
  const [presetOpen, setPresetOpen] = useState(false)
  const [localError, setLocalError] = useState('')
  const presetRef = useRef(null)

  useEffect(() => {
    const handleOutside = (e) => {
      if (presetRef.current && !presetRef.current.contains(e.target)) {
        setPresetOpen(false)
      }
    }
    document.addEventListener('mousedown', handleOutside)
    return () => document.removeEventListener('mousedown', handleOutside)
  }, [])

  const activePreset = PRESETS.find((p) => p.id === presetId) || PRESETS[0]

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
    <section className="rounded-xl border border-[#E4E4DF] bg-white px-5 py-3.5 shadow-[0_1px_2px_rgba(24,24,20,0.03)]">
      <form onSubmit={handleSubmit}>
        <div className="grid grid-cols-1 items-end gap-3 lg:grid-cols-12">
          {/* Target Input */}
          <div className="lg:col-span-5">
            <label className="mb-1 block text-xs font-medium text-[#3F3F46]">
              Target IP / host
            </label>
            <input
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="127.0.0.1 or 192.168.x.x"
              className="h-[38px] w-full rounded-[10px] border border-[#D8D8D2] bg-white px-3.5 font-mono text-sm text-[#18181B] placeholder:text-[#A1A1AA] transition focus:border-[#24483D] focus:outline-none focus:ring-2 focus:ring-[#24483D]/12"
              required
            />
          </div>

          {/* Port Preset (Custom Dropdown — single crisp chevron across all browsers) */}
          <div className="lg:col-span-3" ref={presetRef}>
            <label className="mb-1 block text-xs font-medium text-[#3F3F46]">
              Port preset
            </label>
            <div className="relative">
              <button
                type="button"
                onClick={() => setPresetOpen((v) => !v)}
                aria-haspopup="listbox"
                aria-expanded={presetOpen}
                className="flex h-[38px] w-full items-center justify-between rounded-[10px] border border-[#D8D8D2] bg-white px-3 text-sm text-[#18181B] transition hover:border-[#BDBDB5] focus:border-[#24483D] focus:outline-none focus:ring-2 focus:ring-[#24483D]/12"
              >
                <span className="truncate">{activePreset.label}</span>
                <ChevronDown
                  className={`h-4 w-4 shrink-0 text-[#71717A] transition-transform ${
                    presetOpen ? 'rotate-180' : ''
                  }`}
                />
              </button>

              {presetOpen && (
                <ul
                  role="listbox"
                  className="absolute left-0 right-0 z-30 mt-1.5 overflow-hidden rounded-[10px] border border-[#E4E4DF] bg-white py-1 shadow-lg"
                >
                  {PRESETS.map((p) => {
                    const selected = p.id === presetId
                    return (
                      <li key={p.id}>
                        <button
                          type="button"
                          onClick={() => {
                            handlePresetChange(p.id)
                            setPresetOpen(false)
                          }}
                          className={`flex w-full items-center justify-between px-3 py-2 text-left text-xs transition ${
                            selected
                              ? 'bg-[#F5F8F6] font-semibold text-[#24483D]'
                              : 'text-[#27272A] hover:bg-[#F8F8F5]'
                          }`}
                        >
                          <span>{p.label}</span>
                          {selected && <Check className="h-3.5 w-3.5 text-[#24483D]" />}
                        </button>
                      </li>
                    )
                  })}
                </ul>
              )}
            </div>
          </div>

          {/* Options Toggle */}
          <div className="lg:col-span-2">
            <button
              type="button"
              onClick={() => setShowOptions((v) => !v)}
              className={`flex h-[38px] w-full items-center justify-center gap-2 rounded-[10px] border px-3 text-sm font-medium transition ${
                showOptions
                  ? 'border-[#24483D] bg-[#F5F5F1] text-[#24483D]'
                  : 'border-[#D8D8D2] bg-white text-[#27272A] hover:bg-[#F8F8F5]'
              }`}
            >
              <SlidersHorizontal className="h-4 w-4" />
              Options
            </button>
          </div>

          {/* Primary Evergreen CTA */}
          <div className="lg:col-span-2">
            <button
              type="submit"
              disabled={isScanning}
              className="flex h-[38px] w-full items-center justify-center gap-2 rounded-[10px] bg-[#24483D] px-4 text-sm font-medium text-white transition hover:bg-[#1B372E] disabled:cursor-not-allowed disabled:opacity-60"
            >
              {isScanning ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Scanning...
                </>
              ) : (
                <>
                  <Play className="h-3.5 w-3.5" />
                  Run Scan
                </>
              )}
            </button>
          </div>
        </div>

        {/* Scope Notice Row */}
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-[#6B6B66]">
          <span className="inline-flex items-center gap-1.5">
            <Lock className="h-3.5 w-3.5 text-[#71717A]" />
            Authorized localhost and private lab networks only.
          </span>
          {localError && <span className="font-medium text-[#A61B29]">{localError}</span>}
        </div>

        {/* Collapsible Advanced Options */}
        {showOptions && (
          <div className="mt-3.5 border-t border-[#ECECE7] pt-3.5">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-12">
              <div className="sm:col-span-7">
                <div className="mb-1 flex items-center justify-between">
                  <label className="text-xs font-medium text-[#3F3F46]">
                    {usePortList ? 'Ports to check' : 'Port range'}
                  </label>
                  <button
                    type="button"
                    onClick={() => setUsePortList((v) => !v)}
                    className="text-xs font-medium text-[#24483D] underline-offset-2 hover:underline"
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
                    className="h-9 w-full rounded-[10px] border border-[#D8D8D2] bg-[#FAFAF7] px-3 font-mono text-xs text-[#18181B] focus:border-[#24483D] focus:bg-white focus:outline-none"
                  />
                ) : (
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={portStart}
                      onChange={(e) => setPortStart(e.target.value)}
                      className="h-9 w-full rounded-[10px] border border-[#D8D8D2] bg-[#FAFAF7] px-3 font-mono text-xs text-[#18181B] focus:border-[#24483D] focus:bg-white focus:outline-none"
                    />
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={portEnd}
                      onChange={(e) => setPortEnd(e.target.value)}
                      className="h-9 w-full rounded-[10px] border border-[#D8D8D2] bg-[#FAFAF7] px-3 font-mono text-xs text-[#18181B] focus:border-[#24483D] focus:bg-white focus:outline-none"
                    />
                  </div>
                )}
              </div>

              <div className="sm:col-span-5">
                <label className="mb-1 block text-xs font-medium text-[#3F3F46]">
                  Scan method
                </label>
                <select
                  value={mode}
                  onChange={(e) => setMode(e.target.value)}
                  className="h-9 w-full cursor-pointer rounded-[10px] border border-[#D8D8D2] bg-[#FAFAF7] px-3 text-xs text-[#18181B] focus:border-[#24483D] focus:bg-white focus:outline-none"
                >
                  <option value="auto">Automatic (SYN with Socket fallback)</option>
                  <option value="connect">Standard TCP Socket</option>
                  <option value="syn">Attempt Raw SYN (Scapy)</option>
                </select>
              </div>
            </div>

            <div className="mt-3">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-[#52525B]">
                <input
                  type="checkbox"
                  checked={bypassCache}
                  onChange={(e) => setBypassCache(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-[#D4D4CE] accent-[#24483D]"
                />
                Skip local SQLite cache and query NIST NVD live
              </label>
            </div>
          </div>
        )}
      </form>
    </section>
  )
}
