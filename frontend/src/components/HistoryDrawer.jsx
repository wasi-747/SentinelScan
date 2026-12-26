import React, { useEffect } from 'react'
import { X, Trash2 } from 'lucide-react'

export default function HistoryDrawer({
  open,
  onClose,
  history,
  activeScanId,
  onSelectScan,
  onDeleteScan,
}) {
  useEffect(() => {
    if (!open) return
    const handleKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', handleKey)
    return () => window.removeEventListener('keydown', handleKey)
  }, [open, onClose])

  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div
        className="fixed inset-0 bg-zinc-950/20 backdrop-blur-[1px]"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside className="relative z-10 flex h-full w-full max-w-md flex-col border-l border-zinc-200 bg-white shadow-2xl">
        <div className="flex items-center justify-between border-b border-zinc-100 px-6 py-4">
          <div>
            <h2 className="text-sm font-semibold text-zinc-950">Scan history</h2>
            <p className="text-xs text-zinc-500">{history.length} saved reports</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-zinc-400 transition hover:bg-zinc-100 hover:text-zinc-700"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-4">
          {history.length === 0 ? (
            <p className="py-12 text-center text-xs text-zinc-400">
              No previous scans saved yet.
            </p>
          ) : (
            <ul className="space-y-2">
              {history.map((item) => {
                const isSelected = item.scan_id === activeScanId
                return (
                  <li
                    key={item.scan_id}
                    onClick={() => {
                      onSelectScan(item.scan_id)
                      onClose()
                    }}
                    className={`flex cursor-pointer items-center justify-between gap-2 rounded-xl border px-3.5 py-3 transition ${
                      isSelected
                        ? 'border-zinc-900 bg-zinc-50'
                        : 'border-zinc-200 bg-white hover:border-zinc-300 hover:bg-zinc-50'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-zinc-950">
                          {item.target}
                        </span>
                        <span className="rounded-md bg-zinc-100 px-1.5 py-0.5 text-[10px] font-medium text-zinc-700">
                          {item.overall_risk}
                        </span>
                      </div>
                      <div className="mt-1 text-[11px] text-zinc-500">
                        {item.open_ports_count} ports · {item.total_cves} issues · {item.duration_ms} ms
                      </div>
                      <div className="mt-0.5 text-[11px] text-zinc-400">
                        {new Date(item.created_at).toLocaleString()}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation()
                        onDeleteScan(item.scan_id)
                      }}
                      className="rounded-lg p-1.5 text-zinc-400 transition hover:bg-red-50 hover:text-red-600"
                      title="Delete report"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </li>
                )
              })}
            </ul>
          )}
        </div>
      </aside>
    </div>
  )
}
