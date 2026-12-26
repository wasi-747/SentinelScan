const API_BASE = import.meta.env.VITE_API_BASE || ''

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    ...options,
  })
  if (!res.ok) {
    let detail = `Request failed (${res.status})`
    try {
      const data = await res.json()
      if (data?.detail) detail = data.detail
    } catch {
      // ignore json parse failure
    }
    throw new Error(detail)
  }
  return res.json()
}

export const api = {
  health: () => request('/api/health'),
  runScan: (payload) =>
    request('/api/scan', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listScans: () => request('/api/scans'),
  getScan: (scanId) => request(`/api/scans/${scanId}`),
  deleteScan: (scanId) =>
    request(`/api/scans/${scanId}`, {
      method: 'DELETE',
    }),
  listCache: () => request('/api/cache'),
  clearCache: () =>
    request('/api/cache', {
      method: 'DELETE',
    }),
  exportJsonUrl: (scanId) => `${API_BASE}/api/scans/${scanId}/export/json`,
  exportPdfUrl: (scanId) => `${API_BASE}/api/scans/${scanId}/export/pdf`,
}
