const API_BASE = import.meta.env.VITE_API_BASE_URL || '';

function getAuthHeaders() {
  const token = localStorage.getItem('phishlens_token');
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function request(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...getAuthHeaders(),
      ...(options.headers || {}),
    },
  });

  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const err = await response.json();
      message = err.detail || message;
    } catch {
      // ignore json parse error
    }
    throw new Error(message);
  }

  if (response.status === 204) {
    return null;
  }
  return response.json();
}

export const api = {
  health: () => request('/api/health'),
  getDashboardStats: () => request('/api/dashboard/stats'),
  scanUrl: (url) =>
    request('/api/scan/url', {
      method: 'POST',
      body: JSON.stringify({ url }),
    }),
  scanEmail: (payload) =>
    request('/api/scan/email', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listScans: (params = {}) => {
    const query = new URLSearchParams();
    if (params.scan_type) query.set('scan_type', params.scan_type);
    if (params.threat_level) query.set('threat_level', params.threat_level);
    if (params.search) query.set('search', params.search);
    if (params.limit) query.set('limit', String(params.limit));
    const qs = query.toString();
    return request(`/api/scans${qs ? `?${qs}` : ''}`);
  },
  getScan: (id) => request(`/api/scans/${id}`),
  deleteScan: (id) => request(`/api/scans/${id}`, { method: 'DELETE' }),
  downloadPdfReport: async (id) => {
    const response = await fetch(`${API_BASE}/api/scans/${id}/report`, {
      headers: getAuthHeaders(),
    });
    if (!response.ok) {
      throw new Error('Failed to generate PDF report');
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `phishlens-report-${id}.pdf`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
  },
  register: (payload) =>
    request('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  login: (payload) =>
    request('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  me: () => request('/api/auth/me'),
};
