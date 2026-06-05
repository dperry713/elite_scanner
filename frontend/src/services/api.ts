const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

interface RequestOptions extends RequestInit {
  authRequired?: boolean;
}

export async function request(endpoint: string, options: RequestOptions = {}) {
  const { authRequired = true, headers = {}, ...rest } = options;
  
  const finalHeaders: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(headers as Record<string, string>),
  };

  if (authRequired) {
    const token = localStorage.getItem('token');
    if (token) {
      finalHeaders['Authorization'] = `Bearer ${token}`;
    }
  }

  const response = await fetch(`${API_URL}${endpoint}`, {
    headers: finalHeaders,
    ...rest,
  });

  if (response.status === 401 && authRequired) {
    localStorage.removeItem('token');
    localStorage.removeItem('user');
    window.location.reload();
    throw new Error('Unauthorized');
  }

  if (!response.ok) {
    const errText = await response.text();
    let parsedErr;
    try {
      parsedErr = JSON.parse(errText);
    } catch {
      parsedErr = { detail: errText };
    }
    throw new Error(parsedErr.detail || 'API request failed');
  }

  // Handle file download for PDF
  if (response.headers.get('content-type') === 'application/pdf') {
    return response.blob();
  }

  return response.json();
}

export const api = {
  auth: {
    login: async (username: string, password: string) => {
      // OAuth2PasswordRequestForm expects application/x-www-form-urlencoded
      const formData = new URLSearchParams();
      formData.append('username', username);
      formData.append('password', password);
      
      const res = await request('/api/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: formData.toString(),
        authRequired: false,
      });
      
      localStorage.setItem('token', res.access_token);
      
      // Get user profile
      const user = await request('/api/auth/me');
      localStorage.setItem('user', JSON.stringify(user));
      return { token: res.access_token, user };
    },
    logout: () => {
      localStorage.removeItem('token');
      localStorage.removeItem('user');
    },
    me: async () => {
      return request('/api/auth/me');
    }
  },
  
  reports: {
    dashboard: async () => {
      return request('/api/reports/dashboard');
    },
    downloadPdf: async () => {
      const blob = await request('/api/reports/pdf');
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `elite_scanner_exec_report_${new Date().toISOString().slice(0, 10)}.pdf`);
      document.body.appendChild(link);
      link.click();
      link.remove();
    }
  },
  
  scans: {
    getAssets: async () => {
      return request('/api/scans/assets');
    },
    createAsset: async (name: string, type: string, criticality: string, owner: string, metadata: any) => {
      return request('/api/scans/assets', {
        method: 'POST',
        body: JSON.stringify({ name, type, criticality, owner, metadata_fields: metadata })
      });
    },
    triggerScan: async (assetId: number, scannerType: string) => {
      return request(`/api/scans/trigger?asset_id=${assetId}&scanner_type=${scannerType}`, {
        method: 'POST'
      });
    },
    getHistory: async () => {
      return request('/api/scans/history');
    },
    getVulnerabilities: async () => {
      return request('/api/scans/vulnerabilities');
    },
    updateVulnStatus: async (id: number, status: string) => {
      return request(`/api/scans/vulnerabilities/${id}/status?new_status=${status}`, {
        method: 'POST'
      });
    }
  },

  audit: {
    getIdentities: async () => {
      return request('/api/audit/identities');
    },
    getFindings: async () => {
      return request('/api/audit/findings');
    },
    triggerAnalysis: async () => {
      return request('/api/audit/analyze', { method: 'POST' });
    },
    resolveFinding: async (id: number) => {
      return request(`/api/audit/findings/${id}/resolve`, { method: 'POST' });
    },
    getLogs: async () => {
      return request('/api/audit/logs');
    },
    ingestLog: async (logPayload: any) => {
      return request('/api/audit/logs/ingest', {
        method: 'POST',
        body: JSON.stringify(logPayload)
      });
    }
  },

  compliance: {
    getControls: async () => {
      return request('/api/compliance/controls');
    },
    evaluateControl: async (id: number) => {
      return request(`/api/compliance/controls/${id}/evaluate`, { method: 'POST' });
    },
    getEvidence: async () => {
      return request('/api/compliance/evidence');
    },
    downloadEvidence: async (id: number) => {
      return request(`/api/compliance/evidence/${id}/download`);
    }
  },

  policies: {
    list: async () => {
      return request('/api/policies');
    },
    get: async (slug: string) => {
      return request(`/api/policies/${slug}`);
    },
    create: async (title: string, category: string, content: string) => {
      return request('/api/policies', {
        method: 'POST',
        body: JSON.stringify({ title, category, content })
      });
    },
    createVersion: async (id: number, content: string) => {
      return request(`/api/policies/${id}/version`, {
        method: 'POST',
        body: JSON.stringify({ content })
      });
    },
    approveVersion: async (versionId: number) => {
      return request(`/api/policies/version/${versionId}/approve`, { method: 'POST' });
    }
  }
};
