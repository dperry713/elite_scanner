import React, { useState, useEffect } from 'react';
import { 
  Users, 
  Server, 
  CheckSquare, 
  FileText, 
  Activity, 
  LogOut, 
  Plus, 
  RefreshCw, 
  AlertTriangle, 
  Play, 
  ShieldAlert,
  Download,
  CheckCircle,
  Eye
} from 'lucide-react';
import { api } from './services/api';

export interface UserProfile {
  id: number;
  email: string;
  is_active: boolean;
  role_id: number | null;
  role_name: string | null;
  permissions: string[];
}

export interface Asset {
  id: number;
  name: string;
  type: string;
  criticality: string;
  owner: string;
  metadata_fields?: {
    OS?: string;
    IP?: string;
  };
  risk_scores?: RiskScore[];
}

export interface RiskScore {
  id: number;
  asset_id: number;
  score: number;
  cvss_components: any;
  contextual_weight: number;
  calculated_at: string;
}

export interface Vulnerability {
  id: number;
  cve_id: string | null;
  title: string;
  description: string;
  cvss_score: number;
  severity: string;
  status: string;
  asset_id: number;
  asset?: Asset;
  first_seen: string;
  remediated_at: string | null;
}

export interface ScanResult {
  id: number;
  scanner_type: string;
  status: string;
  started_at: string;
  completed_at: string | null;
  vulnerabilities_found: number;
}

export interface IAMIdentity {
  id: number;
  username: string;
  provider: string;
  roles_assigned: string[];
  policies_attached: string[];
  last_active: string;
  is_dormant: boolean;
}

export interface AuditFinding {
  id: number;
  identity_id: number | null;
  type: string;
  description: string;
  severity: string;
  status: string;
  identity?: IAMIdentity;
  created_at: string;
}

export interface ComplianceControl {
  id: number;
  framework: string;
  requirement_id: string;
  title: string;
  description: string;
  status: string;
  last_evaluated: string;
}

export interface Evidence {
  id: number;
  control_id: number;
  file_name: string;
  file_hash: string;
  file_url: string;
  collected_at: string;
  collector_type: string;
  data?: any;
}

export interface Policy {
  id: number;
  title: string;
  slug: string;
  category: string;
  current_version: number;
}

export interface PolicyVersion {
  id: number;
  policy_id: number;
  version: number;
  content: string;
  status: string;
  approved_by: string | null;
  created_at: string;
}

export interface PolicyDetails {
  policy: Policy;
  active_version: PolicyVersion | null;
  history: PolicyVersion[];
}

export interface LogEntry {
  id: number;
  timestamp: string;
  source_system: string;
  event_name: string;
  user_identity: string | null;
  ip_address: string | null;
  status: string;
  raw_payload: any;
  is_anomaly: boolean;
}

export interface DashboardStats {
  total_assets: number;
  open_vulnerabilities: number;
  compliance_percentage: number;
  active_findings: number;
  siem_anomalies: number;
}

export interface SecurityAdvisory {
  priority: string;
  category: string;
  message: string;
}

export interface AssetPosture {
  id: number;
  name: string;
  type: string;
  criticality: string;
  risk_score: number;
}

export interface DashboardData {
  stats: DashboardStats;
  vulnerability_distribution: {
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
  };
  asset_postures: AssetPosture[];
  recent_scans: {
    id: number;
    scanner_type: string;
    status: string;
    completed_at: string | null;
    vulnerabilities_found: number;
  }[];
  security_advisories: SecurityAdvisory[];
}

export default function App() {
  const [token, setToken] = useState<string | null>(localStorage.getItem('token'));
  const [user, setUser] = useState<UserProfile | null>(null);
  
  // Login State
  const [email, setEmail] = useState<string>('admin@elitescanner.local');
  const [password, setPassword] = useState<string>('AdminSecure2026!');
  const [loginError, setLoginError] = useState<string>('');
  const [loginLoading, setLoginLoading] = useState<boolean>(false);

  // Nav State
  const [activeTab, setActiveTab] = useState<'dashboard' | 'audits' | 'scans' | 'compliance' | 'policies' | 'logs'>('dashboard');

  // Dashboard state
  const [dashboardData, setDashboardData] = useState<DashboardData | null>(null);
  const [dashLoading, setDashLoading] = useState<boolean>(true);

  // Audit state
  const [identities, setIdentities] = useState<IAMIdentity[]>([]);
  const [findings, setFindings] = useState<AuditFinding[]>([]);
  const [auditLoading, setAuditLoading] = useState<boolean>(false);

  // Scans/Assets state
  const [assets, setAssets] = useState<Asset[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [scanHistory, setScanHistory] = useState<ScanResult[]>([]);
  const [scansLoading, setScansLoading] = useState<boolean>(false);
  const [showAddAsset, setShowAddAsset] = useState<boolean>(false);
  
  // Add Asset Form state
  const [assetName, setAssetName] = useState<string>('');
  const [assetType, setAssetType] = useState<string>('host');
  const [assetCrit, setAssetCrit] = useState<string>('Medium');
  const [assetOwner, setAssetOwner] = useState<string>('Security Ops');
  const [assetIP, setAssetIP] = useState<string>('');
  const [assetOS, setAssetOS] = useState<string>('');

  // Compliance state
  const [controls, setControls] = useState<ComplianceControl[]>([]);
  const [evidenceList, setEvidenceList] = useState<Evidence[]>([]);
  const [compLoading, setCompLoading] = useState<boolean>(false);
  const [selectedEvidence, setSelectedEvidence] = useState<Evidence | null>(null);

  // Policies state
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [selectedPolicy, setSelectedPolicy] = useState<PolicyDetails | null>(null);
  const [policyContent, setPolicyContent] = useState<string>('');
  const [policyLoading, setPolicyLoading] = useState<boolean>(false);

  // SIEM logs state
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [showInjectLog, setShowInjectLog] = useState<boolean>(false);
  const [logSource, setLogSource] = useState<string>('Linux Syslog');
  const [logEvent, setLogEvent] = useState<string>('SSH Login Attempt');
  const [logUser, setLogUser] = useState<string>('root');
  const [logIP, setLogIP] = useState<string>('185.190.140.99');
  const [logStatus, setLogStatus] = useState<string>('Failure');
  const [logPayload, setLogPayload] = useState<string>('{"message": "Failed password for root"}');

  // Load user from storage
  useEffect(() => {
    const savedUser = localStorage.getItem('user');
    if (savedUser) {
      setUser(JSON.parse(savedUser));
    }
  }, [token]);

  // Load View Data
  useEffect(() => {
    if (!token) return;
    loadDashboard();
  }, [token]);

  useEffect(() => {
    if (!token) return;
    if (activeTab === 'dashboard') loadDashboard();
    if (activeTab === 'audits') loadAudits();
    if (activeTab === 'scans') loadScans();
    if (activeTab === 'compliance') loadCompliance();
    if (activeTab === 'policies') loadPolicies();
    if (activeTab === 'logs') loadLogs();
  }, [activeTab]);

  const loadDashboard = async () => {
    try {
      setDashLoading(true);
      const data = await api.reports.dashboard();
      setDashboardData(data);
    } catch (err: any) {
      console.error(err);
    } finally {
      setDashLoading(false);
    }
  };

  const loadAudits = async () => {
    try {
      setAuditLoading(true);
      const ids = await api.audit.getIdentities();
      const fnds = await api.audit.getFindings();
      setIdentities(ids);
      setFindings(fnds);
    } catch (err) {
      console.error(err);
    } finally {
      setAuditLoading(false);
    }
  };

  const loadScans = async () => {
    try {
      setScansLoading(true);
      const ast = await api.scans.getAssets();
      const vul = await api.scans.getVulnerabilities();
      const hist = await api.scans.getHistory();
      setAssets(ast);
      setVulnerabilities(vul);
      setScanHistory(hist);
    } catch (err) {
      console.error(err);
    } finally {
      setScansLoading(false);
    }
  };

  const loadCompliance = async () => {
    try {
      setCompLoading(true);
      const ctrls = await api.compliance.getControls();
      const ev = await api.compliance.getEvidence();
      setControls(ctrls);
      setEvidenceList(ev);
    } catch (err) {
      console.error(err);
    } finally {
      setCompLoading(false);
    }
  };

  const loadPolicies = async () => {
    try {
      setPolicyLoading(true);
      const list = await api.policies.list();
      setPolicies(list);
      if (list.length > 0 && !selectedPolicy) {
        fetchPolicyDetails(list[0].slug);
      }
    } catch (err) {
      console.error(err);
    } finally {
      setPolicyLoading(false);
    }
  };

  const fetchPolicyDetails = async (slug: string) => {
    try {
      const details = await api.policies.get(slug);
      setSelectedPolicy(details);
      setPolicyContent(details.active_version?.content || '');
    } catch (err) {
      console.error(err);
    }
  };

  const loadLogs = async () => {
    try {
      const lgs = await api.audit.getLogs();
      setLogs(lgs);
    } catch (err) {
      console.error(err);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      setLoginLoading(true);
      setLoginError('');
      const res = await api.auth.login(email, password);
      setToken(res.token);
      setUser(res.user);
    } catch (err: any) {
      setLoginError(err.message || 'Incorrect credentials');
    } finally {
      setLoginLoading(false);
    }
  };

  const handleLogout = () => {
    api.auth.logout();
    setToken(null);
    setUser(null);
  };

  // Trigger Scanner Task
  const triggerScan = async (assetId: number, type: string) => {
    try {
      alert(`Vulnerability scan triggered via worker queue for asset ID ${assetId} with ${type}.`);
      await api.scans.triggerScan(assetId, type);
      setTimeout(() => {
        loadScans();
      }, 3000); // Poll scan status shortly after
    } catch (err: any) {
      alert(err.message);
    }
  };

  // Mitigate CVE status
  const mitigateVuln = async (vulnId: number, status: string) => {
    try {
      await api.scans.updateVulnStatus(vulnId, status);
      loadScans();
    } catch (err: any) {
      alert(err.message);
    }
  };

  // Ingest manual Asset
  const createAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.scans.createAsset(assetName, assetType, assetCrit, assetOwner, { OS: assetOS, IP: assetIP });
      setAssetName('');
      setAssetIP('');
      setAssetOS('');
      setShowAddAsset(false);
      loadScans();
    } catch (err: any) {
      alert(err.message);
    }
  };

  // Resolve IAM access finding
  const resolveFinding = async (findingId: number) => {
    try {
      await api.audit.resolveFinding(findingId);
      loadAudits();
    } catch (err: any) {
      alert(err.message);
    }
  };

  // Run IAM analysis engine
  const triggerAuditAnalysis = async () => {
    try {
      await api.audit.triggerAnalysis();
      loadAudits();
      alert('Security analyzer completed. Any access escalations have been logged.');
    } catch (err: any) {
      alert(err.message);
    }
  };

  // Evaluate PCI requirement
  const evaluateControl = async (id: number) => {
    try {
      await api.compliance.evaluateControl(id);
      loadCompliance();
      alert('Control evaluation completed. Cryptographically signed evidence has been archived.');
    } catch (err: any) {
      alert(err.message);
    }
  };

  // Download evidence details
  const viewEvidence = async (id: number) => {
    try {
      const data = await api.compliance.downloadEvidence(id);
      setSelectedEvidence(data);
    } catch (err: any) {
      alert(err.message);
    }
  };

  // Save policy markdown edits
  const savePolicyEdits = async () => {
    if (!selectedPolicy) return;
    try {
      const pId = selectedPolicy.policy.id;
      const v = await api.policies.createVersion(pId, policyContent);
      await api.policies.approveVersion(v.id);
      fetchPolicyDetails(selectedPolicy.policy.slug);
      alert('Policy updated and approved.');
    } catch (err: any) {
      alert(err.message);
    }
  };

  // Inject SIEM log event
  const injectSiemLog = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      let payloadObj = {};
      try {
        payloadObj = JSON.parse(logPayload);
      } catch {
        alert("Payload must be valid JSON");
        return;
      }
      await api.audit.ingestLog({
        source_system: logSource,
        event_name: logEvent,
        user_identity: logUser,
        ip_address: logIP,
        status: logStatus,
        raw_payload: payloadObj
      });
      setShowInjectLog(false);
      loadLogs();
      alert('Log ingested. Checked against SIEM correlation rule filters.');
    } catch (err: any) {
      alert(err.message);
    }
  };

  if (!token) {
    return (
      <div className="login-container">
        <div className="glass-card login-card">
          <div className="login-header">
            <div className="login-logo">🛡️</div>
            <h2 className="header-title" style={{ fontSize: '24px', marginBottom: '8px' }}>ELITE SCANNER</h2>
            <p style={{ color: 'var(--text-muted)', fontSize: '13px' }}>
              Enterprise Compliance & Security Automation Platform
            </p>
          </div>
          
          {loginError && (
            <div style={{ color: 'var(--color-danger)', fontSize: '13px', background: 'rgba(244,63,94,0.1)', padding: '10px', borderRadius: '6px', border: '1px solid rgba(244,63,94,0.2)' }}>
              {loginError}
            </div>
          )}

          <form onSubmit={handleLogin} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div className="form-group">
              <label className="form-label">Email Address</label>
              <input 
                type="email" 
                className="form-input" 
                value={email} 
                onChange={(e) => setEmail(e.target.value)} 
                required 
              />
            </div>
            <div className="form-group">
              <label className="form-label">Password</label>
              <input 
                type="password" 
                className="form-input" 
                value={password} 
                onChange={(e) => setPassword(e.target.value)} 
                required 
              />
            </div>
            
            <button type="submit" className="btn btn-primary" style={{ width: '100%', justifyContent: 'center', marginTop: '8px' }} disabled={loginLoading}>
              {loginLoading ? 'Authenticating...' : 'Sign In'}
            </button>
          </form>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '11px', color: 'var(--text-muted)', borderTop: '1px solid var(--border-color)', paddingTop: '16px' }}>
            <p>Mock accounts to test authentication levels:</p>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.2fr', gap: '4px' }}>
              <span><b>admin@elitescanner.local</b></span> <span>AdminSecure2026! (Full Root)</span>
              <span><b>engineer@elitescanner.local</b></span> <span>EngineerSecure2026! (SecOps)</span>
              <span><b>auditor@elitescanner.local</b></span> <span>AuditorSecure2026! (Read Only)</span>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="app-container">
      {/* Sidebar Navigation */}
      <aside className="sidebar">
        <div className="brand-section">
          <span className="brand-logo">🛡️</span>
          <span>ELITE SCANNER</span>
        </div>

        <ul className="nav-links">
          <li>
            <a 
              className={`nav-item ${activeTab === 'dashboard' ? 'active' : ''}`}
              onClick={() => setActiveTab('dashboard')}
            >
              <Activity /> Dashboard
            </a>
          </li>
          <li>
            <a 
              className={`nav-item ${activeTab === 'audits' ? 'active' : ''}`}
              onClick={() => setActiveTab('audits')}
            >
              <Users /> IAM Access Audit
            </a>
          </li>
          <li>
            <a 
              className={`nav-item ${activeTab === 'scans' ? 'active' : ''}`}
              onClick={() => setActiveTab('scans')}
            >
              <Server /> Vulnerability Scanner
            </a>
          </li>
          <li>
            <a 
              className={`nav-item ${activeTab === 'compliance' ? 'active' : ''}`}
              onClick={() => setActiveTab('compliance')}
            >
              <CheckSquare /> PCI DSS Compliance
            </a>
          </li>
          <li>
            <a 
              className={`nav-item ${activeTab === 'policies' ? 'active' : ''}`}
              onClick={() => setActiveTab('policies')}
            >
              <FileText /> Policy Hub
            </a>
          </li>
          <li>
            <a 
              className={`nav-item ${activeTab === 'logs' ? 'active' : ''}`}
              onClick={() => setActiveTab('logs')}
            >
              <ShieldAlert /> SIEM Logs Ingestion
            </a>
          </li>
        </ul>

        {user && (
          <div className="user-profile">
            <div className="profile-info">
              <div className="avatar">
                {user.email.substring(0, 2).toUpperCase()}
              </div>
              <div className="user-details">
                <span className="user-email" title={user.email}>{user.email}</span>
                <span className="user-role">{user.role_name}</span>
              </div>
            </div>
            <button onClick={handleLogout} className="btn btn-secondary" style={{ width: '100%', justifyContent: 'center', marginTop: '12px' }}>
              <LogOut size={14} /> Log Out
            </button>
          </div>
        )}
      </aside>

      {/* Main Panel Content */}
      <main className="main-content">
        
        {/* VIEW 1: EXECUTIVE DASHBOARD */}
        {activeTab === 'dashboard' && (
          <>
            <div className="header-panel">
              <div>
                <h1 className="header-title">Executive Security Summary</h1>
                <p style={{ color: 'var(--text-muted)', fontSize: '14px', marginTop: '4px' }}>
                  Real-time GRC alignment & advisory metrics
                </p>
              </div>
              <div className="header-actions">
                <button onClick={loadDashboard} className="btn btn-secondary">
                  <RefreshCw size={14} /> Refresh metrics
                </button>
                <button onClick={() => api.reports.downloadPdf()} className="btn btn-primary">
                  <Download size={14} /> Download PDF Report
                </button>
              </div>
            </div>

            {dashLoading ? (
              <div style={{ padding: '40px', textAlign: 'center' }}>Analyzing system databases...</div>
            ) : dashboardData ? (
              <>
                <div className="metrics-grid">
                  <div className="glass-card metric-card">
                    <div>
                      <span className="metric-label">Monitored Assets</span>
                      <div className="metric-number">{dashboardData.stats.total_assets}</div>
                    </div>
                    <div className="metric-icon-box">
                      <Server size={20} />
                    </div>
                  </div>

                  <div className="glass-card metric-card">
                    <div>
                      <span className="metric-label">Open CVEs</span>
                      <div className="metric-number" style={{ color: dashboardData.stats.open_vulnerabilities > 0 ? 'var(--color-danger)' : 'var(--color-success)' }}>
                        {dashboardData.stats.open_vulnerabilities}
                      </div>
                    </div>
                    <div className="metric-icon-box">
                      <ShieldAlert size={20} />
                    </div>
                  </div>

                  <div className="glass-card metric-card">
                    <div>
                      <span className="metric-label">PCI DSS v4 Alignment</span>
                      <div className="metric-number" style={{ color: dashboardData.stats.compliance_percentage === 100 ? 'var(--color-success)' : 'var(--color-warning)' }}>
                        {dashboardData.stats.compliance_percentage}%
                      </div>
                    </div>
                    <div className="metric-icon-box">
                      <CheckSquare size={20} />
                    </div>
                  </div>

                  <div className="glass-card metric-card">
                    <div>
                      <span className="metric-label">Access Audits Alerts</span>
                      <div className="metric-number" style={{ color: dashboardData.stats.active_findings > 0 ? 'var(--color-danger)' : 'var(--color-success)' }}>
                        {dashboardData.stats.active_findings}
                      </div>
                    </div>
                    <div className="metric-icon-box">
                      <Users size={20} />
                    </div>
                  </div>
                </div>

                <div className="dashboard-grid">
                  <div className="glass-card">
                    <h2 className="glass-card-header">Vulnerability Risk Distribution</h2>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px', marginTop: '10px' }}>
                      
                      {/* Custom SVG Bar Chart */}
                      <svg width="100%" height="200" style={{ background: 'rgba(0,0,0,0.1)', borderRadius: '8px', padding: '16px' }}>
                        {/* Y axis lines */}
                        <line x1="40" y1="20" x2="100%" y2="20" stroke="rgba(255,255,255,0.05)" />
                        <line x1="40" y1="70" x2="100%" y2="70" stroke="rgba(255,255,255,0.05)" />
                        <line x1="40" y1="120" x2="100%" y2="120" stroke="rgba(255,255,255,0.05)" />
                        <line x1="40" y1="170" x2="100%" y2="170" stroke="rgba(255,255,255,0.1)" />
                        
                        {/* Bars for CVEs */}
                        {(() => {
                          const maxVal = Math.max(
                            dashboardData.vulnerability_distribution.Critical || 0,
                            dashboardData.vulnerability_distribution.High || 0,
                            dashboardData.vulnerability_distribution.Medium || 0,
                            dashboardData.vulnerability_distribution.Low || 0,
                            1
                          );
                          const getH = (val: number) => ((val || 0) / maxVal) * 130;
                          
                          const categories = [
                            { label: "Critical", val: dashboardData.vulnerability_distribution.Critical, color: "var(--color-danger)" },
                            { label: "High", val: dashboardData.vulnerability_distribution.High, color: "var(--color-warning)" },
                            { label: "Medium", val: dashboardData.vulnerability_distribution.Medium, color: "var(--color-info)" },
                            { label: "Low", val: dashboardData.vulnerability_distribution.Low, color: "var(--text-muted)" }
                          ];

                          return categories.map((cat, i) => {
                            const barH = getH(cat.val);
                            const x = 80 + i * 110;
                            return (
                              <g key={cat.label}>
                                <rect 
                                  x={x} 
                                  y={170 - barH} 
                                  width="45" 
                                  height={barH} 
                                  fill={cat.color} 
                                  rx="4"
                                  style={{ filter: 'drop-shadow(0 4px 8px rgba(0,0,0,0.3))' }}
                                />
                                <text x={x + 22.5} y="190" fill="var(--text-muted)" fontSize="11" textAnchor="middle">{cat.label}</text>
                                <text x={x + 22.5} y={160 - barH} fill="var(--text-primary)" fontSize="12" fontWeight="bold" textAnchor="middle">{cat.val || 0}</text>
                              </g>
                            );
                          });
                        })()}
                      </svg>
                    </div>
                  </div>

                  <div className="glass-card">
                    <h2 className="glass-card-header">Security Advisories</h2>
                    <div className="advisory-list">
                      {dashboardData.security_advisories.map((rec: SecurityAdvisory, i: number) => (
                        <div key={i} className={`advisory-item ${rec.priority.toLowerCase()}`}>
                          <div className="advisory-title" style={{ 
                            color: rec.priority === 'Critical' ? 'var(--color-danger)' : 
                                   rec.priority === 'High' ? 'var(--color-warning)' : 'var(--color-success)'
                          }}>
                            {rec.category} • {rec.priority} Priority
                          </div>
                          <p style={{ margin: 0 }}>{rec.message}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="glass-card">
                  <h2 className="glass-card-header">Host Risk Rankings</h2>
                  <div className="table-container">
                    <table className="custom-table">
                      <thead>
                        <tr>
                          <th>Asset Name</th>
                          <th>Resource Type</th>
                          <th>Criticality</th>
                          <th>Composite Risk Score</th>
                          <th>Action Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {dashboardData.asset_postures.map((asset: AssetPosture) => (
                          <tr key={asset.id}>
                            <td><b>{asset.name}</b></td>
                            <td>{asset.type}</td>
                            <td>
                              <span className={`badge badge-${asset.criticality.toLowerCase()}`}>
                                {asset.criticality}
                              </span>
                            </td>
                            <td>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                <div style={{ flexGrow: 1, height: '6px', background: 'rgba(255,255,255,0.05)', borderRadius: '3px', width: '100px', overflow: 'hidden' }}>
                                  <div style={{ 
                                    height: '100%', 
                                    width: `${asset.risk_score * 10}%`,
                                    background: asset.risk_score > 7 ? 'var(--color-danger)' : asset.risk_score > 4 ? 'var(--color-warning)' : 'var(--color-success)'
                                  }} />
                                </div>
                                <b>{asset.risk_score} / 10</b>
                              </div>
                            </td>
                            <td>
                              {asset.risk_score > 0 ? (
                                <span style={{ color: 'var(--color-warning)', display: 'flex', alignItems: 'center', gap: '4px', fontSize: '13px' }}>
                                  <AlertTriangle size={12} /> Mitigate CVEs
                                </span>
                              ) : (
                                <span style={{ color: 'var(--color-success)', display: 'flex', alignItems: 'center', gap: '4px', fontSize: '13px' }}>
                                  <CheckCircle size={12} /> Compliant
                                </span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </>
            ) : (
              <div>No dashboard report available. Seed DB first.</div>
            )}
          </>
        )}

        {/* VIEW 2: IAM ACCESS AUDIT */}
        {activeTab === 'audits' && (
          <>
            <div className="header-panel">
              <div>
                <h1 className="header-title">Identity Access Management Audit</h1>
                <p style={{ color: 'var(--text-muted)', fontSize: '14px', marginTop: '4px' }}>
                  Auditing credentials, dormant entities, and privilege escalation configurations
                </p>
              </div>
              <div className="header-actions">
                <button onClick={triggerAuditAnalysis} className="btn btn-primary" disabled={auditLoading}>
                  <Play size={14} /> Run IAM Analysis Rules
                </button>
              </div>
            </div>

            <div className="dashboard-grid">
              <div className="glass-card" style={{ gridColumn: 'span 2' }}>
                <h2 className="glass-card-header">Unresolved IAM Violations ({findings.filter(f => f.status === 'Open').length})</h2>
                <div className="table-container">
                  <table className="custom-table">
                    <thead>
                      <tr>
                        <th>Finding ID</th>
                        <th>Alert Type</th>
                        <th>Resource Identity</th>
                        <th>Description</th>
                        <th>Threat Severity</th>
                        <th>Status</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {findings.map((finding) => (
                        <tr key={finding.id}>
                          <td>#{finding.id}</td>
                          <td>
                            <span style={{ color: finding.type === 'ExcessivePrivilege' ? 'var(--color-danger)' : 'var(--color-warning)', fontWeight: 'bold' }}>
                              {finding.type}
                            </span>
                          </td>
                          <td>
                            {finding.identity ? (
                              <span>{finding.identity.username} ({finding.identity.provider})</span>
                            ) : (
                              <span>SIEM Log Alert</span>
                            )}
                          </td>
                          <td style={{ maxWidth: '300px' }}>{finding.description}</td>
                          <td>
                            <span className={`badge badge-${finding.severity.toLowerCase()}`}>
                              {finding.severity}
                            </span>
                          </td>
                          <td>
                            <span style={{ color: finding.status === 'Open' ? 'var(--color-danger)' : 'var(--color-success)' }}>
                              {finding.status}
                            </span>
                          </td>
                          <td>
                            {finding.status === 'Open' && (
                              <button onClick={() => resolveFinding(finding.id)} className="btn btn-secondary" style={{ padding: '4px 8px', fontSize: '11px' }}>
                                Resolve Finding
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                      {findings.length === 0 && (
                        <tr><td colSpan={7} style={{ textAlign: 'center' }}>No audit findings available. Run IAM Analysis first.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            <div className="glass-card">
              <h2 className="glass-card-header">Monitored IAM Accounts ({identities.length})</h2>
              <div className="table-container">
                <table className="custom-table">
                  <thead>
                    <tr>
                      <th>Account Name</th>
                      <th>Identity Source</th>
                      <th>Assigned Groups/Roles</th>
                      <th>Attached Security Policies</th>
                      <th>Last Console Activity</th>
                      <th>State</th>
                    </tr>
                  </thead>
                  <tbody>
                    {identities.map((id) => (
                      <tr key={id.id}>
                        <td><b>{id.username}</b></td>
                        <td>
                          <span style={{ textTransform: 'uppercase', background: 'rgba(255,255,255,0.05)', padding: '2px 6px', borderRadius: '4px', fontSize: '11px' }}>
                            {id.provider}
                          </span>
                        </td>
                        <td>{id.roles_assigned.join(', ') || 'No Assigned Roles'}</td>
                        <td>{id.policies_attached.join(', ') || 'Direct Attached'}</td>
                        <td>{new Date(id.last_active).toLocaleDateString()}</td>
                        <td>
                          {id.is_dormant ? (
                            <span className="badge badge-high">Dormant</span>
                          ) : (
                            <span className="badge badge-compliant">Active</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}

        {/* VIEW 3: VULNERABILITY SCANNER */}
        {activeTab === 'scans' && (
          <>
            <div className="header-panel">
              <div>
                <h1 className="header-title">Vulnerability Scanner Orchestrator</h1>
                <p style={{ color: 'var(--text-muted)', fontSize: '14px', marginTop: '4px' }}>
                  Schedule scans, deduplicate CVE lists, and audit network hosts and source repositories
                </p>
              </div>
              <div className="header-actions">
                <button onClick={() => setShowAddAsset(true)} className="btn btn-primary">
                  <Plus size={14} /> Register Asset
                </button>
              </div>
            </div>

            {/* Register Asset Modal PopUp */}
            {showAddAsset && (
              <div className="login-container" style={{ position: 'fixed', top: 0, left: 0, zIndex: 100, background: 'rgba(15, 23, 42, 0.85)', backdropFilter: 'blur(8px)' }}>
                <div className="glass-card" style={{ width: '450px', padding: '30px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '20px' }}>
                    <h3 style={{ fontSize: '18px', fontWeight: 'bold' }}>Register Production Asset</h3>
                    <button onClick={() => setShowAddAsset(false)} style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }}>X</button>
                  </div>
                  <form onSubmit={createAsset} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                    <div className="form-group">
                      <label className="form-label">Asset Name</label>
                      <input type="text" className="form-input" value={assetName} onChange={e => setAssetName(e.target.value)} required />
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
                      <div className="form-group">
                        <label className="form-label">Asset Type</label>
                        <select className="form-select" value={assetType} onChange={e => setAssetType(e.target.value)}>
                          <option value="host">Host Server</option>
                          <option value="cloud_vm">Cloud VM</option>
                          <option value="cloud_db">Cloud Database</option>
                          <option value="saas_app">SaaS App</option>
                        </select>
                      </div>
                      <div className="form-group">
                        <label className="form-label">Business Criticality</label>
                        <select className="form-select" value={assetCrit} onChange={e => setAssetCrit(e.target.value)}>
                          <option value="Low">Low</option>
                          <option value="Medium">Medium</option>
                          <option value="High">High</option>
                          <option value="Critical">Critical</option>
                        </select>
                      </div>
                    </div>
                    <div className="form-group">
                      <label className="form-label">System IP Address</label>
                      <input type="text" className="form-input" value={assetIP} onChange={e => setAssetIP(e.target.value)} placeholder="e.g. 10.0.1.4" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">OS / Platform</label>
                      <input type="text" className="form-input" value={assetOS} onChange={e => setAssetOS(e.target.value)} placeholder="e.g. Ubuntu 22.04" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Asset Owner</label>
                      <input type="text" className="form-input" value={assetOwner} onChange={e => setAssetOwner(e.target.value)} placeholder="e.g. Security Ops" />
                    </div>
                    <button type="submit" className="btn btn-primary" style={{ justifyContent: 'center' }}>Save Asset</button>
                  </form>
                </div>
              </div>
            )}

            <div className="glass-card">
              <h2 className="glass-card-header">
                <span>Infrastructure & Code Assets ({assets.length})</span>
                {scansLoading && <span style={{ fontSize: '12px', color: 'var(--color-accent)' }}>Syncing...</span>}
              </h2>
              <div className="table-container">
                <table className="custom-table">
                  <thead>
                    <tr>
                      <th>Asset Name</th>
                      <th>Type</th>
                      <th>Criticality</th>
                      <th>Owner Group</th>
                      <th>OS / Platform</th>
                      <th>Risk Score</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {assets.map((asset) => (
                      <tr key={asset.id}>
                        <td><b>{asset.name}</b></td>
                        <td>{asset.type}</td>
                        <td>
                          <span className={`badge badge-${asset.criticality.toLowerCase()}`}>
                            {asset.criticality}
                          </span>
                        </td>
                        <td>{asset.owner}</td>
                        <td>{asset.metadata_fields?.OS || 'N/A'} (IP: {asset.metadata_fields?.IP || 'N/A'})</td>
                        <td>
                          <b style={{ color: 'var(--color-accent)' }}>
                            {asset.risk_scores && asset.risk_scores.length > 0 ? asset.risk_scores[asset.risk_scores.length - 1].score : '0.0'}
                          </b>
                        </td>
                        <td>
                          <div style={{ display: 'flex', gap: '8px' }}>
                            <button onClick={() => triggerScan(asset.id, 'Nmap')} className="btn btn-secondary" style={{ padding: '6px 10px', fontSize: '11px' }}>
                              <Play size={10} /> Nmap Network
                            </button>
                            <button onClick={() => triggerScan(asset.id, 'Semgrep')} className="btn btn-secondary" style={{ padding: '6px 10px', fontSize: '11px' }}>
                              <Play size={10} /> Semgrep SAST
                            </button>
                            <button onClick={() => triggerScan(asset.id, 'ZAP')} className="btn btn-secondary" style={{ padding: '6px 10px', fontSize: '11px' }}>
                              <Play size={10} /> ZAP DAST
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="glass-card">
              <h2 className="glass-card-header">Deduplicated Vulnerabilities ({vulnerabilities.length})</h2>
              <div className="table-container">
                <table className="custom-table">
                  <thead>
                    <tr>
                      <th>CVE / CWE ID</th>
                      <th>Title / Issue</th>
                      <th>Affected Asset</th>
                      <th>CVSS Base</th>
                      <th>Severity</th>
                      <th>Status</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {vulnerabilities.map((vuln) => (
                      <tr key={vuln.id}>
                        <td><b>{vuln.cve_id || 'Custom'}</b></td>
                        <td style={{ maxWidth: '280px' }}>
                          <span style={{ fontWeight: '500' }}>{vuln.title}</span>
                          <p style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '4px' }}>{vuln.description}</p>
                        </td>
                        <td>{vuln.asset ? vuln.asset.name : `Asset ID: ${vuln.asset_id}`}</td>
                        <td><b>{vuln.cvss_score}</b></td>
                        <td>
                          <span className={`badge badge-${vuln.severity.toLowerCase()}`}>
                            {vuln.severity}
                          </span>
                        </td>
                        <td>
                          <span style={{ 
                            fontWeight: 'bold', 
                            color: vuln.status === 'Open' ? 'var(--color-danger)' : 
                                   vuln.status === 'Mitigated' ? 'var(--color-success)' : 'var(--text-muted)' 
                          }}>
                            {vuln.status}
                          </span>
                        </td>
                        <td>
                          <div style={{ display: 'flex', gap: '4px' }}>
                            {vuln.status === 'Open' && (
                              <>
                                <button onClick={() => mitigateVuln(vuln.id, 'Mitigated')} className="btn btn-secondary" style={{ padding: '4px 8px', fontSize: '11.5px', color: 'var(--color-success)' }}>
                                  Mitigate
                                </button>
                                <button onClick={() => mitigateVuln(vuln.id, 'FalsePositive')} className="btn btn-secondary" style={{ padding: '4px 8px', fontSize: '11.5px', color: 'var(--text-muted)' }}>
                                  False Positive
                                </button>
                              </>
                            )}
                            {vuln.status !== 'Open' && (
                              <button onClick={() => mitigateVuln(vuln.id, 'Open')} className="btn btn-secondary" style={{ padding: '4px 8px', fontSize: '11.5px' }}>
                                Reopen
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                    {vulnerabilities.length === 0 && (
                      <tr><td colSpan={7} style={{ textAlign: 'center' }}>No vulnerabilities recorded. Trigger a scan above to ingest issues.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="glass-card">
              <h2 className="glass-card-header">Scanning Logs & Celery Task History ({scanHistory.length})</h2>
              <div className="table-container">
                <table className="custom-table">
                  <thead>
                    <tr>
                      <th>Scan ID</th>
                      <th>Scanner Module</th>
                      <th>Status</th>
                      <th>Triggered At</th>
                      <th>Completed At</th>
                      <th>Deduplicated Issues Ingested</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scanHistory.map((s) => (
                      <tr key={s.id}>
                        <td>#{s.id}</td>
                        <td>{s.scanner_type}</td>
                        <td>
                          <span className={`badge ${s.status === 'Completed' ? 'badge-compliant' : s.status === 'Failed' ? 'badge-critical' : 'badge-high'}`}>
                            {s.status}
                          </span>
                        </td>
                        <td>{new Date(s.started_at).toLocaleString()}</td>
                        <td>{s.completed_at ? new Date(s.completed_at).toLocaleString() : 'Running...'}</td>
                        <td><b>{s.vulnerabilities_found}</b></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}

        {/* VIEW 4: PCI DSS COMPLIANCE */}
        {activeTab === 'compliance' && (
          <>
            <div className="header-panel">
              <div>
                <h1 className="header-title">PCI DSS v4 compliance Alignment</h1>
                <p style={{ color: 'var(--text-muted)', fontSize: '14px', marginTop: '4px' }}>
                  Mapping technical controls to compliance policies and generating signed audit trails
                </p>
              </div>
              <div className="header-actions">
                <button onClick={loadCompliance} className="btn btn-secondary">
                  <RefreshCw size={14} /> Sync Status
                </button>
              </div>
            </div>

            <div className="dashboard-grid">
              <div className="glass-card" style={{ gridColumn: 'span 2' }}>
                <h2 className="glass-card-header">
                  <span>PCI DSS v4 Controls Matrix</span>
                  {compLoading && <span style={{ fontSize: '12px', color: 'var(--color-accent)' }}>Evaluating...</span>}
                </h2>
                <div className="table-container">
                  <table className="custom-table">
                    <thead>
                      <tr>
                        <th>Req ID</th>
                        <th>PCI Control Requirement</th>
                        <th>Standard Framework</th>
                        <th>Last Evaluated</th>
                        <th>Status</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {controls.map((ctrl) => (
                        <tr key={ctrl.id}>
                          <td><b>{ctrl.requirement_id}</b></td>
                          <td style={{ maxWidth: '300px' }}>
                            <span style={{ fontWeight: '600', color: 'var(--text-primary)' }}>{ctrl.title}</span>
                            <p style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: '4px' }}>{ctrl.description}</p>
                          </td>
                          <td>PCI-DSS-v4</td>
                          <td>{new Date(ctrl.last_evaluated).toLocaleString()}</td>
                          <td>
                            <span className={`badge ${ctrl.status === 'Compliant' ? 'badge-compliant' : 'badge-noncompliant'}`}>
                              {ctrl.status}
                            </span>
                          </td>
                          <td>
                            <button onClick={() => evaluateControl(ctrl.id)} className="btn btn-secondary" style={{ padding: '6px 10px', fontSize: '11px' }}>
                              <RefreshCw size={10} /> Evaluate & Sign
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            <div className="dashboard-grid">
              <div className="glass-card">
                <h2 className="glass-card-header">Evidence Ingestion Logs ({evidenceList.length})</h2>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', maxHeight: '350px', overflowY: 'auto' }}>
                  {evidenceList.map((ev) => (
                    <div key={ev.id} className="advisory-item low" style={{ borderLeftColor: 'var(--color-primary)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <div>
                        <b style={{ color: 'var(--text-primary)', fontSize: '13px' }}>{ev.file_name}</b>
                        <p style={{ fontSize: '11.5px', color: 'var(--text-muted)', margin: '4px 0 0 0', fontFamily: 'monospace' }}>
                          Hash SHA-256: {ev.file_hash.substring(0, 16)}...
                        </p>
                        <p style={{ fontSize: '11px', color: 'var(--text-secondary)', margin: '4px 0 0 0' }}>
                          Collector: {ev.collector_type} • {new Date(ev.collected_at).toLocaleDateString()}
                        </p>
                      </div>
                      <button onClick={() => viewEvidence(ev.id)} className="btn btn-secondary" style={{ padding: '4px 8px', fontSize: '11px' }}>
                        <Eye size={12} /> View
                      </button>
                    </div>
                  ))}
                </div>
              </div>

              <div className="glass-card">
                <h2 className="glass-card-header">Evidence Signature Viewer</h2>
                {selectedEvidence ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                    <div style={{ background: 'rgba(0,0,0,0.3)', padding: '12px', borderRadius: '6px', fontSize: '12px' }}>
                      <p style={{ margin: '0 0 4px 0' }}><b>File Name:</b> {selectedEvidence.file_name}</p>
                      <p style={{ margin: '0 0 4px 0', wordBreak: 'break-all' }}><b>Signature Hash SHA-256:</b> <br/><span style={{ color: 'var(--color-accent)', fontFamily: 'monospace' }}>{selectedEvidence.file_hash}</span></p>
                      <p style={{ margin: 0 }}><b>Collected:</b> {new Date(selectedEvidence.collected_at).toLocaleString()}</p>
                    </div>
                    
                    <div className="form-group">
                      <label className="form-label">Evidence JSON Payload</label>
                      <pre style={{ 
                        background: 'rgba(0,0,0,0.4)', 
                        padding: '12px', 
                        borderRadius: '6px', 
                        fontSize: '11.5px', 
                        color: 'var(--text-secondary)',
                        maxHeight: '200px',
                        overflowY: 'auto',
                        whiteSpace: 'pre-wrap',
                        fontFamily: 'monospace'
                      }}>
                        {JSON.stringify(selectedEvidence.data, null, 2)}
                      </pre>
                    </div>
                  </div>
                ) : (
                  <div style={{ color: 'var(--text-muted)', fontSize: '13px', textAlign: 'center', padding: '40px 0' }}>
                    Select an evidence file on the left to review its cryptographic verification details.
                  </div>
                )}
              </div>
            </div>
          </>
        )}

        {/* VIEW 5: POLICY HUB */}
        {activeTab === 'policies' && (
          <>
            <div className="header-panel">
              <div>
                <h1 className="header-title">Security Policies Hub</h1>
                <p style={{ color: 'var(--text-muted)', fontSize: '14px', marginTop: '4px' }}>
                  Version-controlled policy documents mapped to international regulatory frameworks
                </p>
              </div>
              <div className="header-actions">
                <button onClick={savePolicyEdits} className="btn btn-primary">
                  Approve and Seal Version
                </button>
              </div>
            </div>

            <div className="dashboard-grid" style={{ gridTemplateColumns: '1fr 3fr' }}>
              <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '8px', padding: '16px' }}>
                <span className="metric-label" style={{ marginBottom: '12px', paddingLeft: '8px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span>Security Policies</span>
                  {policyLoading && <span style={{ fontSize: '10px', color: 'var(--color-accent)' }}>loading...</span>}
                </span>
                {policies.map((p) => (
                  <button 
                    key={p.id} 
                    onClick={() => fetchPolicyDetails(p.slug)} 
                    className="btn btn-secondary" 
                    style={{ 
                      justifyContent: 'flex-start', 
                      textAlign: 'left',
                      background: selectedPolicy?.policy.slug === p.slug ? 'rgba(99,102,241,0.1)' : 'transparent',
                      borderColor: selectedPolicy?.policy.slug === p.slug ? 'var(--color-primary)' : 'transparent'
                    }}
                  >
                    {p.title}
                  </button>
                ))}
              </div>

              {selectedPolicy ? (
                <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', borderBottom: '1px solid var(--border-color)', paddingBottom: '16px' }}>
                    <div>
                      <h2 style={{ fontSize: '20px', fontWeight: 'bold' }}>{selectedPolicy.policy.title}</h2>
                      <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                        Category: {selectedPolicy.policy.category} • Active Version: v{selectedPolicy.policy.current_version}
                      </span>
                    </div>
                    <div>
                      <span className="badge badge-compliant">Approved Policy</span>
                    </div>
                  </div>

                  <div className="markdown-editor">
                    <textarea 
                      className="editor-textarea" 
                      value={policyContent} 
                      onChange={e => setPolicyContent(e.target.value)} 
                    />
                    
                    <div className="preview-pane">
                      <div dangerouslySetInnerHTML={{ 
                        __html: policyContent
                          .replace(/^# (.*$)/gim, '<h1>$1</h1>')
                          .replace(/^## (.*$)/gim, '<h2>$1</h2>')
                          .replace(/^\* (.*$)/gim, '<li>$1</li>')
                          .replace(/\*\*(.*)\*\*/g, '<b>$1</b>')
                          .replace(/\n/g, '<br/>')
                      }} />
                    </div>
                  </div>
                </div>
              ) : (
                <div className="glass-card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                  Loading policies...
                </div>
              )}
            </div>
          </>
        )}

        {/* VIEW 6: SIEM LOGS */}
        {activeTab === 'logs' && (
          <>
            <div className="header-panel">
              <div>
                <h1 className="header-title">SIEM Logs Ingestion & Correlation</h1>
                <p style={{ color: 'var(--text-muted)', fontSize: '14px', marginTop: '4px' }}>
                  Real-time network log streams checked against security escalation correlation engines
                </p>
              </div>
              <div className="header-actions">
                <button onClick={() => setShowInjectLog(true)} className="btn btn-primary">
                  <Plus size={14} /> Inject Threat Event
                </button>
              </div>
            </div>

            {/* Inject Log Modal Popup */}
            {showInjectLog && (
              <div className="login-container" style={{ position: 'fixed', top: 0, left: 0, zIndex: 100, background: 'rgba(15, 23, 42, 0.85)', backdropFilter: 'blur(8px)' }}>
                <div className="glass-card" style={{ width: '500px', padding: '30px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '20px' }}>
                    <h3 style={{ fontSize: '18px', fontWeight: 'bold' }}>Inject Simulated System Event</h3>
                    <button onClick={() => setShowInjectLog(false)} style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer' }}>X</button>
                  </div>
                  <form onSubmit={injectSiemLog} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
                      <div className="form-group">
                        <label className="form-label">Log Source System</label>
                        <select className="form-select" value={logSource} onChange={e => setLogSource(e.target.value)}>
                          <option value="Linux Syslog">Linux Syslog</option>
                          <option value="AWS CloudTrail">AWS CloudTrail</option>
                          <option value="Azure Activity">Azure Activity</option>
                        </select>
                      </div>
                      <div className="form-group">
                        <label className="form-label">Event Name</label>
                        <select className="form-select" value={logEvent} onChange={e => setLogEvent(e.target.value)}>
                          <option value="SSH Login Attempt">SSH Login Attempt</option>
                          <option value="ConsoleLogin">ConsoleLogin</option>
                          <option value="AuthorizeSecurityGroupIngress">AuthorizeSecurityGroupIngress</option>
                        </select>
                      </div>
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
                      <div className="form-group">
                        <label className="form-label">User Identity</label>
                        <input type="text" className="form-input" value={logUser} onChange={e => setLogUser(e.target.value)} required />
                      </div>
                      <div className="form-group">
                        <label className="form-label">IP Address</label>
                        <input type="text" className="form-input" value={logIP} onChange={e => setLogIP(e.target.value)} required />
                      </div>
                    </div>
                    <div className="form-group">
                      <label className="form-label">Status</label>
                      <select className="form-select" value={logStatus} onChange={e => setLogStatus(e.target.value)}>
                        <option value="Success">Success</option>
                        <option value="Failure">Failure</option>
                      </select>
                    </div>
                    <div className="form-group">
                      <label className="form-label">JSON Payload Details</label>
                      <textarea 
                        className="editor-textarea" 
                        style={{ height: '100px' }} 
                        value={logPayload} 
                        onChange={e => setLogPayload(e.target.value)} 
                        required 
                      />
                      <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                        Tip: Ingress rule cidr "0.0.0.0/0" and port "0-65535" or 3 failed logins from same IP will trigger automatic SIEM alerts.
                      </span>
                    </div>
                    <button type="submit" className="btn btn-primary" style={{ justifyContent: 'center' }}>Inject Log Entry</button>
                  </form>
                </div>
              </div>
            )}

            <div className="glass-card">
              <h2 className="glass-card-header">System Log Activity Stream</h2>
              <div className="table-container">
                <table className="custom-table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Source Log</th>
                      <th>Event Action</th>
                      <th>Principal Email/User</th>
                      <th>IP Location</th>
                      <th>Status</th>
                      <th>Event Metadata</th>
                      <th>SIEM Alarm</th>
                    </tr>
                  </thead>
                  <tbody>
                    {logs.map((log) => (
                      <tr key={log.id} style={{ background: log.is_anomaly ? 'rgba(244,63,94,0.05)' : 'transparent' }}>
                        <td>{new Date(log.timestamp).toLocaleTimeString()}</td>
                        <td>
                          <span style={{ background: 'rgba(255,255,255,0.05)', padding: '2px 6px', borderRadius: '4px', fontSize: '11.5px' }}>
                            {log.source_system}
                          </span>
                        </td>
                        <td><b>{log.event_name}</b></td>
                        <td>{log.user_identity || 'Anonymous'}</td>
                        <td>{log.ip_address || 'Internal'}</td>
                        <td>
                          <span style={{ color: log.status === 'Success' ? 'var(--color-success)' : 'var(--color-danger)', fontWeight: 'bold' }}>
                            {log.status}
                          </span>
                        </td>
                        <td style={{ fontSize: '12px', fontFamily: 'monospace', color: 'var(--text-secondary)' }}>
                          {JSON.stringify(log.raw_payload)}
                        </td>
                        <td>
                          {log.is_anomaly ? (
                            <span className="badge badge-critical" style={{ animation: 'pulse 1.5s infinite' }}>
                              ⚠️ ANOMALY
                            </span>
                          ) : (
                            <span className="badge badge-compliant">NORMAL</span>
                          )}
                        </td>
                      </tr>
                    ))}
                    {logs.length === 0 && (
                      <tr><td colSpan={8} style={{ textAlign: 'center' }}>No log entries currently in database. Inject one above.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}

      </main>
    </div>
  );
}
