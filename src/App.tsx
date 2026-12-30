import { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  Bell,
  FileText,
  Globe,
  LayoutDashboard,
  Link2,
  LogOut,
  Mail,
  Menu,
  MessageSquareWarning,
  Paperclip,
  Puzzle,
  ShieldCheck,
  X,
} from 'lucide-react';
import { auth, authFetch, logOut, signInWithGoogle } from './lib/firebase.ts';
import type {
  AlertRecord,
  AlertRule,
  AlertStatus,
  DashboardData,
  ExtensionTokenRecord,
  NavSection,
  ReportRecord,
  ScanRecord,
  UserProfile,
} from './types.ts';
import { AuthGate } from './components/AuthGate.tsx';
import { OverviewDashboard } from './components/OverviewDashboard.tsx';
import { ScannerView } from './components/ScannerViews.tsx';
import { AlertsView } from './components/AlertsView.tsx';
import { ReportsView } from './components/ReportsView.tsx';
import { ExtensionView } from './components/ExtensionView.tsx';

const NAV_GROUPS: Array<{
  title: string;
  items: Array<{ id: NavSection; label: string; icon: typeof LayoutDashboard }>;
}> = [
  {
    title: 'Overview',
    items: [{ id: 'overview', label: 'Threat Intelligence', icon: LayoutDashboard }],
  },
  {
    title: 'Analyze',
    items: [
      { id: 'url', label: 'URL Scanner', icon: Link2 },
      { id: 'email', label: 'Email Detector', icon: Mail },
      { id: 'message', label: 'Message Checker', icon: MessageSquareWarning },
      { id: 'attachment', label: 'Attachment Risk', icon: Paperclip },
      { id: 'domain', label: 'Domain Reputation', icon: Globe },
      { id: 'website', label: 'Website Security', icon: ShieldCheck },
    ],
  },
  {
    title: 'Operations',
    items: [
      { id: 'alerts', label: 'Security Alerts', icon: Bell },
      { id: 'reports', label: 'Business Reports', icon: FileText },
      { id: 'extension', label: 'Browser Extension', icon: Puzzle },
    ],
  },
];

const SECTION_TITLES: Record<NavSection, string> = {
  overview: 'Threat Intelligence',
  url: 'URL Scanner',
  email: 'Email Detector',
  message: 'Message Checker',
  attachment: 'Attachment Risk',
  domain: 'Domain Reputation',
  website: 'Website Security',
  alerts: 'Security Alerts',
  reports: 'Business Reports',
  extension: 'Browser Extension',
};

export default function App() {
  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [section, setSection] = useState<NavSection>('overview');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [avatarFailed, setAvatarFailed] = useState(false);

  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [dashboardLoading, setDashboardLoading] = useState(false);
  const [dashboardError, setDashboardError] = useState<string | null>(null);

  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [activeScan, setActiveScan] = useState<ScanRecord | null>(null);
  const [quickUrlSeed, setQuickUrlSeed] = useState('');

  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [alertRule, setAlertRule] = useState<AlertRule | null>(null);
  const [alertsLoading, setAlertsLoading] = useState(false);

  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [reportsLoading, setReportsLoading] = useState(false);

  const [tokens, setTokens] = useState<ExtensionTokenRecord[]>([]);
  const [tokensLoading, setTokensLoading] = useState(false);

  const loadWorkspaceData = useCallback(async () => {
    setDashboardLoading(true);
    setAlertsLoading(true);
    setReportsLoading(true);
    setTokensLoading(true);
    setDashboardError(null);

    try {
      const sessionRes = await authFetch('/api/auth/session', { method: 'POST' });
      const sessionData = await sessionRes.json();
      if (!sessionRes.ok) throw new Error(sessionData.error || 'Unable to sync account.');
      setProfile(sessionData.user);
      setAlertRule(sessionData.alertRule);

      const [dashRes, scansRes, alertsRes, reportsRes, tokensRes] = await Promise.all([
        authFetch('/api/dashboard'),
        authFetch('/api/scans?type=all'),
        authFetch('/api/alerts'),
        authFetch('/api/reports'),
        authFetch('/api/extension/tokens'),
      ]);

      if (dashRes.ok) setDashboard(await dashRes.json());
      if (scansRes.ok) {
        const d = await scansRes.json();
        setScans(d.scans ?? []);
      }
      if (alertsRes.ok) {
        const d = await alertsRes.json();
        setAlerts(d.alerts ?? []);
        if (d.rule) setAlertRule(d.rule);
      }
      if (reportsRes.ok) {
        const d = await reportsRes.json();
        setReports(d.reports ?? []);
      }
      if (tokensRes.ok) {
        const d = await tokensRes.json();
        setTokens(d.tokens ?? []);
      }
    } catch (err) {
      setDashboardError(err instanceof Error ? err.message : 'Unable to load workspace.');
    } finally {
      setDashboardLoading(false);
      setAlertsLoading(false);
      setReportsLoading(false);
      setTokensLoading(false);
    }
  }, []);

  const refreshDashboard = useCallback(async () => {
    try {
      const dashRes = await authFetch('/api/dashboard');
      if (dashRes.ok) setDashboard(await dashRes.json());
    } catch {
      // keep existing dashboard view intact
    }
  }, []);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (user) => {
      setFirebaseUser(user);
      setAuthReady(true);
      if (user) {
        void loadWorkspaceData();
      } else {
        setProfile(null);
        setDashboard(null);
        setScans([]);
        setAlerts([]);
        setReports([]);
        setTokens([]);
      }
    });
    return () => unsub();
  }, [loadWorkspaceData]);

  const handleSignIn = async () => {
    setAuthLoading(true);
    setAuthError(null);
    try {
      await signInWithGoogle();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Sign-in could not be completed.');
    } finally {
      setAuthLoading(false);
    }
  };

  const handleSignOut = async () => {
    await logOut();
    setSection('overview');
  };

  const handleNavigate = (next: NavSection) => {
    setSection(next);
    setSidebarOpen(false);
  };

  const handleQuickUrlScan = (url: string) => {
    setQuickUrlSeed(url);
    setActiveScan(null);
    setSection('url');
  };

  const handleScanCreated = (scan: ScanRecord, alert: AlertRecord | null) => {
    setScans((prev) => [scan, ...prev]);
    setActiveScan(scan);
    if (alert) {
      setAlerts((prev) => [alert, ...prev]);
    }
    void refreshDashboard();
  };

  const handleDeleteScan = async (id: number) => {
    const res = await authFetch(`/api/scans/${id}`, { method: 'DELETE' });
    if (res.ok) {
      setScans((prev) => prev.filter((s) => s.id !== id));
      if (activeScan?.id === id) setActiveScan(null);
      void refreshDashboard();
    }
  };

  const handleSelectScan = (scan: ScanRecord) => {
    setActiveScan(scan);
    setSection(scan.scanType);
  };

  const handleUpdateAlertStatus = async (id: number, status: AlertStatus) => {
    const res = await authFetch(`/api/alerts/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    });
    if (res.ok) {
      const data = await res.json();
      setAlerts((prev) => prev.map((a) => (a.id === id ? data.alert : a)));
      void refreshDashboard();
    }
  };

  const handleSaveAlertRule = async (next: Omit<AlertRule, 'id' | 'userId' | 'updatedAt'>) => {
    const res = await authFetch('/api/alerts/rules', {
      method: 'PUT',
      body: JSON.stringify(next),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Unable to save alert rules.');
    setAlertRule(data.rule);
  };

  const handleGenerateReport = async (payload: {
    title: string;
    organization: string;
    period: '7d' | '30d' | 'all';
  }): Promise<ReportRecord> => {
    const res = await authFetch('/api/reports/generate', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Unable to generate report.');
    setReports((prev) => [data.report, ...prev]);
    setProfile((prev) => (prev ? { ...prev, organization: payload.organization } : prev));
    return data.report;
  };

  const handleDeleteReport = async (id: number) => {
    const res = await authFetch(`/api/reports/${id}`, { method: 'DELETE' });
    if (res.ok) {
      setReports((prev) => prev.filter((r) => r.id !== id));
    }
  };

  const handleCreateToken = async (label: string) => {
    const res = await authFetch('/api/extension/tokens', {
      method: 'POST',
      body: JSON.stringify({ label }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Unable to create token.');
    setTokens((prev) => [data.record, ...prev]);
    return data;
  };

  const handleRevokeToken = async (id: number) => {
    const res = await authFetch(`/api/extension/tokens/${id}`, { method: 'DELETE' });
    if (res.ok) {
      const data = await res.json();
      setTokens((prev) =>
        prev.map((t) => (t.id === id ? { ...t, revokedAt: data.revoked.revokedAt } : t)),
      );
    }
  };

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#f4f6f9] flex items-center justify-center">
        <div className="flex items-center gap-2.5 text-sm text-slate-600">
          <ShieldCheck className="w-5 h-5 text-[#1d4ed8]" />
          <span>Loading Shieldmark...</span>
        </div>
      </div>
    );
  }

  if (!firebaseUser) {
    return <AuthGate onSignIn={handleSignIn} error={authError} loading={authLoading} />;
  }

  const openAlertsCount = alerts.filter((a) => a.status === 'open' || a.status === 'acknowledged').length;
  const userAvatar =
    !avatarFailed && (firebaseUser.photoURL || profile?.photoUrl)
      ? (firebaseUser.photoURL || profile?.photoUrl)!
      : '/src/assets/images/avatar_analyst_profile_1798656686099.jpg';

  const isScannerSection =
    section === 'url' ||
    section === 'email' ||
    section === 'message' ||
    section === 'attachment' ||
    section === 'domain' ||
    section === 'website';

  const sidebarContent = (
    <div className="flex flex-col h-full bg-white border-r border-slate-200">
      <div className="h-[60px] px-5 border-b border-slate-200 flex items-center justify-between shrink-0">
        <button
          type="button"
          onClick={() => handleNavigate('overview')}
          className="flex items-center gap-2.5 cursor-pointer whitespace-nowrap"
        >
          <div className="w-7 h-7 rounded-md bg-[#1d4ed8] flex items-center justify-center text-white shrink-0">
            <ShieldCheck className="w-4 h-4" strokeWidth={2} />
          </div>
          <span className="font-display text-base font-bold tracking-tight text-slate-900">
            Shieldmark
          </span>
        </button>
        <button
          type="button"
          onClick={() => setSidebarOpen(false)}
          aria-label="Close navigation"
          className="lg:hidden p-1 text-slate-500 hover:text-slate-900 cursor-pointer"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto py-5 px-3 space-y-6">
        {NAV_GROUPS.map((group) => (
          <div key={group.title}>
            <p className="px-3 mb-2 text-[11px] font-medium text-slate-400">
              {group.title}
            </p>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = section === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNavigate(item.id)}
                    className={`w-full flex items-center justify-between gap-2 px-3 py-2 text-sm rounded-lg transition-colors cursor-pointer whitespace-nowrap ${
                      active
                        ? 'bg-blue-50 text-[#1d4ed8] font-semibold'
                        : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50 font-medium'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon className="w-4 h-4 shrink-0" strokeWidth={1.8} />
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.id === 'alerts' && openAlertsCount > 0 && (
                      <span className="font-mono tabular-nums text-xs text-red-700 font-semibold">
                        {openAlertsCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="p-4 border-t border-slate-200 flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <img
            src={userAvatar}
            alt={firebaseUser.displayName || 'Account avatar'}
            referrerPolicy="no-referrer"
            onError={() => setAvatarFailed(true)}
            className="w-8 h-8 rounded-full object-cover border border-slate-200 shrink-0"
          />
          <div className="min-w-0">
            <p className="text-xs font-semibold text-slate-900 truncate">
              {firebaseUser.displayName || profile?.displayName || 'Analyst'}
            </p>
            <p className="text-[11px] text-slate-500 truncate">{firebaseUser.email}</p>
          </div>
        </div>
        <button
          type="button"
          onClick={handleSignOut}
          title="Sign out"
          aria-label="Sign out"
          className="p-1.5 text-slate-400 hover:text-slate-800 rounded-md transition-colors cursor-pointer shrink-0"
        >
          <LogOut className="w-4 h-4" />
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#f4f6f9] flex">
      {/* Desktop sidebar */}
      <aside className="hidden lg:block w-[252px] shrink-0 sticky top-0 h-screen no-print">
        {sidebarContent}
      </aside>

      {/* Mobile drawer */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex no-print">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={() => setSidebarOpen(false)}
          />
          <div className="relative w-[264px] max-w-[85vw] h-full z-10">
            {sidebarContent}
          </div>
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 h-[60px] bg-white/95 backdrop-blur-sm border-b border-slate-200 px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4 no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-1.5 -ml-1.5 text-slate-600 hover:text-slate-900 cursor-pointer shrink-0"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 whitespace-nowrap">
              <span className="text-slate-400 hidden sm:inline">Shieldmark</span>
              <span className="text-slate-300 hidden sm:inline">/</span>
              <h1 className="font-display font-semibold text-slate-900 truncate">
                {SECTION_TITLES[section]}
              </h1>
            </div>
          </div>

          <button
            type="button"
            onClick={() => handleNavigate('url')}
            className="px-4 py-2 text-xs font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] rounded-lg transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            New URL Scan
          </button>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1360px] w-full mx-auto">
          {section === 'overview' && (
            <OverviewDashboard
              data={dashboard}
              loading={dashboardLoading}
              error={dashboardError}
              onNavigate={handleNavigate}
              onQuickUrlScan={handleQuickUrlScan}
              onSelectScan={handleSelectScan}
            />
          )}

          {isScannerSection && (
            <ScannerView
              key={`${section}-${quickUrlSeed}`}
              mode={section}
              history={scans.filter((s) => s.scanType === section)}
              activeScan={activeScan}
              initialQuery={section === 'url' ? quickUrlSeed : undefined}
              onScanCreated={handleScanCreated}
              onSelectScan={setActiveScan}
              onDeleteScan={handleDeleteScan}
            />
          )}

          {section === 'alerts' && (
            <AlertsView
              alerts={alerts}
              rule={alertRule}
              loading={alertsLoading}
              onUpdateStatus={handleUpdateAlertStatus}
              onSaveRule={handleSaveAlertRule}
            />
          )}

          {section === 'reports' && (
            <ReportsView
              reports={reports}
              defaultOrganization={profile?.organization ?? ''}
              loading={reportsLoading}
              onGenerate={handleGenerateReport}
              onDelete={handleDeleteReport}
            />
          )}

          {section === 'extension' && (
            <ExtensionView
              tokens={tokens}
              loading={tokensLoading}
              onCreateToken={handleCreateToken}
              onRevokeToken={handleRevokeToken}
            />
          )}
        </main>
      </div>
    </div>
  );
}
