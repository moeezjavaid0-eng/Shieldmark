import {
  ArrowRight,
  Bell,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useState, type FormEvent } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { DashboardData, NavSection, ScanRecord } from '../types.ts';
import {
  formatRelativeDate,
  SCAN_TYPE_LABELS,
  severityStyle,
  verdictStyle,
} from '../lib/format.ts';

interface OverviewDashboardProps {
  data: DashboardData | null;
  loading: boolean;
  error: string | null;
  onNavigate: (section: NavSection) => void;
  onQuickUrlScan: (url: string) => void;
  onSelectScan: (scan: ScanRecord) => void;
}

export function OverviewDashboard({
  data,
  loading,
  error,
  onNavigate,
  onQuickUrlScan,
  onSelectScan,
}: OverviewDashboardProps) {
  const [quickUrl, setQuickUrl] = useState('');

  const handleQuickSubmit = (e: FormEvent) => {
    e.preventDefault();
    const value = quickUrl.trim();
    if (!value) return;
    onQuickUrlScan(value);
  };

  if (loading && !data) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-slate-200 rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="p-5 space-y-2">
              <div className="h-3 w-24 bg-slate-100 rounded animate-pulse" />
              <div className="h-8 w-16 bg-slate-100 rounded animate-pulse" />
            </div>
          ))}
        </div>
        <div className="h-72 bg-white border border-slate-200 rounded-xl animate-pulse" />
      </div>
    );
  }

  if (error && !data) {
    return (
      <div className="bg-white border border-red-200 rounded-xl p-6 text-sm text-red-700">
        {error}
      </div>
    );
  }

  const stats = data?.stats ?? {
    totalScans: 0,
    threatsBlocked: 0,
    openAlerts: 0,
    criticalAlerts: 0,
    avgRiskScore: 0,
  };

  const trendData = (data?.dailyTrend ?? []).map((item) => ({
    label: item.date.slice(5),
    total: item.total,
    threats: item.threats,
  }));

  const channelData = Object.entries(data?.byType ?? {}).map(([key, count]) => ({
    channel: SCAN_TYPE_LABELS[key as keyof typeof SCAN_TYPE_LABELS] ?? key,
    count,
  }));

  const isEmpty = stats.totalScans === 0;

  return (
    <div className="space-y-6">
      {/* Quick URL Check Bar */}
      <form
        onSubmit={handleQuickSubmit}
        className="bg-white border border-slate-200 rounded-xl p-4 sm:p-5 flex flex-col sm:flex-row items-stretch sm:items-center gap-3"
      >
        <div className="relative flex-1 min-w-0">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={quickUrl}
            onChange={(e) => setQuickUrl(e.target.value)}
            placeholder="Paste a suspicious link to inspect (e.g., https://paypa1-security-check.xyz/login)"
            aria-label="Quick URL to scan"
            className="w-full h-11 pl-10 pr-4 text-sm font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 placeholder:font-sans focus:outline-none focus:bg-white focus:border-[#1d4ed8] focus:ring-2 focus:ring-[#1d4ed8]/15"
          />
        </div>
        <button
          type="submit"
          className="h-11 px-5 text-sm font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] rounded-lg transition-colors cursor-pointer whitespace-nowrap shrink-0 inline-flex items-center justify-center gap-2"
        >
          <span>Inspect URL</span>
          <ArrowRight className="w-4 h-4" />
        </button>
      </form>

      {/* KPI Strip — single hairline-divided container */}
      <div className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-slate-200 rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        <div className="p-5 sm:p-6">
          <p className="text-xs font-medium text-slate-500">Total Inspections</p>
          <p className="mt-2 font-mono tabular-nums text-3xl font-semibold text-slate-900 leading-none">
            {stats.totalScans}
          </p>
          <p className="mt-2 text-xs text-slate-500">All channels recorded</p>
        </div>
        <div className="p-5 sm:p-6">
          <p className="text-xs font-medium text-slate-500">Threats Flagged</p>
          <p className="mt-2 font-mono tabular-nums text-3xl font-semibold text-red-700 leading-none">
            {stats.threatsBlocked}
          </p>
          <p className="mt-2 text-xs text-slate-500">Suspicious or high risk</p>
        </div>
        <div className="p-5 sm:p-6">
          <p className="text-xs font-medium text-slate-500">Open Alerts</p>
          <p className="mt-2 font-mono tabular-nums text-3xl font-semibold text-slate-900 leading-none">
            {stats.openAlerts}
          </p>
          <p className="mt-2 text-xs text-slate-500">
            {stats.criticalAlerts > 0 ? `${stats.criticalAlerts} critical awaiting review` : 'No critical backlog'}
          </p>
        </div>
        <div className="p-5 sm:p-6">
          <p className="text-xs font-medium text-slate-500">Average Risk Score</p>
          <p className="mt-2 font-mono tabular-nums text-3xl font-semibold text-slate-900 leading-none">
            {stats.avgRiskScore}
            <span className="text-sm font-normal text-slate-400">/100</span>
          </p>
          <p className="mt-2 text-xs text-slate-500">Across stored analyses</p>
        </div>
      </div>

      {isEmpty ? (
        <section className="bg-white border border-slate-200 rounded-xl p-10 text-center">
          <ShieldCheck className="w-10 h-10 text-[#1d4ed8] mx-auto mb-3" strokeWidth={1.6} />
          <h2 className="font-display text-lg font-semibold text-slate-900">
            Your threat intelligence workspace is ready
          </h2>
          <p className="mt-2 text-sm text-slate-600 max-w-md mx-auto">
            Run your first URL, email, message, domain, website, or attachment check above to populate live trend charts, alerts, and executive reports.
          </p>
          <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('url')}
              className="px-4 py-2 text-sm font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] rounded-lg transition-colors cursor-pointer whitespace-nowrap"
            >
              Open URL Scanner
            </button>
            <button
              type="button"
              onClick={() => onNavigate('email')}
              className="px-4 py-2 text-sm font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors cursor-pointer whitespace-nowrap"
            >
              Analyze an Email
            </button>
          </div>
        </section>
      ) : (
        <>
          {/* Charts Row */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-8 bg-white border border-slate-200 rounded-xl p-6">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h2 className="font-display text-sm font-semibold text-slate-900">
                    Scan &amp; Threat Activity
                  </h2>
                  <p className="text-xs text-slate-500 mt-0.5">Last 14 days</p>
                </div>
                <div className="flex items-center gap-4 text-xs text-slate-600">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-0.5 bg-[#1d4ed8] inline-block" />
                    Total scans
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-0.5 bg-red-600 inline-block" />
                    Flagged threats
                  </span>
                </div>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={trendData} margin={{ top: 8, right: 8, left: -24, bottom: 0 }}>
                    <defs>
                      <linearGradient id="scansFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#1d4ed8" stopOpacity={0.14} />
                        <stop offset="95%" stopColor="#1d4ed8" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                    <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#64748b' }} axisLine={false} tickLine={false} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: '#64748b' }} axisLine={false} tickLine={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#ffffff',
                        borderColor: '#cbd5e1',
                        borderRadius: '8px',
                        fontSize: '12px',
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="total"
                      name="Total scans"
                      stroke="#1d4ed8"
                      strokeWidth={2}
                      fill="url(#scansFill)"
                    />
                    <Area
                      type="monotone"
                      dataKey="threats"
                      name="Flagged threats"
                      stroke="#dc2626"
                      strokeWidth={2}
                      fillOpacity={0}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl p-6">
              <div className="mb-4">
                <h2 className="font-display text-sm font-semibold text-slate-900">
                  Inspections by Channel
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">Distribution across tools</p>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={channelData} layout="vertical" margin={{ top: 0, right: 12, left: 4, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" horizontal={false} />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: '#64748b' }} axisLine={false} tickLine={false} />
                    <YAxis dataKey="channel" type="category" width={76} tick={{ fontSize: 11, fill: '#475569' }} axisLine={false} tickLine={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#ffffff',
                        borderColor: '#cbd5e1',
                        borderRadius: '8px',
                        fontSize: '12px',
                      }}
                    />
                    <Bar dataKey="count" name="Scans" fill="#1d4ed8" radius={[0, 4, 4, 0]} barSize={16} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Tables Row */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-8 bg-white border border-slate-200 rounded-xl overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
                <h2 className="font-display text-sm font-semibold text-slate-900">Recent Analyses</h2>
                <button
                  type="button"
                  onClick={() => onNavigate('url')}
                  className="text-xs font-medium text-[#1d4ed8] hover:underline cursor-pointer whitespace-nowrap"
                >
                  New scan
                </button>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-100 text-xs text-slate-500">
                      <th className="py-2.5 pl-6 pr-4 font-medium">Target</th>
                      <th className="py-2.5 pr-4 font-medium">Channel</th>
                      <th className="py-2.5 pr-4 font-medium">Verdict</th>
                      <th className="py-2.5 pr-4 font-medium text-right">Score</th>
                      <th className="py-2.5 pr-6 font-medium text-right">Time</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {(data?.recentScans ?? []).map((scan) => {
                      const v = verdictStyle(scan.verdict);
                      return (
                        <tr
                          key={scan.id}
                          onClick={() => onSelectScan(scan)}
                          className="hover:bg-slate-50 transition-colors cursor-pointer"
                        >
                          <td className="py-3 pl-6 pr-4 font-mono text-xs text-slate-800 max-w-[260px] truncate">
                            {scan.target}
                          </td>
                          <td className="py-3 pr-4 text-xs text-slate-600 whitespace-nowrap">
                            {SCAN_TYPE_LABELS[scan.scanType]}
                          </td>
                          <td className={`py-3 pr-4 text-xs font-medium whitespace-nowrap ${v.textClass}`}>
                            {v.label}
                          </td>
                          <td className="py-3 pr-4 text-xs font-mono tabular-nums text-right text-slate-900">
                            {scan.riskScore}
                          </td>
                          <td className="py-3 pr-6 text-xs font-mono tabular-nums text-right text-slate-500 whitespace-nowrap">
                            {formatRelativeDate(scan.createdAt)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl overflow-hidden flex flex-col">
              <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
                <h2 className="font-display text-sm font-semibold text-slate-900">Recent Alerts</h2>
                <button
                  type="button"
                  onClick={() => onNavigate('alerts')}
                  className="text-xs font-medium text-[#1d4ed8] hover:underline cursor-pointer whitespace-nowrap"
                >
                  View all
                </button>
              </div>
              <div className="flex-1 divide-y divide-slate-100">
                {(data?.recentAlerts ?? []).length === 0 ? (
                  <div className="p-6 text-sm text-slate-500 flex items-center gap-2.5">
                    <Bell className="w-4 h-4 text-slate-400 shrink-0" />
                    <span>No alerts triggered yet.</span>
                  </div>
                ) : (
                  (data?.recentAlerts ?? []).map((alert) => {
                    const sev = severityStyle(alert.severity);
                    return (
                      <div key={alert.id} className="px-6 py-3.5">
                        <div className="flex items-center justify-between gap-2 text-xs mb-1">
                          <span className={`font-semibold inline-flex items-center gap-1 ${sev.textClass}`}>
                            <ShieldAlert className="w-3.5 h-3.5" />
                            {sev.label}
                          </span>
                          <span className="font-mono tabular-nums text-slate-400">
                            {formatRelativeDate(alert.createdAt)}
                          </span>
                        </div>
                        <p className="text-sm font-medium text-slate-900 truncate">{alert.title}</p>
                        <p className="text-xs font-mono text-slate-500 truncate mt-0.5">{alert.target}</p>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
