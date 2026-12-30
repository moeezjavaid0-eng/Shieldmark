import { useState, type FormEvent } from 'react';
import { Download, FileText, Loader2, Printer, Trash2 } from 'lucide-react';
import type { ReportRecord } from '../types.ts';
import { formatRelativeDate, SCAN_TYPE_LABELS } from '../lib/format.ts';

interface ReportsViewProps {
  reports: ReportRecord[];
  defaultOrganization: string;
  loading: boolean;
  onGenerate: (payload: { title: string; organization: string; period: '7d' | '30d' | 'all' }) => Promise<ReportRecord>;
  onDelete: (id: number) => Promise<void>;
}

export function ReportsView({
  reports,
  defaultOrganization,
  loading,
  onGenerate,
  onDelete,
}: ReportsViewProps) {
  const [title, setTitle] = useState('Monthly Phishing & Exposure Briefing');
  const [organization, setOrganization] = useState(defaultOrganization || '');
  const [period, setPeriod] = useState<'7d' | '30d' | 'all'>('30d');
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [coverFailed, setCoverFailed] = useState(false);

  const activeReport =
    reports.find((r) => r.id === selectedId) ?? reports[0] ?? null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!title.trim() || !organization.trim()) {
      setError('Enter both a report title and organization name.');
      return;
    }
    setGenerating(true);
    setError(null);
    try {
      const created = await onGenerate({
        title: title.trim(),
        organization: organization.trim(),
        period,
      });
      setSelectedId(created.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate report.');
    } finally {
      setGenerating(false);
    }
  };

  const downloadJson = (report: ReportRecord) => {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `shieldmark-report-${report.id}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const downloadCsv = (report: ReportRecord) => {
    const rows: string[][] = [
      ['Field', 'Value'],
      ['Title', report.title],
      ['Organization', report.organization],
      ['Period', report.periodLabel],
      ['Total Scans', String(report.totalScans)],
      ['Threats Flagged', String(report.threatsBlocked)],
      ['Average Risk Score', String(report.avgRiskScore)],
      ['Generated At', report.createdAt],
    ];
    for (const [k, v] of Object.entries(report.breakdown.byType ?? {})) {
      rows.push([`Channel: ${k}`, String(v)]);
    }
    const csv = rows.map((r) => r.map((c) => `"${c.replace(/"/g, '""')}"`).join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `shieldmark-report-${report.id}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch no-print">
        <div className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-6">
          <h2 className="font-display text-base font-semibold text-slate-900">
            Generate Business Security Report
          </h2>
          <p className="text-xs text-slate-600 mt-1 mb-5">
            Compile real scan metrics and threat exposure statistics from your workspace into an executive briefing ready for leadership or compliance review.
          </p>
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Report title</label>
              <input
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                className="w-full h-10 px-3 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Organization name</label>
                <input
                  type="text"
                  required
                  value={organization}
                  onChange={(e) => setOrganization(e.target.value)}
                  placeholder="Acme Financial Group"
                  className="w-full h-10 px-3 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Reporting period</label>
                <div className="grid grid-cols-3 p-1 bg-slate-100 rounded-lg h-10">
                  {([
                    ['7d', '7 Days'],
                    ['30d', '30 Days'],
                    ['all', 'All Time'],
                  ] as const).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      onClick={() => setPeriod(key)}
                      className={`text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                        period === key ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
            <button
              type="submit"
              disabled={generating}
              className="px-5 py-2.5 text-sm font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] disabled:opacity-60 rounded-lg inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
            >
              {generating ? <Loader2 className="w-4 h-4 animate-spin" /> : <FileText className="w-4 h-4" />}
              <span>{generating ? 'Compiling Briefing...' : 'Generate Report'}</span>
            </button>
            {error && <p className="text-sm text-red-700" role="alert">{error}</p>}
          </form>
        </div>

        <div className="lg:col-span-5 relative rounded-xl overflow-hidden border border-slate-200 min-h-[220px] bg-slate-900">
          {!coverFailed ? (
            <img
              src="/src/assets/images/threat_report_cover_1798656682490.jpg"
              alt="Layered frosted glass and dark anodized aluminum representing executive security reports"
              referrerPolicy="no-referrer"
              onError={() => setCoverFailed(true)}
              className="w-full h-full object-cover"
            />
          ) : (
            <div className="w-full h-full bg-gradient-to-br from-slate-800 to-[#1e3a8a]" />
          )}
          <div className="absolute inset-0 bg-gradient-to-t from-slate-950/80 via-slate-950/30 to-transparent" />
          <div className="absolute bottom-5 left-5 right-5 text-white">
            <p className="text-xs text-slate-300 mb-1">Board-ready exports</p>
            <p className="font-display text-lg font-semibold leading-snug">
              Print to PDF or export CSV and JSON summaries directly from saved reports.
            </p>
          </div>
        </div>
      </div>

      {/* Report viewer & history */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <aside className="lg:col-span-4 bg-white border border-slate-200 rounded-xl overflow-hidden no-print">
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Saved Reports ({reports.length})
            </h3>
          </div>
          {loading ? (
            <div className="p-6 text-xs text-slate-500">Loading reports...</div>
          ) : reports.length === 0 ? (
            <div className="p-6 text-xs text-slate-500">
              No business reports generated yet. Create your first executive briefing above.
            </div>
          ) : (
            <div className="divide-y divide-slate-100">
              {reports.map((report) => {
                const selected = activeReport?.id === report.id;
                return (
                  <button
                    key={report.id}
                    type="button"
                    onClick={() => setSelectedId(report.id)}
                    className={`w-full text-left px-5 py-3.5 transition-colors cursor-pointer ${
                      selected ? 'bg-blue-50/60' : 'hover:bg-slate-50'
                    }`}
                  >
                    <p className={`text-sm font-medium truncate ${selected ? 'text-[#1d4ed8]' : 'text-slate-900'}`}>
                      {report.title}
                    </p>
                    <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                      {report.periodLabel} · {formatRelativeDate(report.createdAt)}
                    </p>
                  </button>
                );
              })}
            </div>
          )}
        </aside>

        <div className="lg:col-span-8">
          {activeReport ? (
            <article className="bg-white border border-slate-200 rounded-xl p-6 sm:p-8 space-y-6">
              <div className="flex flex-wrap items-start justify-between gap-4 pb-5 border-b border-slate-200">
                <div>
                  <p className="text-xs text-slate-500 mb-1">
                    {activeReport.organization} · {activeReport.periodLabel} · Generated {formatRelativeDate(activeReport.createdAt)}
                  </p>
                  <h2 className="font-display text-xl font-bold text-slate-900">
                    {activeReport.title}
                  </h2>
                </div>
                <div className="flex flex-wrap items-center gap-2 no-print">
                  <button
                    type="button"
                    onClick={() => window.print()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md cursor-pointer whitespace-nowrap"
                  >
                    <Printer className="w-3.5 h-3.5" />
                    <span>Print / PDF</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => downloadCsv(activeReport)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md cursor-pointer whitespace-nowrap"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>CSV</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => downloadJson(activeReport)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md cursor-pointer whitespace-nowrap"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>JSON</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onDelete(activeReport.id)}
                    aria-label="Delete report"
                    className="p-1.5 text-slate-400 hover:text-red-600 cursor-pointer"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-3 divide-x divide-slate-200 border border-slate-200 rounded-lg">
                <div className="p-4">
                  <p className="text-xs text-slate-500">Inspections</p>
                  <p className="font-mono tabular-nums text-2xl font-semibold text-slate-900 mt-1">
                    {activeReport.totalScans}
                  </p>
                </div>
                <div className="p-4">
                  <p className="text-xs text-slate-500">Flagged Threats</p>
                  <p className="font-mono tabular-nums text-2xl font-semibold text-red-700 mt-1">
                    {activeReport.threatsBlocked}
                  </p>
                </div>
                <div className="p-4">
                  <p className="text-xs text-slate-500">Avg. Risk Score</p>
                  <p className="font-mono tabular-nums text-2xl font-semibold text-slate-900 mt-1">
                    {activeReport.avgRiskScore}/100
                  </p>
                </div>
              </div>

              <div>
                <h3 className="font-display text-sm font-semibold text-slate-900 mb-2.5">
                  Executive Summary
                </h3>
                <div className="space-y-3 text-sm leading-relaxed text-slate-700 whitespace-pre-line">
                  {activeReport.executiveSummary}
                </div>
              </div>

              <div className="pt-5 border-t border-slate-200 grid grid-cols-1 sm:grid-cols-2 gap-6 text-xs">
                <div>
                  <h4 className="font-semibold text-slate-800 mb-2">Breakdown by Channel</h4>
                  <ul className="divide-y divide-slate-100">
                    {Object.entries(activeReport.breakdown.byType ?? {}).length === 0 ? (
                      <li className="py-1.5 text-slate-500">No scans during this period.</li>
                    ) : (
                      Object.entries(activeReport.breakdown.byType ?? {}).map(([type, count]) => (
                        <li key={type} className="py-1.5 flex items-center justify-between">
                          <span className="text-slate-600">
                            {SCAN_TYPE_LABELS[type as keyof typeof SCAN_TYPE_LABELS] ?? type}
                          </span>
                          <span className="font-mono tabular-nums text-slate-900 font-medium">{count}</span>
                        </li>
                      ))
                    )}
                  </ul>
                </div>
                <div>
                  <h4 className="font-semibold text-slate-800 mb-2">Notable Inspected Targets</h4>
                  <ul className="space-y-1.5">
                    {(activeReport.breakdown.topTargets ?? []).length === 0 ? (
                      <li className="text-slate-500">None recorded.</li>
                    ) : (
                      activeReport.breakdown.topTargets.map((target, idx) => (
                        <li key={idx} className="font-mono text-slate-700 break-all">
                          {target}
                        </li>
                      ))
                    )}
                  </ul>
                </div>
              </div>
            </article>
          ) : (
            <div className="bg-white border border-slate-200 rounded-xl p-10 text-center text-sm text-slate-500">
              Select a saved report or generate a new briefing to preview it here.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
