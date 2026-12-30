import { useEffect, useState } from 'react';
import { Bell, Check, Search, ShieldAlert, SlidersHorizontal } from 'lucide-react';
import type { AlertRecord, AlertRule, AlertStatus } from '../types.ts';
import { formatRelativeDate, severityStyle, statusLabel } from '../lib/format.ts';

interface AlertsViewProps {
  alerts: AlertRecord[];
  rule: AlertRule | null;
  loading: boolean;
  onUpdateStatus: (id: number, status: AlertStatus) => Promise<void>;
  onSaveRule: (next: Omit<AlertRule, 'id' | 'userId' | 'updatedAt'>) => Promise<void>;
}

export function AlertsView({
  alerts,
  rule,
  loading,
  onUpdateStatus,
  onSaveRule,
}: AlertsViewProps) {
  const [statusFilter, setStatusFilter] = useState<'all' | AlertStatus>('all');
  const [query, setQuery] = useState('');
  const [showRules, setShowRules] = useState(false);
  const [savingRule, setSavingRule] = useState(false);
  const [ruleMessage, setRuleMessage] = useState<string | null>(null);
  const [draftRule, setDraftRule] = useState({
    minRiskScore: rule?.minRiskScore ?? 55,
    autoAlertUrls: rule?.autoAlertUrls ?? true,
    autoAlertEmails: rule?.autoAlertEmails ?? true,
    autoAlertMessages: rule?.autoAlertMessages ?? true,
    autoAlertAttachments: rule?.autoAlertAttachments ?? true,
    autoAlertWebsites: rule?.autoAlertWebsites ?? true,
  });

  useEffect(() => {
    if (rule) {
      setDraftRule({
        minRiskScore: rule.minRiskScore,
        autoAlertUrls: rule.autoAlertUrls,
        autoAlertEmails: rule.autoAlertEmails,
        autoAlertMessages: rule.autoAlertMessages,
        autoAlertAttachments: rule.autoAlertAttachments,
        autoAlertWebsites: rule.autoAlertWebsites,
      });
    }
  }, [rule]);

  const filtered = alerts.filter((a) => {
    if (statusFilter !== 'all' && a.status !== statusFilter) return false;
    if (query.trim()) {
      const q = query.trim().toLowerCase();
      return (
        a.title.toLowerCase().includes(q) ||
        a.target.toLowerCase().includes(q) ||
        a.description.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const handleSaveRule = async () => {
    setSavingRule(true);
    setRuleMessage(null);
    try {
      await onSaveRule(draftRule);
      setRuleMessage('Alert rules saved.');
    } catch (err) {
      setRuleMessage(err instanceof Error ? err.message : 'Unable to save rules.');
    } finally {
      setSavingRule(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center p-1 bg-white border border-slate-200 rounded-lg">
            {(['all', 'open', 'acknowledged', 'resolved', 'dismissed'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setStatusFilter(tab)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  statusFilter === tab
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tab === 'all' ? 'All Alerts' : statusLabel(tab)}
              </button>
            ))}
          </div>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by domain or keyword..."
              className="h-9 pl-8 pr-3 text-xs bg-white border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:border-[#1d4ed8]"
            />
          </div>
        </div>

        <button
          type="button"
          onClick={() => setShowRules((v) => !v)}
          className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors cursor-pointer whitespace-nowrap"
        >
          <SlidersHorizontal className="w-3.5 h-3.5" />
          <span>{showRules ? 'Hide Threshold Rules' : 'Alert Threshold Rules'}</span>
        </button>
      </div>

      {showRules && (
        <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Automatic Alert Triggers
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Log an alert whenever a scan meets or exceeds your minimum risk threshold.
              </p>
            </div>
            <span className="font-mono tabular-nums text-sm font-semibold text-[#1d4ed8]">
              Threshold: {draftRule.minRiskScore}/100
            </span>
          </div>

          <input
            type="range"
            min={10}
            max={95}
            step={5}
            value={draftRule.minRiskScore}
            onChange={(e) => setDraftRule((prev) => ({ ...prev, minRiskScore: Number(e.target.value) }))}
            aria-label="Minimum risk score threshold"
            className="w-full accent-[#1d4ed8]"
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
            {(
              [
                ['autoAlertUrls', 'URL Scanner'],
                ['autoAlertEmails', 'Email Detector'],
                ['autoAlertMessages', 'Message Checker'],
                ['autoAlertAttachments', 'Attachment Risk'],
                ['autoAlertWebsites', 'Domain & Website'],
              ] as const
            ).map(([key, label]) => (
              <label key={key} className="flex items-center gap-2 text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={draftRule[key]}
                  onChange={(e) => setDraftRule((prev) => ({ ...prev, [key]: e.target.checked }))}
                  className="rounded border-slate-300 text-[#1d4ed8] focus:ring-[#1d4ed8]"
                />
                <span>{label}</span>
              </label>
            ))}
          </div>

          <div className="flex items-center gap-3 pt-2 border-t border-slate-100">
            <button
              type="button"
              onClick={handleSaveRule}
              disabled={savingRule}
              className="px-4 py-2 text-xs font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] disabled:opacity-60 rounded-lg cursor-pointer whitespace-nowrap"
            >
              {savingRule ? 'Saving...' : 'Save Rules'}
            </button>
            {ruleMessage && (
              <span className="text-xs text-slate-600">{ruleMessage}</span>
            )}
          </div>
        </section>
      )}

      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        {loading ? (
          <div className="p-8 text-sm text-slate-500">Loading alerts...</div>
        ) : filtered.length === 0 ? (
          <div className="p-10 text-center">
            <Bell className="w-8 h-8 text-slate-300 mx-auto mb-2.5" strokeWidth={1.6} />
            <p className="text-sm font-medium text-slate-800">No matching security alerts</p>
            <p className="text-xs text-slate-500 mt-1">
              Alerts appear automatically when inspected links, emails, messages, files, or domains cross your risk threshold.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {filtered.map((alert) => {
              const sev = severityStyle(alert.severity);
              return (
                <div key={alert.id} className="p-5 sm:px-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4 hover:bg-slate-50/70 transition-colors">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs mb-1">
                      <span className={`font-semibold inline-flex items-center gap-1 ${sev.textClass}`}>
                        <ShieldAlert className="w-3.5 h-3.5" />
                        {sev.label}
                      </span>
                      <span aria-hidden="true" className="text-slate-300">·</span>
                      <span className="text-slate-600 capitalize">{alert.category}</span>
                      <span aria-hidden="true" className="text-slate-300">·</span>
                      <span className="text-slate-600">{statusLabel(alert.status)}</span>
                      <span aria-hidden="true" className="text-slate-300">·</span>
                      <span className="font-mono tabular-nums text-slate-400">
                        {formatRelativeDate(alert.createdAt)}
                      </span>
                    </div>
                    <h4 className="text-sm font-semibold text-slate-900">{alert.title}</h4>
                    <p className="text-xs font-mono text-slate-500 mt-0.5 break-all">{alert.target}</p>
                    <p className="text-xs text-slate-600 mt-1.5 leading-relaxed max-w-2xl">
                      {alert.description}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    {alert.status !== 'acknowledged' && alert.status !== 'resolved' && (
                      <button
                        type="button"
                        onClick={() => onUpdateStatus(alert.id, 'acknowledged')}
                        className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors cursor-pointer whitespace-nowrap"
                      >
                        Acknowledge
                      </button>
                    )}
                    {alert.status !== 'resolved' ? (
                      <button
                        type="button"
                        onClick={() => onUpdateStatus(alert.id, 'resolved')}
                        className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-emerald-700 bg-emerald-50 hover:bg-emerald-100 rounded-md transition-colors cursor-pointer whitespace-nowrap"
                      >
                        <Check className="w-3.5 h-3.5" />
                        <span>Resolve</span>
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => onUpdateStatus(alert.id, 'open')}
                        className="px-3 py-1.5 text-xs font-medium text-slate-600 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors cursor-pointer whitespace-nowrap"
                      >
                        Reopen
                      </button>
                    )}
                    {alert.status !== 'dismissed' && (
                      <button
                        type="button"
                        onClick={() => onUpdateStatus(alert.id, 'dismissed')}
                        className="px-3 py-1.5 text-xs font-medium text-slate-500 hover:text-slate-800 rounded-md transition-colors cursor-pointer whitespace-nowrap"
                      >
                        Dismiss
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
