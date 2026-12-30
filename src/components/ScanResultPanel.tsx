import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Info,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { useState } from 'react';
import type { ScanRecord } from '../types.ts';
import { formatBytes, formatRelativeDate, SCAN_TYPE_LABELS, verdictStyle } from '../lib/format.ts';

interface ScanResultPanelProps {
  scan: ScanRecord;
  alertCreated?: boolean;
  onDelete?: (id: number) => void;
}

export function ScanResultPanel({ scan, alertCreated, onDelete }: ScanResultPanelProps) {
  const [copiedHash, setCopiedHash] = useState(false);
  const style = verdictStyle(scan.verdict);
  const indicators = scan.details.indicators ?? [];
  const recommendations = scan.details.recommendations ?? [];

  const copyText = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
      <div className="p-6 border-b border-slate-200">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 mb-2">
              <span className="font-medium text-slate-700">{SCAN_TYPE_LABELS[scan.scanType]}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{formatRelativeDate(scan.createdAt)}</span>
              {scan.details.threatType && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>{scan.details.threatType}</span>
                </>
              )}
              {scan.details.cacheHit && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>Cached lookup</span>
                </>
              )}
            </div>
            <h3 className="font-display text-lg font-semibold text-slate-900 break-all leading-snug">
              {scan.target}
            </h3>
            <p className="mt-2 text-sm text-slate-600 leading-relaxed max-w-3xl">
              {scan.summary}
            </p>
          </div>

          <div className="shrink-0 text-right">
            <div className={`inline-flex items-center gap-1.5 text-sm font-semibold ${style.textClass}`}>
              {scan.verdict === 'malicious' ? (
                <ShieldAlert className="w-4 h-4" />
              ) : scan.verdict === 'suspicious' ? (
                <AlertTriangle className="w-4 h-4" />
              ) : (
                <ShieldCheck className="w-4 h-4" />
              )}
              <span>{style.label}</span>
            </div>
            <div className="mt-1 font-mono tabular-nums text-3xl font-semibold text-slate-900 leading-none">
              {scan.riskScore}
              <span className="text-sm font-normal text-slate-400">/100</span>
            </div>
            <p className="mt-1 text-xs text-slate-500">Risk score</p>
          </div>
        </div>

        <div className="mt-5 h-1.5 w-full bg-slate-100 rounded-full overflow-hidden">
          <div
            className={`h-full transition-all duration-300 ${style.barColor}`}
            style={{ width: `${Math.max(4, scan.riskScore)}%` }}
          />
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-600">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            {scan.details.impersonatedBrand && scan.details.impersonatedBrand !== 'None detected' && (
              <span>
                Possible impersonation: <strong className="text-slate-900">{scan.details.impersonatedBrand}</strong>
              </span>
            )}
            {scan.details.grade && (
              <span className="font-mono tabular-nums">
                Security grade: <strong className="text-slate-900">{scan.details.grade}</strong> ({scan.details.postureScore}/100)
              </span>
            )}
            {alertCreated && (
              <span className="text-red-700 font-medium">
                Security alert automatically logged in Alerts queue
              </span>
            )}
          </div>
          {onDelete && (
            <button
              type="button"
              onClick={() => onDelete(scan.id)}
              className="inline-flex items-center gap-1.5 text-xs text-slate-500 hover:text-red-700 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Remove</span>
            </button>
          )}
        </div>
      </div>

      {/* Domain DNS details */}
      {scan.scanType === 'domain' && (
        <div className="px-6 py-5 border-b border-slate-200 bg-slate-50/50">
          <h4 className="text-xs font-semibold text-slate-700 mb-3">DNS and Mail Authentication Records</h4>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
            <div>
              <p className="text-slate-500 mb-1">IPv4 (A Records)</p>
              <p className="font-mono text-slate-900 break-all">
                {(scan.details.aRecords ?? []).length > 0 ? scan.details.aRecords!.join(', ') : 'None found'}
              </p>
            </div>
            <div>
              <p className="text-slate-500 mb-1">Mail Exchangers (MX)</p>
              <p className="font-mono text-slate-900 break-all">
                {(scan.details.mxRecords ?? []).length > 0
                  ? scan.details.mxRecords!.slice(0, 3).map((m) => m.exchange).join(', ')
                  : 'None found'}
              </p>
            </div>
            <div>
              <p className="text-slate-500 mb-1">DMARC Policy</p>
              <p className="font-mono text-slate-900">
                {scan.details.dmarcPolicy ?? 'missing'}
              </p>
            </div>
            <div>
              <p className="text-slate-500 mb-1">SPF Record</p>
              <p className="font-mono text-slate-900 break-all">
                {scan.details.spfRecord ? 'Present' : 'Missing'}
              </p>
            </div>
          </div>
          {(scan.details.spfRecord || scan.details.dmarcRecord) && (
            <div className="mt-4 pt-3 border-t border-slate-200 space-y-2 text-xs">
              {scan.details.spfRecord && (
                <div>
                  <span className="text-slate-500">SPF: </span>
                  <span className="font-mono text-slate-800 break-all">{scan.details.spfRecord}</span>
                </div>
              )}
              {scan.details.dmarcRecord && (
                <div>
                  <span className="text-slate-500">DMARC: </span>
                  <span className="font-mono text-slate-800 break-all">{scan.details.dmarcRecord}</span>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Website HTTP header & TLS table */}
      {scan.scanType === 'website' && scan.details.headers && (
        <div className="px-6 py-5 border-b border-slate-200 bg-slate-50/50">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h4 className="text-xs font-semibold text-slate-700">HTTP Security Headers and TLS</h4>
            <div className="flex flex-wrap items-center gap-3 text-xs text-slate-500 font-mono tabular-nums">
              {scan.details.statusCode !== null && scan.details.statusCode !== undefined && (
                <span>HTTP {scan.details.statusCode}</span>
              )}
              {scan.details.latencyMs !== undefined && <span>{scan.details.latencyMs} ms</span>}
              {scan.details.tls?.protocol && <span>{scan.details.tls.protocol}</span>}
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2 pr-4 font-medium">Check</th>
                  <th className="py-2 pr-4 font-medium">Result</th>
                  <th className="py-2 font-medium">Observed Value / Guidance</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/70">
                {scan.details.headers.map((header) => (
                  <tr key={header.name}>
                    <td className="py-2.5 pr-4 font-medium text-slate-800 whitespace-nowrap">{header.name}</td>
                    <td className={`py-2.5 pr-4 font-medium whitespace-nowrap ${header.present ? 'text-emerald-700' : 'text-red-700'}`}>
                      {header.present ? 'Pass' : 'Missing'}
                    </td>
                    <td className="py-2.5 text-slate-600 font-mono break-all">
                      {header.present && header.value ? header.value : header.recommendation}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Attachment metadata */}
      {scan.scanType === 'attachment' && (
        <div className="px-6 py-5 border-b border-slate-200 bg-slate-50/50">
          <h4 className="text-xs font-semibold text-slate-700 mb-3">File Inspection Telemetry</h4>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
            <div>
              <p className="text-slate-500 mb-1">Extension / MIME</p>
              <p className="font-mono text-slate-900">
                .{scan.details.extension ?? 'none'} · {scan.details.mimeType ?? 'unknown'}
              </p>
            </div>
            <div>
              <p className="text-slate-500 mb-1">Size</p>
              <p className="font-mono tabular-nums text-slate-900">
                {formatBytes(scan.details.sizeBytes ?? 0)}
              </p>
            </div>
            <div>
              <p className="text-slate-500 mb-1">Detected Signature</p>
              <p className="text-slate-900 font-medium">{scan.details.magicType ?? 'Metadata only'}</p>
            </div>
            <div>
              <p className="text-slate-500 mb-1">Byte Entropy</p>
              <p className="font-mono tabular-nums text-slate-900">
                {scan.details.entropy !== null && scan.details.entropy !== undefined
                  ? `${scan.details.entropy} bits/byte`
                  : 'N/A'}
              </p>
            </div>
          </div>
          {scan.details.sha256 && (
            <div className="mt-4 pt-3 border-t border-slate-200 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="min-w-0">
                <span className="text-slate-500">SHA-256: </span>
                <span className="font-mono text-slate-800 break-all">{scan.details.sha256}</span>
              </div>
              <button
                type="button"
                onClick={() => copyText(scan.details.sha256!)}
                className="inline-flex items-center gap-1 text-[#1d4ed8] hover:underline cursor-pointer whitespace-nowrap"
              >
                <Copy className="w-3.5 h-3.5" />
                <span>{copiedHash ? 'Copied' : 'Copy hash'}</span>
              </button>
            </div>
          )}
        </div>
      )}

      {/* Indicators & Recommendations */}
      <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        <div className="lg:col-span-7 p-6">
          <h4 className="text-sm font-semibold text-slate-900 mb-3">Detected Signals</h4>
          {indicators.length === 0 ? (
            <p className="text-sm text-slate-500">No notable risk indicators recorded.</p>
          ) : (
            <ul className="divide-y divide-slate-100">
              {indicators.map((ind, idx) => (
                <li key={`${ind.title}-${idx}`} className="py-3 first:pt-0 last:pb-0 flex items-start gap-2.5">
                  {ind.severity === 'critical' ? (
                    <ShieldAlert className="w-4 h-4 text-red-600 mt-0.5 shrink-0" />
                  ) : ind.severity === 'warning' ? (
                    <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />
                  ) : (
                    <Info className="w-4 h-4 text-slate-400 mt-0.5 shrink-0" />
                  )}
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-900">{ind.title}</p>
                    <p className="text-xs text-slate-600 mt-0.5 leading-relaxed">{ind.detail}</p>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="lg:col-span-5 p-6 bg-slate-50/40">
          <h4 className="text-sm font-semibold text-slate-900 mb-3">Recommended Actions</h4>
          {recommendations.length === 0 ? (
            <p className="text-sm text-slate-500">Standard safe browsing practices apply.</p>
          ) : (
            <ul className="space-y-2.5">
              {recommendations.map((rec, idx) => (
                <li key={idx} className="flex items-start gap-2 text-sm text-slate-700 leading-relaxed">
                  <CheckCircle2 className="w-4 h-4 text-[#1d4ed8] mt-0.5 shrink-0" />
                  <span>{rec}</span>
                </li>
              ))}
            </ul>
          )}

          {(scan.details.extractedUrls ?? []).length > 0 && (
            <div className="mt-5 pt-4 border-t border-slate-200">
              <p className="text-xs font-semibold text-slate-700 mb-2">
                Extracted Links ({scan.details.extractedUrls!.length})
              </p>
              <ul className="space-y-1.5">
                {scan.details.extractedUrls!.map((link, idx) => (
                  <li key={idx} className="text-xs font-mono text-slate-600 break-all">
                    {link}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
