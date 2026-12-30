import { useRef, useState, type DragEvent, type FormEvent } from 'react';
import {
  Globe,
  Loader2,
  Mail,
  MessageSquareWarning,
  Paperclip,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react';
import type { AlertRecord, ScanRecord, ScanType } from '../types.ts';
import { authFetch } from '../lib/firebase.ts';
import { formatBytes, formatRelativeDate, verdictStyle } from '../lib/format.ts';
import { ScanResultPanel } from './ScanResultPanel.tsx';

interface HistoryTableProps {
  scans: ScanRecord[];
  emptyText: string;
  onSelect: (scan: ScanRecord) => void;
  onDelete: (id: number) => void;
}

function ScanHistoryTable({ scans, emptyText, onSelect, onDelete }: HistoryTableProps) {
  return (
    <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
      <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
        <h3 className="font-display text-sm font-semibold text-slate-900">
          Saved History ({scans.length})
        </h3>
      </div>
      {scans.length === 0 ? (
        <div className="p-8 text-sm text-slate-500 text-center">{emptyText}</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-100 text-xs text-slate-500">
                <th className="py-2.5 pl-6 pr-4 font-medium">Target</th>
                <th className="py-2.5 pr-4 font-medium">Verdict</th>
                <th className="py-2.5 pr-4 font-medium text-right">Score</th>
                <th className="py-2.5 pr-4 font-medium text-right">Analyzed</th>
                <th className="py-2.5 pr-6 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {scans.map((scan) => {
                const v = verdictStyle(scan.verdict);
                return (
                  <tr
                    key={scan.id}
                    onClick={() => onSelect(scan)}
                    className="hover:bg-slate-50 transition-colors cursor-pointer"
                  >
                    <td className="py-3 pl-6 pr-4 font-mono text-xs text-slate-800 max-w-[360px] truncate">
                      {scan.target}
                    </td>
                    <td className={`py-3 pr-4 text-xs font-medium whitespace-nowrap ${v.textClass}`}>
                      {v.label}
                    </td>
                    <td className="py-3 pr-4 text-xs font-mono tabular-nums text-right text-slate-900">
                      {scan.riskScore}
                    </td>
                    <td className="py-3 pr-4 text-xs font-mono tabular-nums text-right text-slate-500 whitespace-nowrap">
                      {formatRelativeDate(scan.createdAt)}
                    </td>
                    <td className="py-3 pr-6 text-right">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onDelete(scan.id);
                        }}
                        aria-label="Delete scan record"
                        className="p-1 text-slate-400 hover:text-red-600 transition-colors cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

interface ScannerViewProps {
  mode: ScanType;
  history: ScanRecord[];
  activeScan: ScanRecord | null;
  initialQuery?: string;
  onScanCreated: (scan: ScanRecord, alert: AlertRecord | null) => void;
  onSelectScan: (scan: ScanRecord) => void;
  onDeleteScan: (id: number) => void;
}

export function ScannerView({
  mode,
  history,
  activeScan,
  initialQuery,
  onScanCreated,
  onSelectScan,
  onDeleteScan,
}: ScannerViewProps) {
  const [urlInput, setUrlInput] = useState(initialQuery ?? '');
  const [domainInput, setDomainInput] = useState('');
  const [websiteInput, setWebsiteInput] = useState('');
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [headers, setHeaders] = useState('');
  const [emailBody, setEmailBody] = useState('');
  const [channel, setChannel] = useState<'SMS' | 'WhatsApp' | 'Slack / Teams' | 'Social DM' | 'Phone Transcript'>('SMS');
  const [msgSender, setMsgSender] = useState('');
  const [msgBody, setMsgBody] = useState('');
  const [fileNameMeta, setFileNameMeta] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [alertFlag, setAlertFlag] = useState(false);

  const runJsonPost = async (endpoint: string, payload: Record<string, unknown>) => {
    setSubmitting(true);
    setError(null);
    setAlertFlag(false);
    try {
      const response = await authFetch(endpoint, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Analysis request failed.');
      }
      setAlertFlag(Boolean(data.alert));
      onScanCreated(data.scan, data.alert ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to complete scan.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleUrlSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    runJsonPost('/api/scan/url', { url: urlInput.trim() });
  };

  const handleDomainSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!domainInput.trim()) return;
    runJsonPost('/api/scan/domain', { domain: domainInput.trim() });
  };

  const handleWebsiteSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!websiteInput.trim()) return;
    runJsonPost('/api/scan/website', { url: websiteInput.trim() });
  };

  const handleEmailSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!emailBody.trim()) return;
    runJsonPost('/api/scan/email', {
      sender: sender.trim(),
      subject: subject.trim(),
      headers: headers.trim(),
      body: emailBody.trim(),
    });
  };

  const handleMessageSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!msgBody.trim()) return;
    runJsonPost('/api/scan/message', {
      channel,
      sender: msgSender.trim(),
      message: msgBody.trim(),
    });
  };

  const fileToBase64Sample = (file: File): Promise<string> =>
    new Promise((resolve, reject) => {
      const slice = file.slice(0, 3 * 1024 * 1024);
      const reader = new FileReader();
      reader.onload = () => {
        const result = typeof reader.result === 'string' ? reader.result : '';
        const commaIdx = result.indexOf(',');
        resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
      };
      reader.onerror = () => reject(new Error('Could not read the selected file.'));
      reader.readAsDataURL(slice);
    });

  const handleAttachmentSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (selectedFile) {
      setSubmitting(true);
      setError(null);
      try {
        const base64Sample = await fileToBase64Sample(selectedFile);
        await runJsonPost('/api/scan/attachment', {
          fileName: selectedFile.name,
          mimeType: selectedFile.type || 'application/octet-stream',
          sizeBytes: selectedFile.size,
          base64Sample,
        });
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to read attachment.');
        setSubmitting(false);
      }
      return;
    }
    if (!fileNameMeta.trim()) {
      setError('Upload a file or enter an attachment filename to inspect.');
      return;
    }
    await runJsonPost('/api/scan/attachment', {
      fileName: fileNameMeta.trim(),
      mimeType: 'application/octet-stream',
      sizeBytes: 0,
    });
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) {
      setSelectedFile(dropped);
      setFileNameMeta(dropped.name);
      setError(null);
    }
  };

  const displayScan = activeScan && activeScan.scanType === mode ? activeScan : null;

  return (
    <div className="space-y-6">
      {/* URL Scanner */}
      {mode === 'url' && (
        <section className="bg-white border border-slate-200 rounded-xl p-6">
          <div className="mb-4">
            <h2 className="font-display text-base font-semibold text-slate-900">
              Suspicious URL Scanner
            </h2>
            <p className="text-xs text-slate-600 mt-1">
              Inspect links for lookalike homoglyphs, deceptive subdomains, high-risk TLDs, URL shorteners, and credential-harvesting paths using heuristic rules and AI analysis.
            </p>
          </div>
          <form onSubmit={handleUrlSubmit} className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1 min-w-0">
              <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://example.com/login"
                className="w-full h-11 pl-10 pr-4 text-sm font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-900 placeholder:text-slate-400 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
              />
            </div>
            <button
              type="submit"
              disabled={submitting || !urlInput.trim()}
              className="h-11 px-5 text-sm font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] disabled:opacity-60 rounded-lg inline-flex items-center justify-center gap-2 cursor-pointer whitespace-nowrap shrink-0"
            >
              {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Globe className="w-4 h-4" />}
              <span>{submitting ? 'Analyzing...' : 'Scan URL'}</span>
            </button>
          </form>
          <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500">
            <span>Quick examples:</span>
            <button
              type="button"
              onClick={() => setUrlInput('https://paypa1-account-verify.xyz/signin/confirm?id=942')}
              className="text-[#1d4ed8] hover:underline font-mono cursor-pointer"
            >
              paypa1-account-verify.xyz
            </button>
            <button
              type="button"
              onClick={() => setUrlInput('https://github.com/security')}
              className="text-[#1d4ed8] hover:underline font-mono cursor-pointer"
            >
              github.com/security
            </button>
          </div>
          {error && <p className="mt-3 text-sm text-red-700" role="alert">{error}</p>}
        </section>
      )}

      {/* Email Detector */}
      {mode === 'email' && (
        <section className="bg-white border border-slate-200 rounded-xl p-6">
          <div className="flex flex-wrap items-start justify-between gap-3 mb-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">
                AI Phishing Email Detection
              </h2>
              <p className="text-xs text-slate-600 mt-1">
                Paste suspicious email content and optional raw authentication headers (SPF, DKIM, DMARC) to uncover spoofing, urgency manipulation, and malicious links.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setSender('billing@micros0ft-invoices.support');
                setSubject('URGENT: Action required — Your mailbox will be suspended in 2 hours');
                setHeaders('Authentication-Results: spf=fail (sender IP is 198.51.100.44); dkim=fail; dmarc=fail action=quarantine');
                setEmailBody(
                  'Dear Employee,\n\nWe detected unusual sign-in attempts on your corporate Microsoft 365 account. Failure to verify your identity within 2 hours will result in permanent suspension.\n\nConfirm your password immediately at: https://microsoft-365-secure-check.click/verify-login\n\nIT Support Desk',
                );
              }}
              className="text-xs font-medium text-[#1d4ed8] hover:underline cursor-pointer whitespace-nowrap"
            >
              Load phishing sample
            </button>
          </div>
          <form onSubmit={handleEmailSubmit} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Sender address</label>
                <input
                  type="text"
                  value={sender}
                  onChange={(e) => setSender(e.target.value)}
                  placeholder="sender@example.com"
                  className="w-full h-10 px-3 text-sm font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Subject line</label>
                <input
                  type="text"
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                  placeholder="Invoice #4092 overdue"
                  className="w-full h-10 px-3 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
                />
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Authentication headers (optional)
              </label>
              <textarea
                rows={2}
                value={headers}
                onChange={(e) => setHeaders(e.target.value)}
                placeholder="Paste Authentication-Results, Received-SPF, or DKIM-Signature lines..."
                className="w-full p-3 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Email body</label>
              <textarea
                rows={6}
                required
                value={emailBody}
                onChange={(e) => setEmailBody(e.target.value)}
                placeholder="Paste the full email text here..."
                className="w-full p-3 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
              />
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="submit"
                disabled={submitting || !emailBody.trim()}
                className="px-5 py-2.5 text-sm font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] disabled:opacity-60 rounded-lg inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
              >
                {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Mail className="w-4 h-4" />}
                <span>{submitting ? 'Analyzing Email...' : 'Analyze Email'}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setSender('');
                  setSubject('');
                  setHeaders('');
                  setEmailBody('');
                  setError(null);
                }}
                className="px-4 py-2.5 text-sm font-medium text-slate-600 hover:text-slate-900 cursor-pointer whitespace-nowrap"
              >
                Clear
              </button>
            </div>
            {error && <p className="text-sm text-red-700" role="alert">{error}</p>}
          </form>
        </section>
      )}

      {/* Message Checker */}
      {mode === 'message' && (
        <section className="bg-white border border-slate-200 rounded-xl p-6">
          <div className="flex flex-wrap items-start justify-between gap-3 mb-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">
                Fraudulent Message Detection
              </h2>
              <p className="text-xs text-slate-600 mt-1">
                Analyze suspicious SMS texts, WhatsApp messages, Slack DMs, or social media lures for smishing, delivery scams, bank impersonation, and advance-fee fraud.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setChannel('SMS');
                setMsgSender('+1 (415) 555-0194');
                setMsgBody(
                  'USPS Notice: Your package could not be delivered due to an incomplete street number. Pay a $1.95 redelivery fee within 12 hours or it will be returned: https://usps-redeliver-fee.top/track',
                );
              }}
              className="text-xs font-medium text-[#1d4ed8] hover:underline cursor-pointer whitespace-nowrap"
            >
              Load smishing sample
            </button>
          </div>
          <form onSubmit={handleMessageSubmit} className="space-y-4">
            <div className="flex flex-wrap items-center gap-3">
              <div className="inline-flex flex-wrap items-center p-1 bg-slate-100 rounded-lg">
                {(['SMS', 'WhatsApp', 'Slack / Teams', 'Social DM', 'Phone Transcript'] as const).map((item) => (
                  <button
                    key={item}
                    type="button"
                    onClick={() => setChannel(item)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                      channel === item ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {item}
                  </button>
                ))}
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Sender number, username, or name (optional)
              </label>
              <input
                type="text"
                value={msgSender}
                onChange={(e) => setMsgSender(e.target.value)}
                placeholder="+1 555-0100 or @handle"
                className="w-full h-10 px-3 text-sm font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Message text</label>
              <textarea
                rows={5}
                required
                value={msgBody}
                onChange={(e) => setMsgBody(e.target.value)}
                placeholder="Paste the suspicious text or DM here..."
                className="w-full p-3 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
              />
            </div>
            <button
              type="submit"
              disabled={submitting || !msgBody.trim()}
              className="px-5 py-2.5 text-sm font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] disabled:opacity-60 rounded-lg inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
            >
              {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <MessageSquareWarning className="w-4 h-4" />}
              <span>{submitting ? 'Scanning Message...' : 'Check Message'}</span>
            </button>
            {error && <p className="text-sm text-red-700" role="alert">{error}</p>}
          </form>
        </section>
      )}

      {/* Domain Reputation */}
      {mode === 'domain' && (
        <section className="bg-white border border-slate-200 rounded-xl p-6">
          <div className="mb-4">
            <h2 className="font-display text-base font-semibold text-slate-900">
              Domain Reputation Analysis
            </h2>
            <p className="text-xs text-slate-600 mt-1">
              Perform live DNS resolution for A, AAAA, MX, NS, SPF, and DMARC records alongside spoofing and lookalike risk analysis.
            </p>
          </div>
          <form onSubmit={handleDomainSubmit} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="cloudflare.com"
              className="flex-1 h-11 px-4 text-sm font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
            />
            <button
              type="submit"
              disabled={submitting || !domainInput.trim()}
              className="h-11 px-5 text-sm font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] disabled:opacity-60 rounded-lg inline-flex items-center justify-center gap-2 cursor-pointer whitespace-nowrap shrink-0"
            >
              {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Globe className="w-4 h-4" />}
              <span>{submitting ? 'Checking DNS...' : 'Analyze Domain'}</span>
            </button>
          </form>
          <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500">
            <span>Examples:</span>
            <button type="button" onClick={() => setDomainInput('stripe.com')} className="text-[#1d4ed8] hover:underline font-mono cursor-pointer">stripe.com</button>
            <button type="button" onClick={() => setDomainInput('github.com')} className="text-[#1d4ed8] hover:underline font-mono cursor-pointer">github.com</button>
          </div>
          {error && <p className="mt-3 text-sm text-red-700" role="alert">{error}</p>}
        </section>
      )}

      {/* Website Security Checks */}
      {mode === 'website' && (
        <section className="bg-white border border-slate-200 rounded-xl p-6">
          <div className="mb-4">
            <h2 className="font-display text-base font-semibold text-slate-900">
              Website Security Checks
            </h2>
            <p className="text-xs text-slate-600 mt-1">
              Audit any public website for TLS certificate validity, HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.
            </p>
          </div>
          <form onSubmit={handleWebsiteSubmit} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={websiteInput}
              onChange={(e) => setWebsiteInput(e.target.value)}
              placeholder="https://example.com"
              className="flex-1 h-11 px-4 text-sm font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
            />
            <button
              type="submit"
              disabled={submitting || !websiteInput.trim()}
              className="h-11 px-5 text-sm font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] disabled:opacity-60 rounded-lg inline-flex items-center justify-center gap-2 cursor-pointer whitespace-nowrap shrink-0"
            >
              {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <ShieldCheck className="w-4 h-4" />}
              <span>{submitting ? 'Auditing Site...' : 'Run Security Check'}</span>
            </button>
          </form>
          <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500">
            <span>Examples:</span>
            <button type="button" onClick={() => setWebsiteInput('https://example.com')} className="text-[#1d4ed8] hover:underline font-mono cursor-pointer">example.com</button>
            <button type="button" onClick={() => setWebsiteInput('https://github.com')} className="text-[#1d4ed8] hover:underline font-mono cursor-pointer">github.com</button>
          </div>
          {error && <p className="mt-3 text-sm text-red-700" role="alert">{error}</p>}
        </section>
      )}

      {/* Attachment Risk Analysis */}
      {mode === 'attachment' && (
        <section className="bg-white border border-slate-200 rounded-xl p-6">
          <div className="mb-4">
            <h2 className="font-display text-base font-semibold text-slate-900">
              Email Attachment Risk Analysis
            </h2>
            <p className="text-xs text-slate-600 mt-1">
              Drop a file to inspect its SHA-256 hash, magic-byte signature, byte entropy, macro/script markers, and double-extension spoofing. Files are inspected in memory and never executed.
            </p>
          </div>
          <form onSubmit={handleAttachmentSubmit} className="space-y-4">
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className={`border-2 border-dashed rounded-xl p-8 text-center cursor-pointer transition-colors ${
                isDragging
                  ? 'border-[#1d4ed8] bg-blue-50/40'
                  : 'border-slate-200 bg-slate-50 hover:border-slate-300'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0] ?? null;
                  setSelectedFile(file);
                  if (file) {
                    setFileNameMeta(file.name);
                    setError(null);
                  }
                }}
              />
              <Upload className="w-7 h-7 text-slate-400 mx-auto mb-2" strokeWidth={1.6} />
              {selectedFile ? (
                <div>
                  <p className="text-sm font-semibold text-slate-900 font-mono">{selectedFile.name}</p>
                  <p className="text-xs text-slate-500 mt-1 font-mono tabular-nums">
                    {formatBytes(selectedFile.size)} · {selectedFile.type || 'Unknown MIME'}
                  </p>
                </div>
              ) : (
                <div>
                  <p className="text-sm font-medium text-slate-800">
                    Drop an email attachment here, or click to browse
                  </p>
                  <p className="text-xs text-slate-500 mt-1">
                    Inspects up to the first 3 MB sample for signatures, hashes, and embedded scripts.
                  </p>
                </div>
              )}
            </div>

            <div className="pt-1">
              <label className="block text-xs font-medium text-slate-700 mb-1.5">
                Or check a suspicious filename without uploading
              </label>
              <div className="flex flex-col sm:flex-row gap-3">
                <input
                  type="text"
                  value={fileNameMeta}
                  onChange={(e) => {
                    setFileNameMeta(e.target.value);
                    if (selectedFile && e.target.value !== selectedFile.name) {
                      setSelectedFile(null);
                    }
                  }}
                  placeholder="Invoice_Q4_Final.pdf.exe"
                  className="flex-1 h-10 px-3 text-sm font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
                />
                <button
                  type="submit"
                  disabled={submitting || (!selectedFile && !fileNameMeta.trim())}
                  className="h-10 px-5 text-sm font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] disabled:opacity-60 rounded-lg inline-flex items-center justify-center gap-2 cursor-pointer whitespace-nowrap shrink-0"
                >
                  {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Paperclip className="w-4 h-4" />}
                  <span>{submitting ? 'Inspecting...' : 'Inspect Attachment'}</span>
                </button>
              </div>
              <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500">
                <span>Test risky name:</span>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedFile(null);
                    setFileNameMeta('Wire_Confirmation_8842.pdf.exe');
                  }}
                  className="text-[#1d4ed8] hover:underline font-mono cursor-pointer"
                >
                  Wire_Confirmation_8842.pdf.exe
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedFile(null);
                    setFileNameMeta('Payroll_Adjustment.xlsm');
                  }}
                  className="text-[#1d4ed8] hover:underline font-mono cursor-pointer"
                >
                  Payroll_Adjustment.xlsm
                </button>
              </div>
            </div>
            {error && <p className="text-sm text-red-700" role="alert">{error}</p>}
          </form>
        </section>
      )}

      {/* Active Result */}
      {displayScan && (
        <ScanResultPanel
          scan={displayScan}
          alertCreated={alertFlag}
          onDelete={onDeleteScan}
        />
      )}

      {/* Mode History */}
      <ScanHistoryTable
        scans={history}
        emptyText="No inspections saved for this channel yet."
        onSelect={onSelectScan}
        onDelete={onDeleteScan}
      />
    </div>
  );
}
