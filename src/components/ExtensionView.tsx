import { useState, type FormEvent } from 'react';
import { Check, Copy, Download, KeyRound, Loader2, Trash2 } from 'lucide-react';
import type { ExtensionTokenRecord } from '../types.ts';
import { downloadExtensionPackage } from '../lib/extensionBuilder.ts';
import { formatRelativeDate } from '../lib/format.ts';

interface ExtensionViewProps {
  tokens: ExtensionTokenRecord[];
  loading: boolean;
  onCreateToken: (label: string) => Promise<{ token: string; record: ExtensionTokenRecord }>;
  onRevokeToken: (id: number) => Promise<void>;
}

export function ExtensionView({
  tokens,
  loading,
  onCreateToken,
  onRevokeToken,
}: ExtensionViewProps) {
  const [label, setLabel] = useState('');
  const [creating, setCreating] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [newlyCreatedToken, setNewlyCreatedToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [artFailed, setArtFailed] = useState(false);

  const apiOrigin = typeof window !== 'undefined' ? window.location.origin : '';

  const handleDownload = async () => {
    setDownloading(true);
    setError(null);
    try {
      await downloadExtensionPackage(apiOrigin);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to package browser extension.');
    } finally {
      setDownloading(false);
    }
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!label.trim()) return;
    setCreating(true);
    setError(null);
    try {
      const created = await onCreateToken(label.trim());
      setNewlyCreatedToken(created.token);
      setLabel('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create pairing token.');
    } finally {
      setCreating(false);
    }
  };

  const copyValue = async (val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 bg-white border border-slate-200 rounded-xl overflow-hidden items-stretch">
        <div className="lg:col-span-7 p-6 sm:p-8 flex flex-col justify-between">
          <div>
            <p className="text-xs font-medium text-[#1d4ed8] mb-2">Chrome &amp; Microsoft Edge (Manifest V3)</p>
            <h2 className="font-display text-xl font-bold text-slate-900">
              Shieldmark Link Guard Extension
            </h2>
            <p className="mt-2.5 text-sm text-slate-600 leading-relaxed max-w-xl">
              Check the active tab URL right from your browser toolbar before entering credentials. Every extension check syncs back to your Shieldmark dashboard and respects your alert threshold rules.
            </p>
            <ol className="mt-5 space-y-2 text-xs text-slate-700 list-decimal list-inside">
              <li>Download and unzip the Manifest V3 extension package below.</li>
              <li>Open <span className="font-mono text-slate-900">chrome://extensions</span> and enable Developer mode.</li>
              <li>Click Load unpacked and select the extracted folder.</li>
              <li>Create a pairing token below and paste it into the extension popup.</li>
            </ol>
          </div>
          <div className="mt-6 flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleDownload}
              disabled={downloading}
              className="px-5 py-2.5 text-sm font-semibold text-white bg-[#1d4ed8] hover:bg-[#1e40af] disabled:opacity-60 rounded-lg inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
            >
              {downloading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Download className="w-4 h-4" />}
              <span>{downloading ? 'Packaging...' : 'Download Extension (.zip)'}</span>
            </button>
          </div>
        </div>

        <div className="lg:col-span-5 relative min-h-[220px] bg-slate-100 border-t lg:border-t-0 lg:border-l border-slate-200">
          {!artFailed ? (
            <img
              src="/src/assets/images/extension_preview_art_1798656682520.jpg"
              alt="Matte silver laptop on architectural stone representing browser extension security"
              referrerPolicy="no-referrer"
              onError={() => setArtFailed(true)}
              className="w-full h-full object-cover"
            />
          ) : (
            <div className="w-full h-full bg-gradient-to-br from-slate-200 to-slate-100" />
          )}
        </div>
      </div>

      {/* Pairing Token Management */}
      <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
        <div>
          <h3 className="font-display text-sm font-semibold text-slate-900">
            Extension Pairing Tokens
          </h3>
          <p className="text-xs text-slate-600 mt-1">
            Each token is stored as a cryptographic hash and can be revoked immediately at any time. Endpoint: <span className="font-mono text-slate-800">{apiOrigin}/api/extension/check</span>
          </p>
        </div>

        <form onSubmit={handleCreate} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="Work laptop — Chrome"
            className="flex-1 h-10 px-3 text-sm bg-slate-50 border border-slate-200 rounded-lg text-slate-900 focus:outline-none focus:bg-white focus:border-[#1d4ed8]"
          />
          <button
            type="submit"
            disabled={creating || !label.trim()}
            className="h-10 px-4 text-sm font-semibold text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-60 rounded-lg inline-flex items-center justify-center gap-2 cursor-pointer whitespace-nowrap shrink-0"
          >
            {creating ? <Loader2 className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />}
            <span>Create Token</span>
          </button>
        </form>

        {error && <p className="text-sm text-red-700" role="alert">{error}</p>}

        {newlyCreatedToken && (
          <div className="p-4 rounded-lg bg-emerald-50 border border-emerald-200 space-y-2">
            <p className="text-xs font-semibold text-emerald-900">
              Copy your pairing token now — for security, it will not be shown again.
            </p>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <code className="text-xs font-mono text-emerald-900 break-all">{newlyCreatedToken}</code>
              <button
                type="button"
                onClick={() => copyValue(newlyCreatedToken)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-emerald-900 bg-white border border-emerald-200 rounded-md cursor-pointer whitespace-nowrap"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copied' : 'Copy token'}</span>
              </button>
            </div>
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-100 text-xs text-slate-500">
                <th className="py-2 pr-4 font-medium">Label</th>
                <th className="py-2 pr-4 font-medium">Prefix</th>
                <th className="py-2 pr-4 font-medium">State</th>
                <th className="py-2 pr-4 font-medium">Last Used</th>
                <th className="py-2 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading ? (
                <tr>
                  <td colSpan={5} className="py-6 text-xs text-slate-500 text-center">Loading tokens...</td>
                </tr>
              ) : tokens.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-6 text-xs text-slate-500 text-center">
                    No browser extension tokens created yet.
                  </td>
                </tr>
              ) : (
                tokens.map((tok) => (
                  <tr key={tok.id}>
                    <td className="py-3 pr-4 text-xs font-medium text-slate-900">{tok.label}</td>
                    <td className="py-3 pr-4 text-xs font-mono text-slate-600">{tok.tokenPrefix}••••</td>
                    <td className={`py-3 pr-4 text-xs font-medium ${tok.revokedAt ? 'text-slate-400' : 'text-emerald-700'}`}>
                      {tok.revokedAt ? 'Revoked' : 'Active'}
                    </td>
                    <td className="py-3 pr-4 text-xs font-mono tabular-nums text-slate-500">
                      {tok.lastUsedAt ? formatRelativeDate(tok.lastUsedAt) : 'Never'}
                    </td>
                    <td className="py-3 text-right">
                      {!tok.revokedAt && (
                        <button
                          type="button"
                          onClick={() => onRevokeToken(tok.id)}
                          className="inline-flex items-center gap-1 text-xs text-red-700 hover:underline cursor-pointer whitespace-nowrap"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>Revoke</span>
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
