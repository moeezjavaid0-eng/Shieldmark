import type { AlertSeverity, AlertStatus, ScanType, Verdict } from '../types.ts';

export const SCAN_TYPE_LABELS: Record<ScanType, string> = {
  url: 'URL Scan',
  email: 'Email',
  message: 'Message',
  attachment: 'Attachment',
  domain: 'Domain',
  website: 'Website',
};

export function verdictStyle(verdict: Verdict): { label: string; textClass: string; dotColor: string; barColor: string } {
  switch (verdict) {
    case 'malicious':
      return {
        label: 'High Risk',
        textClass: 'text-red-700',
        dotColor: 'bg-red-600',
        barColor: 'bg-red-600',
      };
    case 'suspicious':
      return {
        label: 'Suspicious',
        textClass: 'text-amber-700',
        dotColor: 'bg-amber-600',
        barColor: 'bg-amber-500',
      };
    case 'low':
      return {
        label: 'Low Risk',
        textClass: 'text-slate-700',
        dotColor: 'bg-blue-600',
        barColor: 'bg-blue-600',
      };
    default:
      return {
        label: 'Clean',
        textClass: 'text-emerald-700',
        dotColor: 'bg-emerald-600',
        barColor: 'bg-emerald-600',
      };
  }
}

export function severityStyle(severity: AlertSeverity): { label: string; textClass: string } {
  switch (severity) {
    case 'critical':
      return { label: 'Critical', textClass: 'text-red-700' };
    case 'high':
      return { label: 'High', textClass: 'text-orange-700' };
    case 'medium':
      return { label: 'Medium', textClass: 'text-amber-700' };
    default:
      return { label: 'Low', textClass: 'text-slate-600' };
  }
}

export function statusLabel(status: AlertStatus): string {
  switch (status) {
    case 'acknowledged':
      return 'Acknowledged';
    case 'resolved':
      return 'Resolved';
    case 'dismissed':
      return 'Dismissed';
    default:
      return 'Open';
  }
}

export function formatRelativeDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  const diffMs = Date.now() - date.getTime();
  const minutes = Math.floor(diffMs / 60000);
  if (minutes < 1) return 'Just now';
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 7) return `${days}d ago`;
  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function isSafeHttpUrl(value: string): boolean {
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}
