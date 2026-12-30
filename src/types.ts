export type ScanType = 'url' | 'email' | 'message' | 'attachment' | 'domain' | 'website';
export type Verdict = 'safe' | 'low' | 'suspicious' | 'malicious';
export type AlertSeverity = 'low' | 'medium' | 'high' | 'critical';
export type AlertStatus = 'open' | 'acknowledged' | 'resolved' | 'dismissed';

export type NavSection =
  | 'overview'
  | 'url'
  | 'email'
  | 'message'
  | 'attachment'
  | 'domain'
  | 'website'
  | 'alerts'
  | 'reports'
  | 'extension';

export interface SignalIndicator {
  title: string;
  severity: 'info' | 'warning' | 'critical';
  detail: string;
}

export interface UserProfile {
  id: number;
  uid: string;
  email: string;
  displayName: string | null;
  organization: string | null;
  photoUrl: string | null;
  role: string;
}

export interface ScanRecord {
  id: number;
  userId: number;
  scanType: ScanType;
  target: string;
  verdict: Verdict;
  riskScore: number;
  summary: string;
  details: {
    threatType?: string;
    impersonatedBrand?: string;
    indicators?: SignalIndicator[];
    recommendations?: string[];
    normalizedUrl?: string;
    hostname?: string;
    protocol?: string;
    tld?: string;
    subdomainDepth?: number;
    heuristicScore?: number;
    aiScore?: number;
    cacheHit?: boolean;
    sender?: string;
    subject?: string;
    channel?: string;
    extractedUrls?: string[];
    hasHeaders?: boolean;
    domain?: string;
    aRecords?: string[];
    aaaaRecords?: string[];
    mxRecords?: Array<{ exchange: string; priority: number }>;
    nsRecords?: string[];
    spfRecord?: string | null;
    dmarcRecord?: string | null;
    dmarcPolicy?: string;
    resolvable?: boolean;
    url?: string;
    finalUrl?: string;
    redirected?: boolean;
    statusCode?: number | null;
    latencyMs?: number;
    responseError?: string | null;
    postureScore?: number;
    grade?: string;
    tls?: {
      available: boolean;
      valid: boolean;
      protocol: string | null;
      issuer: string | null;
      subject: string | null;
      validFrom: string | null;
      validTo: string | null;
      daysRemaining: number | null;
      error?: string;
    };
    headers?: Array<{
      name: string;
      present: boolean;
      value: string | null;
      weight: number;
      recommendation: string;
    }>;
    resolvedAddresses?: string[];
    fileName?: string;
    extension?: string;
    mimeType?: string;
    sizeBytes?: number;
    magicType?: string;
    entropy?: number | null;
    sha256?: string | null;
    md5?: string | null;
    hasDoubleExtension?: boolean;
    source?: string;
  };
  createdAt: string;
}

export interface AlertRecord {
  id: number;
  userId: number;
  scanId: number | null;
  severity: AlertSeverity;
  category: string;
  title: string;
  description: string;
  target: string;
  status: AlertStatus;
  createdAt: string;
  updatedAt: string;
}

export interface AlertRule {
  id: number;
  userId: number;
  minRiskScore: number;
  autoAlertUrls: boolean;
  autoAlertEmails: boolean;
  autoAlertMessages: boolean;
  autoAlertAttachments: boolean;
  autoAlertWebsites: boolean;
  updatedAt: string;
}

export interface ReportRecord {
  id: number;
  userId: number;
  title: string;
  organization: string;
  periodLabel: string;
  totalScans: number;
  threatsBlocked: number;
  avgRiskScore: number;
  executiveSummary: string;
  breakdown: {
    byType: Record<string, number>;
    byVerdict: Record<string, number>;
    topTargets: string[];
  };
  createdAt: string;
}

export interface ExtensionTokenRecord {
  id: number;
  label: string;
  tokenPrefix: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface DashboardData {
  stats: {
    totalScans: number;
    threatsBlocked: number;
    openAlerts: number;
    criticalAlerts: number;
    avgRiskScore: number;
  };
  byType: Record<string, number>;
  byVerdict: Record<string, number>;
  dailyTrend: Array<{ date: string; total: number; threats: number }>;
  topTargets: Array<{ target: string; count: number; maxRisk: number; scanType: string }>;
  recentScans: ScanRecord[];
  recentAlerts: AlertRecord[];
}
