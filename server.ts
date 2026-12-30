import express from 'express';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { z } from 'zod';
import { createServer as createViteServer } from 'vite';
import { requireAuth, type AuthRequest } from './src/middleware/auth.ts';
import {
  createExtensionToken,
  createReportForUser,
  createScanRecord,
  deleteReportForUser,
  deleteScanForUser,
  getOrCreateAlertRule,
  getOrCreateUser,
  getScansSince,
  listAlertsForUser,
  listExtensionTokens,
  listReportsForUser,
  listScansForUser,
  revokeExtensionToken,
  updateAlertRule,
  updateAlertStatusForUser,
  updateUserOrganization,
  verifyExtensionToken,
} from './src/db/queries.ts';
import {
  analyzeAttachment,
  analyzeDomainDns,
  extractUrlHeuristics,
  runWebsiteSecurityAudit,
  type SignalFinding,
} from './server/analyzers.ts';
import {
  generateExecutiveReportSummary,
  runStructuredThreatAnalysis,
} from './server/gemini.ts';
import { scanCache } from './server/cache.ts';
import { normalizeAndValidateUrl } from './server/ssrf.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '6mb' }));

// Baseline security headers
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

async function resolveDbUser(req: AuthRequest) {
  const tokenUser = req.user!;
  return getOrCreateUser({
    uid: tokenUser.uid,
    email: tokenUser.email ?? 'user@unknown',
    displayName: typeof tokenUser.name === 'string' ? tokenUser.name : null,
    photoUrl: typeof tokenUser.picture === 'string' ? tokenUser.picture : null,
  });
}

function mergeSignals(primary: SignalFinding[], secondary: SignalFinding[]): SignalFinding[] {
  const seen = new Set<string>();
  const combined: SignalFinding[] = [];
  for (const item of [...primary, ...secondary]) {
    const key = item.title.trim().toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      combined.push(item);
    }
  }
  return combined.slice(0, 12);
}

function blendVerdict(score: number): 'safe' | 'low' | 'suspicious' | 'malicious' {
  if (score >= 72) return 'malicious';
  if (score >= 45) return 'suspicious';
  if (score >= 20) return 'low';
  return 'safe';
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true });
});

app.post('/api/auth/session', requireAuth, async (req: AuthRequest, res) => {
  try {
    const dbUser = await resolveDbUser(req);
    const rule = await getOrCreateAlertRule(dbUser.id);
    res.json({ user: dbUser, alertRule: rule });
  } catch (error) {
    console.error('Session sync failed:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to sync session.' });
  }
});

app.patch('/api/profile', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    organization: z.string().trim().min(1).max(120),
    displayName: z.string().trim().min(1).max(120).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please provide a valid organization name.' });
    return;
  }
  try {
    const dbUser = await resolveDbUser(req);
    const updated = await updateUserOrganization(dbUser.id, parsed.data.organization, parsed.data.displayName);
    res.json({ user: updated });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to update profile.' });
  }
});

app.get('/api/dashboard', requireAuth, async (req: AuthRequest, res) => {
  try {
    const dbUser = await resolveDbUser(req);
    const [allScans, allAlerts] = await Promise.all([
      listScansForUser(dbUser.id, { limit: 200 }),
      listAlertsForUser(dbUser.id),
    ]);

    const byType: Record<string, number> = {
      url: 0,
      email: 0,
      message: 0,
      attachment: 0,
      domain: 0,
      website: 0,
    };
    const byVerdict: Record<string, number> = {
      safe: 0,
      low: 0,
      suspicious: 0,
      malicious: 0,
    };
    const targetCounts = new Map<string, { target: string; count: number; maxRisk: number; scanType: string }>();
    const dayBuckets = new Map<string, { date: string; total: number; threats: number }>();

    for (let i = 13; i >= 0; i -= 1) {
      const d = new Date();
      d.setDate(d.getDate() - i);
      const key = d.toISOString().slice(0, 10);
      dayBuckets.set(key, { date: key, total: 0, threats: 0 });
    }

    let scoreSum = 0;
    let threatsBlocked = 0;
    for (const scan of allScans) {
      byType[scan.scanType] = (byType[scan.scanType] ?? 0) + 1;
      byVerdict[scan.verdict] = (byVerdict[scan.verdict] ?? 0) + 1;
      scoreSum += scan.riskScore;
      const isThreat = scan.verdict === 'suspicious' || scan.verdict === 'malicious';
      if (isThreat) threatsBlocked += 1;

      const dayKey = new Date(scan.createdAt).toISOString().slice(0, 10);
      const bucket = dayBuckets.get(dayKey);
      if (bucket) {
        bucket.total += 1;
        if (isThreat) bucket.threats += 1;
      }

      const normTarget = scan.target.slice(0, 80);
      const existing = targetCounts.get(normTarget);
      if (existing) {
        existing.count += 1;
        existing.maxRisk = Math.max(existing.maxRisk, scan.riskScore);
      } else {
        targetCounts.set(normTarget, {
          target: normTarget,
          count: 1,
          maxRisk: scan.riskScore,
          scanType: scan.scanType,
        });
      }
    }

    const openAlerts = allAlerts.filter((a) => a.status === 'open' || a.status === 'acknowledged').length;
    const criticalAlerts = allAlerts.filter(
      (a) => (a.status === 'open' || a.status === 'acknowledged') && a.severity === 'critical',
    ).length;

    const topTargets = Array.from(targetCounts.values())
      .sort((a, b) => b.maxRisk - a.maxRisk || b.count - a.count)
      .slice(0, 6);

    res.json({
      stats: {
        totalScans: allScans.length,
        threatsBlocked,
        openAlerts,
        criticalAlerts,
        avgRiskScore: allScans.length ? Math.round(scoreSum / allScans.length) : 0,
      },
      byType,
      byVerdict,
      dailyTrend: Array.from(dayBuckets.values()),
      topTargets,
      recentScans: allScans.slice(0, 10),
      recentAlerts: allAlerts.slice(0, 6),
    });
  } catch (error) {
    console.error('Dashboard fetch failed:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to load dashboard.' });
  }
});

app.get('/api/scans', requireAuth, async (req: AuthRequest, res) => {
  try {
    const dbUser = await resolveDbUser(req);
    const scanType = typeof req.query.type === 'string' ? req.query.type : 'all';
    const rows = await listScansForUser(dbUser.id, { scanType, limit: 100 });
    res.json({ scans: rows });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to fetch scan history.' });
  }
});

app.delete('/api/scans/:id', requireAuth, async (req: AuthRequest, res) => {
  const scanId = Number(req.params.id);
  if (!Number.isInteger(scanId) || scanId <= 0) {
    res.status(400).json({ error: 'Invalid scan ID.' });
    return;
  }
  try {
    const dbUser = await resolveDbUser(req);
    const deleted = await deleteScanForUser(dbUser.id, scanId);
    if (!deleted) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }
    res.json({ deletedId: deleted.id });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to delete scan.' });
  }
});

app.post('/api/scan/url', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    url: z.string().trim().min(3).max(2048),
  });
  const parsedBody = schema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: 'Please enter a valid URL to scan.' });
    return;
  }

  try {
    const dbUser = await resolveDbUser(req);
    const heuristics = extractUrlHeuristics(parsedBody.data.url);
    const cacheKey = `url:${heuristics.normalizedUrl.toLowerCase()}`;
    let cachedAssessment = scanCache.get(cacheKey);
    let cacheHit = false;

    if (!cachedAssessment) {
      const prompt = [
        `URL to evaluate: ${heuristics.normalizedUrl}`,
        `Hostname: ${heuristics.hostname}`,
        `Protocol: ${heuristics.protocol}`,
        `TLD: .${heuristics.tld}`,
        `Subdomain depth: ${heuristics.subdomainDepth}`,
        `Path: ${heuristics.path}`,
        `Rule-based heuristic score: ${heuristics.heuristicScore}/100`,
        `Pre-detected signals: ${JSON.stringify(heuristics.signals)}`,
      ].join('\n');

      const aiResult = await runStructuredThreatAnalysis({ mode: 'url', prompt });
      const combinedScore = Math.max(
        aiResult.riskScore,
        Math.round(heuristics.heuristicScore * 0.55 + aiResult.riskScore * 0.45),
      );
      cachedAssessment = {
        ...aiResult,
        riskScore: combinedScore,
        verdict: blendVerdict(combinedScore),
      };
      scanCache.set(cacheKey, cachedAssessment, 3 * 60 * 1000);
    } else {
      cacheHit = true;
    }

    const ai = cachedAssessment as unknown as Awaited<ReturnType<typeof runStructuredThreatAnalysis>>;
    const finalSignals = mergeSignals(heuristics.signals, ai.indicators);

    const details = {
      normalizedUrl: heuristics.normalizedUrl,
      hostname: heuristics.hostname,
      protocol: heuristics.protocol,
      tld: heuristics.tld,
      subdomainDepth: heuristics.subdomainDepth,
      heuristicScore: heuristics.heuristicScore,
      aiScore: ai.riskScore,
      threatType: ai.threatType,
      impersonatedBrand: heuristics.matchedBrand ?? ai.impersonatedBrand,
      indicators: finalSignals,
      recommendations: ai.recommendations,
      cacheHit,
    };

    const { scan, alert } = await createScanRecord({
      userId: dbUser.id,
      scanType: 'url',
      target: heuristics.normalizedUrl,
      verdict: ai.verdict,
      riskScore: ai.riskScore,
      summary: ai.summary,
      details,
      alertCategory: 'phishing',
    });

    res.json({ scan, alert });
  } catch (error) {
    console.error('URL scan failed:', error);
    const message = error instanceof Error ? error.message : 'URL scan failed.';
    res.status(message.startsWith('AI threat analysis') ? 502 : 400).json({ error: message });
  }
});

app.post('/api/scan/email', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    sender: z.string().trim().max(300).optional().default(''),
    subject: z.string().trim().max(400).optional().default(''),
    headers: z.string().trim().max(6000).optional().default(''),
    body: z.string().trim().min(10, 'Please paste the email message body to analyze.').max(15000),
  });
  const parsedBody = schema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: parsedBody.error.issues[0]?.message ?? 'Invalid email input.' });
    return;
  }

  try {
    const dbUser = await resolveDbUser(req);
    const { sender, subject, headers, body } = parsedBody.data;
    const urlMatches = body.match(/https?:\/\/[^\s"'<>]+/gi) ?? [];
    const uniqueUrls = Array.from(new Set(urlMatches)).slice(0, 10);
    const headerSignals: SignalFinding[] = [];
    const lowerHeaders = headers.toLowerCase();

    if (lowerHeaders) {
      if (lowerHeaders.includes('spf=fail') || lowerHeaders.includes('spf=softfail')) {
        headerSignals.push({
          title: 'SPF authentication failure',
          severity: 'critical',
          detail: 'Email headers indicate the sending server is not authorized by SPF for the claimed domain.',
        });
      }
      if (lowerHeaders.includes('dkim=fail')) {
        headerSignals.push({
          title: 'DKIM signature verification failed',
          severity: 'critical',
          detail: 'The message signature failed verification, suggesting tampering or spoofing.',
        });
      }
      if (lowerHeaders.includes('dmarc=fail')) {
        headerSignals.push({
          title: 'DMARC alignment failure',
          severity: 'critical',
          detail: 'Domain-based message authentication failed, a strong indicator of sender spoofing.',
        });
      }
    }

    for (const foundUrl of uniqueUrls.slice(0, 3)) {
      try {
        const h = extractUrlHeuristics(foundUrl);
        if (h.heuristicScore >= 30) {
          headerSignals.push({
            title: `Suspicious embedded link (${h.hostname})`,
            severity: h.heuristicScore >= 60 ? 'critical' : 'warning',
            detail: `Heuristic URL score ${h.heuristicScore}/100 for ${h.normalizedUrl.slice(0, 120)}`,
          });
        }
      } catch {
        // Ignore unparseable links inside email body text
      }
    }

    const prompt = [
      `Sender: ${sender || 'Not provided'}`,
      `Subject: ${subject || 'Not provided'}`,
      `Authentication / Raw Headers: ${headers || 'Not provided'}`,
      `Extracted URLs (${uniqueUrls.length}): ${uniqueUrls.join(', ') || 'None'}`,
      `Pre-parsed header/URL flags: ${JSON.stringify(headerSignals)}`,
      `Email Body:\n${body}`,
    ].join('\n\n');

    const ai = await runStructuredThreatAnalysis({ mode: 'email', prompt });
    const target = subject || sender || body.slice(0, 80);

    const details = {
      sender: sender || 'Unspecified',
      subject: subject || 'Untitled email',
      extractedUrls: uniqueUrls,
      threatType: ai.threatType,
      impersonatedBrand: ai.impersonatedBrand,
      indicators: mergeSignals(headerSignals, ai.indicators),
      recommendations: ai.recommendations,
      hasHeaders: Boolean(headers),
    };

    const { scan, alert } = await createScanRecord({
      userId: dbUser.id,
      scanType: 'email',
      target,
      verdict: ai.verdict,
      riskScore: ai.riskScore,
      summary: ai.summary,
      details,
      alertCategory: 'spoofing',
    });

    res.json({ scan, alert });
  } catch (error) {
    console.error('Email scan failed:', error);
    const message = error instanceof Error ? error.message : 'Email analysis failed.';
    res.status(502).json({ error: message });
  }
});

app.post('/api/scan/message', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    channel: z.enum(['SMS', 'WhatsApp', 'Slack / Teams', 'Social DM', 'Phone Transcript']),
    sender: z.string().trim().max(200).optional().default(''),
    message: z.string().trim().min(8, 'Please enter the message text to check.').max(6000),
  });
  const parsedBody = schema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: parsedBody.error.issues[0]?.message ?? 'Invalid message input.' });
    return;
  }

  try {
    const dbUser = await resolveDbUser(req);
    const { channel, sender, message } = parsedBody.data;
    const links = Array.from(new Set(message.match(/https?:\/\/[^\s"'<>]+/gi) ?? [])).slice(0, 6);

    const prompt = [
      `Messaging channel: ${channel}`,
      `Sender / Number / Handle: ${sender || 'Unknown sender'}`,
      `Embedded links: ${links.join(', ') || 'None'}`,
      `Message content:\n${message}`,
    ].join('\n\n');

    const ai = await runStructuredThreatAnalysis({ mode: 'message', prompt });
    const target = `${channel}: ${(sender ? `${sender} — ` : '')}${message.slice(0, 90)}`;

    const details = {
      channel,
      sender: sender || 'Unknown',
      extractedUrls: links,
      threatType: ai.threatType,
      impersonatedBrand: ai.impersonatedBrand,
      indicators: ai.indicators,
      recommendations: ai.recommendations,
    };

    const { scan, alert } = await createScanRecord({
      userId: dbUser.id,
      scanType: 'message',
      target,
      verdict: ai.verdict,
      riskScore: ai.riskScore,
      summary: ai.summary,
      details,
      alertCategory: 'fraud',
    });

    res.json({ scan, alert });
  } catch (error) {
    console.error('Message scan failed:', error);
    res.status(502).json({ error: error instanceof Error ? error.message : 'Message analysis failed.' });
  }
});

app.post('/api/scan/domain', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    domain: z.string().trim().min(3).max(253),
  });
  const parsedBody = schema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: 'Please enter a valid domain name.' });
    return;
  }

  try {
    const dbUser = await resolveDbUser(req);
    const dnsReport = await analyzeDomainDns(parsedBody.data.domain);
    const cacheKey = `domain:${dnsReport.domain}`;
    let ai = scanCache.get(cacheKey) as unknown as Awaited<ReturnType<typeof runStructuredThreatAnalysis>> | null;
    let cacheHit = false;

    if (!ai) {
      const prompt = [
        `Domain: ${dnsReport.domain}`,
        `Resolvable: ${dnsReport.resolvable}`,
        `A records: ${dnsReport.aRecords.join(', ') || 'None'}`,
        `MX records: ${dnsReport.mxRecords.map((m) => `${m.exchange} (p${m.priority})`).join(', ') || 'None'}`,
        `NS records: ${dnsReport.nsRecords.join(', ') || 'None'}`,
        `SPF record: ${dnsReport.spfRecord ?? 'Missing'}`,
        `DMARC policy: ${dnsReport.dmarcPolicy} (${dnsReport.dmarcRecord ?? 'Missing'})`,
        `DNS posture heuristic risk: ${dnsReport.heuristicScore}/100`,
      ].join('\n');

      ai = await runStructuredThreatAnalysis({ mode: 'domain', prompt });
      scanCache.set(cacheKey, ai as unknown as Record<string, unknown>, 3 * 60 * 1000);
    } else {
      cacheHit = true;
    }

    const combinedScore = Math.max(
      0,
      Math.min(100, Math.round(dnsReport.heuristicScore * 0.45 + ai.riskScore * 0.55)),
    );
    const details = {
      ...dnsReport,
      threatType: ai.threatType,
      impersonatedBrand: ai.impersonatedBrand,
      indicators: mergeSignals(dnsReport.signals, ai.indicators),
      recommendations: ai.recommendations,
      cacheHit,
    };

    const { scan, alert } = await createScanRecord({
      userId: dbUser.id,
      scanType: 'domain',
      target: dnsReport.domain,
      verdict: blendVerdict(combinedScore),
      riskScore: combinedScore,
      summary: ai.summary,
      details,
      alertCategory: 'dns',
    });

    res.json({ scan, alert });
  } catch (error) {
    console.error('Domain analysis failed:', error);
    const message = error instanceof Error ? error.message : 'Domain analysis failed.';
    res.status(message.startsWith('AI threat analysis') ? 502 : 400).json({ error: message });
  }
});

app.post('/api/scan/website', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    url: z.string().trim().min(3).max(2048),
  });
  const parsedBody = schema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: 'Please enter a valid website URL.' });
    return;
  }

  try {
    const dbUser = await resolveDbUser(req);
    const audit = await runWebsiteSecurityAudit(parsedBody.data.url);

    const { scan, alert } = await createScanRecord({
      userId: dbUser.id,
      scanType: 'website',
      target: audit.url,
      verdict: audit.verdict,
      riskScore: audit.riskScore,
      summary: audit.summary,
      details: {
        ...audit,
        indicators: audit.signals,
      },
      alertCategory: 'tls',
    });

    res.json({ scan, alert });
  } catch (error) {
    console.error('Website check failed:', error);
    res.status(400).json({ error: error instanceof Error ? error.message : 'Website check failed.' });
  }
});

app.post('/api/scan/attachment', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    fileName: z.string().trim().min(1).max(250),
    mimeType: z.string().trim().max(150).optional().default('application/octet-stream'),
    sizeBytes: z.number().int().min(0).max(500 * 1024 * 1024),
    base64Sample: z.string().max(6_000_000).optional(),
  });
  const parsedBody = schema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: 'Invalid attachment payload.' });
    return;
  }

  try {
    const dbUser = await resolveDbUser(req);
    const result = analyzeAttachment(parsedBody.data);

    const { scan, alert } = await createScanRecord({
      userId: dbUser.id,
      scanType: 'attachment',
      target: result.fileName,
      verdict: result.verdict,
      riskScore: result.riskScore,
      summary: result.summary,
      details: {
        ...result,
        indicators: result.signals,
      },
      alertCategory: 'malware',
    });

    res.json({ scan, alert });
  } catch (error) {
    console.error('Attachment scan failed:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Attachment inspection failed.' });
  }
});

app.get('/api/alerts', requireAuth, async (req: AuthRequest, res) => {
  try {
    const dbUser = await resolveDbUser(req);
    const [alertRows, rule] = await Promise.all([
      listAlertsForUser(dbUser.id),
      getOrCreateAlertRule(dbUser.id),
    ]);
    res.json({ alerts: alertRows, rule });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to load alerts.' });
  }
});

app.patch('/api/alerts/:id', requireAuth, async (req: AuthRequest, res) => {
  const alertId = Number(req.params.id);
  const schema = z.object({
    status: z.enum(['open', 'acknowledged', 'resolved', 'dismissed']),
  });
  const parsedBody = schema.safeParse(req.body);
  if (!Number.isInteger(alertId) || alertId <= 0 || !parsedBody.success) {
    res.status(400).json({ error: 'Invalid alert update request.' });
    return;
  }
  try {
    const dbUser = await resolveDbUser(req);
    const updated = await updateAlertStatusForUser(dbUser.id, alertId, parsedBody.data.status);
    if (!updated) {
      res.status(404).json({ error: 'Alert not found.' });
      return;
    }
    res.json({ alert: updated });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to update alert.' });
  }
});

app.put('/api/alerts/rules', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    minRiskScore: z.number().int().min(10).max(95),
    autoAlertUrls: z.boolean(),
    autoAlertEmails: z.boolean(),
    autoAlertMessages: z.boolean(),
    autoAlertAttachments: z.boolean(),
    autoAlertWebsites: z.boolean(),
  });
  const parsedBody = schema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: 'Invalid alert rules configuration.' });
    return;
  }
  try {
    const dbUser = await resolveDbUser(req);
    const updated = await updateAlertRule(dbUser.id, parsedBody.data);
    res.json({ rule: updated });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to save alert rules.' });
  }
});

app.get('/api/reports', requireAuth, async (req: AuthRequest, res) => {
  try {
    const dbUser = await resolveDbUser(req);
    const rows = await listReportsForUser(dbUser.id);
    res.json({ reports: rows });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to load reports.' });
  }
});

app.post('/api/reports/generate', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    title: z.string().trim().min(3).max(160),
    organization: z.string().trim().min(2).max(120),
    period: z.enum(['7d', '30d', 'all']),
  });
  const parsedBody = schema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: 'Please provide a report title, organization name, and timeframe.' });
    return;
  }

  try {
    const dbUser = await resolveDbUser(req);
    await updateUserOrganization(dbUser.id, parsedBody.data.organization);

    const periodLabel =
      parsedBody.data.period === '7d'
        ? 'Last 7 Days'
        : parsedBody.data.period === '30d'
          ? 'Last 30 Days'
          : 'All Time';

    let since: Date | null = null;
    if (parsedBody.data.period === '7d') {
      since = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
    } else if (parsedBody.data.period === '30d') {
      since = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    }

    const periodScans = await getScansSince(dbUser.id, since);
    const byType: Record<string, number> = {};
    const byVerdict: Record<string, number> = { safe: 0, low: 0, suspicious: 0, malicious: 0 };
    let scoreSum = 0;
    let threatsBlocked = 0;

    for (const s of periodScans) {
      byType[s.scanType] = (byType[s.scanType] ?? 0) + 1;
      byVerdict[s.verdict] = (byVerdict[s.verdict] ?? 0) + 1;
      scoreSum += s.riskScore;
      if (s.verdict === 'suspicious' || s.verdict === 'malicious') {
        threatsBlocked += 1;
      }
    }

    const avgRiskScore = periodScans.length ? Math.round(scoreSum / periodScans.length) : 0;
    const topTargets = Array.from(new Set(periodScans.map((s) => s.target.slice(0, 60)))).slice(0, 6);

    const executiveSummary = await generateExecutiveReportSummary({
      organization: parsedBody.data.organization,
      periodLabel,
      totalScans: periodScans.length,
      threatsBlocked,
      avgRiskScore,
      byType,
      byVerdict,
      topTargets,
    });

    const report = await createReportForUser({
      userId: dbUser.id,
      title: parsedBody.data.title,
      organization: parsedBody.data.organization,
      periodLabel,
      totalScans: periodScans.length,
      threatsBlocked,
      avgRiskScore,
      executiveSummary,
      breakdown: { byType, byVerdict, topTargets },
    });

    res.json({ report });
  } catch (error) {
    console.error('Generate report failed:', error);
    res.status(502).json({ error: error instanceof Error ? error.message : 'Unable to generate report.' });
  }
});

app.delete('/api/reports/:id', requireAuth, async (req: AuthRequest, res) => {
  const reportId = Number(req.params.id);
  if (!Number.isInteger(reportId) || reportId <= 0) {
    res.status(400).json({ error: 'Invalid report ID.' });
    return;
  }
  try {
    const dbUser = await resolveDbUser(req);
    const deleted = await deleteReportForUser(dbUser.id, reportId);
    if (!deleted) {
      res.status(404).json({ error: 'Report not found.' });
      return;
    }
    res.json({ deletedId: deleted.id });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to delete report.' });
  }
});

app.get('/api/extension/tokens', requireAuth, async (req: AuthRequest, res) => {
  try {
    const dbUser = await resolveDbUser(req);
    const tokens = await listExtensionTokens(dbUser.id);
    res.json({ tokens });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to load extension tokens.' });
  }
});

app.post('/api/extension/tokens', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    label: z.string().trim().min(2).max(80),
  });
  const parsedBody = schema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: 'Please provide a descriptive device label.' });
    return;
  }
  try {
    const dbUser = await resolveDbUser(req);
    const created = await createExtensionToken(dbUser.id, parsedBody.data.label);
    res.json(created);
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to create pairing token.' });
  }
});

app.delete('/api/extension/tokens/:id', requireAuth, async (req: AuthRequest, res) => {
  const tokenId = Number(req.params.id);
  if (!Number.isInteger(tokenId) || tokenId <= 0) {
    res.status(400).json({ error: 'Invalid token ID.' });
    return;
  }
  try {
    const dbUser = await resolveDbUser(req);
    const revoked = await revokeExtensionToken(dbUser.id, tokenId);
    if (!revoked) {
      res.status(404).json({ error: 'Token not found.' });
      return;
    }
    res.json({ revoked });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Unable to revoke token.' });
  }
});

// Browser extension real-time endpoint authenticated via hashed pairing token
app.post('/api/extension/check', async (req, res) => {
  const rawToken = req.header('x-shieldmark-token')?.trim();
  if (!rawToken) {
    res.status(401).json({ error: 'Missing X-Shieldmark-Token header.' });
    return;
  }
  const schema = z.object({ url: z.string().trim().min(3).max(2048) });
  const parsedBody = schema.safeParse(req.body);
  if (!parsedBody.success) {
    res.status(400).json({ error: 'Invalid URL supplied.' });
    return;
  }
  try {
    const verified = await verifyExtensionToken(rawToken);
    if (!verified) {
      res.status(401).json({ error: 'Invalid or revoked pairing token.' });
      return;
    }
    const parsedUrl = normalizeAndValidateUrl(parsedBody.data.url);
    const heuristics = extractUrlHeuristics(parsedUrl.href);
    const verdict = blendVerdict(heuristics.heuristicScore);
    const summary =
      heuristics.heuristicScore >= 45
        ? `Browser extension flagged ${heuristics.hostname} with ${heuristics.signals.length} risk signal(s).`
        : `No high-risk phishing URL indicators found for ${heuristics.hostname}.`;

    await createScanRecord({
      userId: verified.userId,
      scanType: 'url',
      target: heuristics.normalizedUrl,
      verdict,
      riskScore: heuristics.heuristicScore,
      summary,
      details: {
        source: 'browser-extension',
        hostname: heuristics.hostname,
        indicators: heuristics.signals,
        recommendations:
          heuristics.heuristicScore >= 45
            ? ['Avoid entering passwords on this page.', 'Verify the URL matches the official domain.']
            : ['Proceed normally and verify sender context if opened from email.'],
      },
      alertCategory: 'phishing',
    });

    res.json({
      url: heuristics.normalizedUrl,
      hostname: heuristics.hostname,
      riskScore: heuristics.heuristicScore,
      verdict,
      summary,
      signals: heuristics.signals,
    });
  } catch (error) {
    res.status(400).json({ error: error instanceof Error ? error.message : 'Unable to check URL.' });
  }
});

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';
  const port = Number(process.env.PORT ?? 3000);

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      if (req.path.startsWith('/api/')) {
        res.status(404).json({ error: 'API route not found.' });
        return;
      }
      const indexFile = path.join(distPath, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found.');
      }
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`Shieldmark server listening on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
