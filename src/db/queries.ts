import { and, desc, eq, isNull, gte } from 'drizzle-orm';
import crypto from 'crypto';
import { db } from './index.ts';
import {
  alertRules,
  alerts,
  extensionTokens,
  reports,
  scans,
  users,
} from './schema.ts';

function sanitizeDbError(context: string, error: unknown): Error {
  console.error(`${context}:`, error);
  return new Error('Database operation failed. Please try again.', { cause: error });
}

export async function getOrCreateUser(params: {
  uid: string;
  email: string;
  displayName?: string | null;
  photoUrl?: string | null;
}) {
  try {
    const result = await db
      .insert(users)
      .values({
        uid: params.uid,
        email: params.email,
        displayName: params.displayName ?? null,
        photoUrl: params.photoUrl ?? null,
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: {
          email: params.email,
          ...(params.displayName !== undefined ? { displayName: params.displayName } : {}),
          ...(params.photoUrl !== undefined ? { photoUrl: params.photoUrl } : {}),
          updatedAt: new Date(),
        },
      })
      .returning();
    return result[0];
  } catch (error) {
    throw sanitizeDbError('User upsert failed', error);
  }
}

export async function updateUserOrganization(userId: number, organization: string, displayName?: string) {
  try {
    const result = await db
      .update(users)
      .set({
        organization,
        ...(displayName ? { displayName } : {}),
        updatedAt: new Date(),
      })
      .where(eq(users.id, userId))
      .returning();
    return result[0];
  } catch (error) {
    throw sanitizeDbError('User profile update failed', error);
  }
}

export async function getOrCreateAlertRule(userId: number) {
  try {
    const existing = await db
      .select()
      .from(alertRules)
      .where(eq(alertRules.userId, userId))
      .limit(1);
    if (existing.length > 0) {
      return existing[0];
    }
    const inserted = await db
      .insert(alertRules)
      .values({ userId })
      .onConflictDoNothing()
      .returning();
    if (inserted.length > 0) {
      return inserted[0];
    }
    const retry = await db
      .select()
      .from(alertRules)
      .where(eq(alertRules.userId, userId))
      .limit(1);
    return retry[0];
  } catch (error) {
    throw sanitizeDbError('Fetch alert rule failed', error);
  }
}

export async function updateAlertRule(
  userId: number,
  updates: {
    minRiskScore: number;
    autoAlertUrls: boolean;
    autoAlertEmails: boolean;
    autoAlertMessages: boolean;
    autoAlertAttachments: boolean;
    autoAlertWebsites: boolean;
  },
) {
  try {
    await getOrCreateAlertRule(userId);
    const result = await db
      .update(alertRules)
      .set({
        minRiskScore: updates.minRiskScore,
        autoAlertUrls: updates.autoAlertUrls,
        autoAlertEmails: updates.autoAlertEmails,
        autoAlertMessages: updates.autoAlertMessages,
        autoAlertAttachments: updates.autoAlertAttachments,
        autoAlertWebsites: updates.autoAlertWebsites,
        updatedAt: new Date(),
      })
      .where(eq(alertRules.userId, userId))
      .returning();
    return result[0];
  } catch (error) {
    throw sanitizeDbError('Update alert rule failed', error);
  }
}

export async function createScanRecord(params: {
  userId: number;
  scanType: 'url' | 'email' | 'message' | 'attachment' | 'domain' | 'website';
  target: string;
  verdict: 'safe' | 'low' | 'suspicious' | 'malicious';
  riskScore: number;
  summary: string;
  details: Record<string, unknown>;
  alertCategory?: 'phishing' | 'malware' | 'fraud' | 'dns' | 'tls' | 'spoofing';
}) {
  try {
    const [scan] = await db
      .insert(scans)
      .values({
        userId: params.userId,
        scanType: params.scanType,
        target: params.target.slice(0, 500),
        verdict: params.verdict,
        riskScore: Math.max(0, Math.min(100, Math.round(params.riskScore))),
        summary: params.summary,
        details: params.details,
      })
      .returning();

    const rule = await getOrCreateAlertRule(params.userId);
    const shouldAlertType =
      (params.scanType === 'url' && rule.autoAlertUrls) ||
      (params.scanType === 'email' && rule.autoAlertEmails) ||
      (params.scanType === 'message' && rule.autoAlertMessages) ||
      (params.scanType === 'attachment' && rule.autoAlertAttachments) ||
      ((params.scanType === 'website' || params.scanType === 'domain') && rule.autoAlertWebsites);

    let createdAlert = null;
    if (shouldAlertType && params.riskScore >= rule.minRiskScore) {
      const severity =
        params.riskScore >= 85
          ? 'critical'
          : params.riskScore >= 70
            ? 'high'
            : params.riskScore >= 45
              ? 'medium'
              : 'low';

      const category =
        params.alertCategory ??
        (params.scanType === 'email'
          ? 'spoofing'
          : params.scanType === 'message'
            ? 'fraud'
            : params.scanType === 'attachment'
              ? 'malware'
              : params.scanType === 'domain'
                ? 'dns'
                : params.scanType === 'website'
                  ? 'tls'
                  : 'phishing');

      const [alertRow] = await db
        .insert(alerts)
        .values({
          userId: params.userId,
          scanId: scan.id,
          severity,
          category,
          title: `${severity === 'critical' ? 'Critical' : severity === 'high' ? 'High-risk' : 'Elevated'} ${params.scanType} finding detected`,
          description: params.summary,
          target: params.target.slice(0, 300),
          status: 'open',
        })
        .returning();
      createdAlert = alertRow;
    }

    return { scan, alert: createdAlert };
  } catch (error) {
    throw sanitizeDbError('Create scan failed', error);
  }
}

export async function listScansForUser(
  userId: number,
  options: { scanType?: string; limit?: number } = {},
) {
  try {
    const conditions = [eq(scans.userId, userId)];
    if (options.scanType && options.scanType !== 'all') {
      conditions.push(eq(scans.scanType, options.scanType));
    }
    return await db
      .select()
      .from(scans)
      .where(and(...conditions))
      .orderBy(desc(scans.createdAt))
      .limit(Math.min(options.limit ?? 50, 200));
  } catch (error) {
    throw sanitizeDbError('List scans failed', error);
  }
}

export async function deleteScanForUser(userId: number, scanId: number) {
  try {
    const deleted = await db
      .delete(scans)
      .where(and(eq(scans.id, scanId), eq(scans.userId, userId)))
      .returning();
    return deleted[0] ?? null;
  } catch (error) {
    throw sanitizeDbError('Delete scan failed', error);
  }
}

export async function listAlertsForUser(userId: number) {
  try {
    return await db
      .select()
      .from(alerts)
      .where(eq(alerts.userId, userId))
      .orderBy(desc(alerts.createdAt))
      .limit(200);
  } catch (error) {
    throw sanitizeDbError('List alerts failed', error);
  }
}

export async function updateAlertStatusForUser(
  userId: number,
  alertId: number,
  status: 'open' | 'acknowledged' | 'resolved' | 'dismissed',
) {
  try {
    const [updated] = await db
      .update(alerts)
      .set({ status, updatedAt: new Date() })
      .where(and(eq(alerts.id, alertId), eq(alerts.userId, userId)))
      .returning();
    return updated ?? null;
  } catch (error) {
    throw sanitizeDbError('Update alert status failed', error);
  }
}

export async function getScansSince(userId: number, since: Date | null) {
  try {
    const conditions = [eq(scans.userId, userId)];
    if (since) {
      conditions.push(gte(scans.createdAt, since));
    }
    return await db
      .select()
      .from(scans)
      .where(and(...conditions))
      .orderBy(desc(scans.createdAt))
      .limit(500);
  } catch (error) {
    throw sanitizeDbError('Query scans by period failed', error);
  }
}

export async function createReportForUser(params: {
  userId: number;
  title: string;
  organization: string;
  periodLabel: string;
  totalScans: number;
  threatsBlocked: number;
  avgRiskScore: number;
  executiveSummary: string;
  breakdown: Record<string, unknown>;
}) {
  try {
    const [report] = await db
      .insert(reports)
      .values(params)
      .returning();
    return report;
  } catch (error) {
    throw sanitizeDbError('Create report failed', error);
  }
}

export async function listReportsForUser(userId: number) {
  try {
    return await db
      .select()
      .from(reports)
      .where(eq(reports.userId, userId))
      .orderBy(desc(reports.createdAt))
      .limit(50);
  } catch (error) {
    throw sanitizeDbError('List reports failed', error);
  }
}

export async function deleteReportForUser(userId: number, reportId: number) {
  try {
    const deleted = await db
      .delete(reports)
      .where(and(eq(reports.id, reportId), eq(reports.userId, userId)))
      .returning();
    return deleted[0] ?? null;
  } catch (error) {
    throw sanitizeDbError('Delete report failed', error);
  }
}

export function hashExtensionToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export async function createExtensionToken(userId: number, label: string) {
  try {
    const rawToken = `sm_ext_${crypto.randomBytes(24).toString('base64url')}`;
    const tokenPrefix = rawToken.slice(0, 14);
    const tokenHash = hashExtensionToken(rawToken);
    const [record] = await db
      .insert(extensionTokens)
      .values({
        userId,
        label,
        tokenPrefix,
        tokenHash,
      })
      .returning({
        id: extensionTokens.id,
        label: extensionTokens.label,
        tokenPrefix: extensionTokens.tokenPrefix,
        lastUsedAt: extensionTokens.lastUsedAt,
        revokedAt: extensionTokens.revokedAt,
        createdAt: extensionTokens.createdAt,
      });
    return { token: rawToken, record };
  } catch (error) {
    throw sanitizeDbError('Create extension token failed', error);
  }
}

export async function listExtensionTokens(userId: number) {
  try {
    return await db
      .select({
        id: extensionTokens.id,
        label: extensionTokens.label,
        tokenPrefix: extensionTokens.tokenPrefix,
        lastUsedAt: extensionTokens.lastUsedAt,
        revokedAt: extensionTokens.revokedAt,
        createdAt: extensionTokens.createdAt,
      })
      .from(extensionTokens)
      .where(eq(extensionTokens.userId, userId))
      .orderBy(desc(extensionTokens.createdAt));
  } catch (error) {
    throw sanitizeDbError('List extension tokens failed', error);
  }
}

export async function revokeExtensionToken(userId: number, tokenId: number) {
  try {
    const [updated] = await db
      .update(extensionTokens)
      .set({ revokedAt: new Date() })
      .where(and(eq(extensionTokens.id, tokenId), eq(extensionTokens.userId, userId)))
      .returning({
        id: extensionTokens.id,
        revokedAt: extensionTokens.revokedAt,
      });
    return updated ?? null;
  } catch (error) {
    throw sanitizeDbError('Revoke extension token failed', error);
  }
}

export async function verifyExtensionToken(rawToken: string) {
  try {
    const tokenHash = hashExtensionToken(rawToken);
    const rows = await db
      .select({
        id: extensionTokens.id,
        userId: extensionTokens.userId,
      })
      .from(extensionTokens)
      .where(and(eq(extensionTokens.tokenHash, tokenHash), isNull(extensionTokens.revokedAt)))
      .limit(1);
    if (rows.length === 0) return null;
    await db
      .update(extensionTokens)
      .set({ lastUsedAt: new Date() })
      .where(eq(extensionTokens.id, rows[0].id));
    return rows[0];
  } catch (error) {
    throw sanitizeDbError('Verify extension token failed', error);
  }
}
