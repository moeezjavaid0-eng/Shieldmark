import { relations } from 'drizzle-orm';
import {
  boolean,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name'),
  organization: text('organization'),
  photoUrl: text('photo_url'),
  role: text('role').notNull().default('analyst'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const scans = pgTable('scans', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  scanType: text('scan_type').notNull(), // 'url' | 'email' | 'message' | 'attachment' | 'domain' | 'website'
  target: text('target').notNull(),
  verdict: text('verdict').notNull(), // 'safe' | 'low' | 'suspicious' | 'malicious'
  riskScore: integer('risk_score').notNull(), // 0 - 100
  summary: text('summary').notNull(),
  details: jsonb('details').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const alerts = pgTable('alerts', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  scanId: integer('scan_id').references(() => scans.id, { onDelete: 'set null' }),
  severity: text('severity').notNull(), // 'low' | 'medium' | 'high' | 'critical'
  category: text('category').notNull(), // 'phishing' | 'malware' | 'fraud' | 'dns' | 'tls' | 'spoofing'
  title: text('title').notNull(),
  description: text('description').notNull(),
  target: text('target').notNull(),
  status: text('status').notNull().default('open'), // 'open' | 'acknowledged' | 'resolved' | 'dismissed'
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const reports = pgTable('reports', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  title: text('title').notNull(),
  organization: text('organization').notNull(),
  periodLabel: text('period_label').notNull(),
  totalScans: integer('total_scans').notNull(),
  threatsBlocked: integer('threats_blocked').notNull(),
  avgRiskScore: integer('avg_risk_score').notNull(),
  executiveSummary: text('executive_summary').notNull(),
  breakdown: jsonb('breakdown').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const extensionTokens = pgTable('extension_tokens', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  label: text('label').notNull(),
  tokenPrefix: text('token_prefix').notNull(),
  tokenHash: text('token_hash').notNull().unique(),
  lastUsedAt: timestamp('last_used_at'),
  revokedAt: timestamp('revoked_at'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const alertRules = pgTable('alert_rules', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull()
    .unique(),
  minRiskScore: integer('min_risk_score').notNull().default(55),
  autoAlertUrls: boolean('auto_alert_urls').notNull().default(true),
  autoAlertEmails: boolean('auto_alert_emails').notNull().default(true),
  autoAlertMessages: boolean('auto_alert_messages').notNull().default(true),
  autoAlertAttachments: boolean('auto_alert_attachments').notNull().default(true),
  autoAlertWebsites: boolean('auto_alert_websites').notNull().default(true),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const usersRelations = relations(users, ({ many, one }) => ({
  scans: many(scans),
  alerts: many(alerts),
  reports: many(reports),
  extensionTokens: many(extensionTokens),
  alertRule: one(alertRules),
}));

export const scansRelations = relations(scans, ({ one, many }) => ({
  owner: one(users, {
    fields: [scans.userId],
    references: [users.id],
  }),
  alerts: many(alerts),
}));

export const alertsRelations = relations(alerts, ({ one }) => ({
  owner: one(users, {
    fields: [alerts.userId],
    references: [users.id],
  }),
  scan: one(scans, {
    fields: [alerts.scanId],
    references: [scans.id],
  }),
}));

export const reportsRelations = relations(reports, ({ one }) => ({
  owner: one(users, {
    fields: [reports.userId],
    references: [users.id],
  }),
}));

export const extensionTokensRelations = relations(extensionTokens, ({ one }) => ({
  owner: one(users, {
    fields: [extensionTokens.userId],
    references: [users.id],
  }),
}));

export const alertRulesRelations = relations(alertRules, ({ one }) => ({
  owner: one(users, {
    fields: [alertRules.userId],
    references: [users.id],
  }),
}));
