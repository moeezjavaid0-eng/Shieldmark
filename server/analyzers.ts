import dns from 'dns/promises';
import tls from 'tls';
import crypto from 'crypto';
import { assertSafePublicHost, normalizeAndValidateUrl, normalizeDomain } from './ssrf.ts';

export interface SignalFinding {
  title: string;
  severity: 'info' | 'warning' | 'critical';
  detail: string;
}

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'click', 'link', 'gq', 'tk', 'ml', 'cf', 'ga',
  'work', 'support', 'rest', 'cam', 'buzz', 'fit', 'loan', 'win', 'bid', 'country',
  'stream', 'racing', 'review', 'party', 'trade', 'accountant', 'science', 'download',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'rebrand.ly', 'shorturl.at', 'cutt.ly', 'rb.gy', 'tiny.cc', 't.ly',
]);

const BRAND_KEYWORDS = [
  { brand: 'PayPal', official: ['paypal.com'] },
  { brand: 'Microsoft', official: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'azure.com'] },
  { brand: 'Apple', official: ['apple.com', 'icloud.com'] },
  { brand: 'Google', official: ['google.com', 'gmail.com', 'accounts.google.com'] },
  { brand: 'Amazon', official: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'aws.amazon.com'] },
  { brand: 'Meta', official: ['facebook.com', 'instagram.com', 'meta.com', 'whatsapp.com'] },
  { brand: 'Netflix', official: ['netflix.com'] },
  { brand: 'Stripe', official: ['stripe.com'] },
  { brand: 'DocuSign', official: ['docusign.com', 'docusign.net'] },
  { brand: 'Dropbox', official: ['dropbox.com'] },
  { brand: 'Chase', official: ['chase.com'] },
  { brand: 'Wells Fargo', official: ['wellsfargo.com'] },
  { brand: 'FedEx', official: ['fedex.com'] },
  { brand: 'DHL', official: ['dhl.com'] },
  { brand: 'UPS', official: ['ups.com'] },
  { brand: 'Coinbase', official: ['coinbase.com'] },
  { brand: 'Binance', official: ['binance.com'] },
  { brand: 'GitHub', official: ['github.com'] },
];

const PHISHING_PATH_KEYWORDS = [
  'login', 'signin', 'sign-in', 'verify', 'verification', 'secure', 'update',
  'confirm', 'wallet', 'password', 'reset', 'suspended', 'unlock', 'billing',
  'invoice', 'webscr', 'auth', 'sso', 'mfa', 'recovery', 'claim', 'reward',
];

function isOfficialDomain(hostname: string, officials: string[]): boolean {
  const lower = hostname.toLowerCase();
  return officials.some((d) => lower === d || lower.endsWith(`.${d}`));
}

export function extractUrlHeuristics(rawUrl: string) {
  const parsed = normalizeAndValidateUrl(rawUrl);
  const hostname = parsed.hostname.toLowerCase();
  const labels = hostname.split('.');
  const tld = labels[labels.length - 1] ?? '';
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const signals: SignalFinding[] = [];
  let heuristicScore = 0;

  if (parsed.protocol !== 'https:') {
    heuristicScore += 18;
    signals.push({
      title: 'Unencrypted HTTP protocol',
      severity: 'warning',
      detail: 'The link does not enforce HTTPS encryption, exposing transmitted credentials or data.',
    });
  } else {
    signals.push({
      title: 'HTTPS scheme present',
      severity: 'info',
      detail: 'Note that encryption alone does not verify trustworthiness; many phishing pages use HTTPS.',
    });
  }

  if (parsed.username || parsed.password || rawUrl.includes('@')) {
    heuristicScore += 32;
    signals.push({
      title: 'Embedded credential syntax (@ symbol)',
      severity: 'critical',
      detail: 'URLs containing "@" can mask the real destination host behind a deceptive prefix.',
    });
  }

  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) {
    heuristicScore += 35;
    signals.push({
      title: 'Raw IP address host',
      severity: 'critical',
      detail: 'Legitimate consumer portals rarely direct users to bare IPv4 addresses.',
    });
  }

  if (hostname.includes('xn--') || /[^\x00-\x7f]/.test(hostname)) {
    heuristicScore += 35;
    signals.push({
      title: 'Punycode / internationalized domain',
      severity: 'critical',
      detail: 'Non-ASCII or xn-- characters are frequently used for visual lookalike (homoglyph) spoofing.',
    });
  }

  if (SUSPICIOUS_TLDS.has(tld)) {
    heuristicScore += 18;
    signals.push({
      title: `High-abuse top-level domain (.${tld})`,
      severity: 'warning',
      detail: `The .${tld} TLD appears disproportionately in disposable phishing and spam campaigns.`,
    });
  }

  if (URL_SHORTENERS.has(hostname)) {
    heuristicScore += 20;
    signals.push({
      title: 'URL shortening service detected',
      severity: 'warning',
      detail: `Shortened links via ${hostname} conceal the final destination page until clicked.`,
    });
  }

  const subdomainDepth = Math.max(0, labels.length - 2);
  if (subdomainDepth >= 3) {
    heuristicScore += 18;
    signals.push({
      title: 'Excessive subdomain nesting',
      severity: 'warning',
      detail: `${labels.length} domain segments detected. Attackers often bury their root domain behind fake brand subdomains.`,
    });
  }

  if (parsed.href.length > 110) {
    heuristicScore += 10;
    signals.push({
      title: 'Unusually long URL string',
      severity: 'warning',
      detail: `Total length is ${parsed.href.length} characters, which can obscure deceptive parameters on smaller screens.`,
    });
  }

  if (hostname.includes('-') && hostname.split('-').length >= 3) {
    heuristicScore += 14;
    signals.push({
      title: 'Hyphen-heavy hostname pattern',
      severity: 'warning',
      detail: 'Multiple hyphens in a domain name are a common trait of newly registered spoofed sites.',
    });
  }

  let matchedBrand: string | null = null;
  for (const item of BRAND_KEYWORDS) {
    const key = item.brand.toLowerCase().replace(/\s+/g, '');
    const normalizedHost = hostname.replace(/[^a-z0-9]/g, '');
    if (
      (hostname.includes(key) || normalizedHost.includes(key.replace('pay', 'p4y'))) &&
      !isOfficialDomain(hostname, item.official)
    ) {
      matchedBrand = item.brand;
      heuristicScore += 34;
      signals.push({
        title: `Possible ${item.brand} impersonation`,
        severity: 'critical',
        detail: `Hostname references "${item.brand}" but does not match verified official domains (${item.official.join(', ')}).`,
      });
      break;
    }
  }

  // Digit substitution check (paypa1, g00gle, micros0ft, etc.)
  const deLeet = hostname
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm');
  if (!matchedBrand && deLeet !== hostname) {
    for (const item of BRAND_KEYWORDS) {
      const key = item.brand.toLowerCase().replace(/\s+/g, '');
      if (deLeet.includes(key) && !isOfficialDomain(hostname, item.official)) {
        matchedBrand = item.brand;
        heuristicScore += 42;
        signals.push({
          title: `Lookalike character substitution (${item.brand})`,
          severity: 'critical',
          detail: 'Digits or letter pairs (such as "0" for "o" or "rn" for "m") mimic a known brand name.',
        });
        break;
      }
    }
  }

  const matchedPathTerms = PHISHING_PATH_KEYWORDS.filter((kw) => pathAndQuery.includes(kw));
  if (matchedPathTerms.length >= 2) {
    heuristicScore += 18;
    signals.push({
      title: 'Credential-harvesting URL keywords',
      severity: 'warning',
      detail: `Path or query contains sensitive action terms: ${matchedPathTerms.slice(0, 4).join(', ')}.`,
    });
  }

  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    heuristicScore += 15;
    signals.push({
      title: `Non-standard port (${parsed.port})`,
      severity: 'warning',
      detail: 'Public web services typically serve pages on standard ports 80 or 443.',
    });
  }

  return {
    normalizedUrl: parsed.href,
    hostname,
    protocol: parsed.protocol,
    tld,
    path: parsed.pathname,
    queryLength: parsed.search.length,
    subdomainDepth,
    heuristicScore: Math.min(100, heuristicScore),
    matchedBrand,
    signals,
  };
}

export async function analyzeDomainDns(rawDomain: string) {
  const domain = normalizeDomain(rawDomain);
  const safeCheck = await assertSafePublicHost(domain);

  const safeResolve = async <T>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await fn();
    } catch {
      return fallback;
    }
  };

  const [aRecords, aaaaRecords, mxRecords, nsRecords, txtRecords, dmarcRecords] = await Promise.all([
    safeResolve(() => dns.resolve4(domain), [] as string[]),
    safeResolve(() => dns.resolve6(domain), [] as string[]),
    safeResolve(() => dns.resolveMx(domain), [] as Array<{ exchange: string; priority: number }>),
    safeResolve(() => dns.resolveNs(domain), [] as string[]),
    safeResolve(() => dns.resolveTxt(domain), [] as string[][]),
    safeResolve(() => dns.resolveTxt(`_dmarc.${domain}`), [] as string[][]),
  ]);

  const flatTxt = txtRecords.map((chunks) => chunks.join(''));
  const flatDmarc = dmarcRecords.map((chunks) => chunks.join(''));
  const spfRecord = flatTxt.find((t) => t.toLowerCase().startsWith('v=spf1')) ?? null;
  const dmarcRecord = flatDmarc.find((t) => t.toLowerCase().startsWith('v=dmarc1')) ?? null;

  let dmarcPolicy = 'missing';
  if (dmarcRecord) {
    const match = dmarcRecord.match(/p=([a-z]+)/i);
    dmarcPolicy = match ? match[1].toLowerCase() : 'configured';
  }

  const signals: SignalFinding[] = [];
  let baseScore = 0;

  if (!safeCheck.safe && aRecords.length === 0 && aaaaRecords.length === 0) {
    baseScore += 25;
    signals.push({
      title: 'Unresolved or unreachable host',
      severity: 'warning',
      detail: safeCheck.reason ?? 'No active public A/AAAA records were returned for this domain.',
    });
  } else {
    signals.push({
      title: 'Active DNS resolution',
      severity: 'info',
      detail: `Resolved ${aRecords.length} IPv4 and ${aaaaRecords.length} IPv6 record(s).`,
    });
  }

  if (!spfRecord) {
    baseScore += 18;
    signals.push({
      title: 'Missing SPF email record',
      severity: 'warning',
      detail: 'Without an SPF policy, attackers can more easily forge emails claiming to originate from this domain.',
    });
  } else {
    const softOrHard = spfRecord.includes('-all') ? 'strict (-all)' : spfRecord.includes('~all') ? 'soft fail (~all)' : 'permissive';
    signals.push({
      title: `SPF policy detected (${softOrHard})`,
      severity: spfRecord.includes('+all') ? 'critical' : 'info',
      detail: spfRecord.slice(0, 180),
    });
    if (spfRecord.includes('+all')) baseScore += 30;
  }

  if (!dmarcRecord) {
    baseScore += 22;
    signals.push({
      title: 'Missing DMARC policy',
      severity: 'warning',
      detail: 'No _dmarc TXT record was found. Receivers lack instructions to quarantine or reject spoofed mail.',
    });
  } else {
    signals.push({
      title: `DMARC policy: ${dmarcPolicy}`,
      severity: dmarcPolicy === 'none' ? 'warning' : 'info',
      detail: dmarcRecord.slice(0, 180),
    });
    if (dmarcPolicy === 'none') baseScore += 10;
  }

  const tld = domain.split('.').pop() ?? '';
  if (SUSPICIOUS_TLDS.has(tld)) {
    baseScore += 20;
    signals.push({
      title: `Elevated-risk TLD (.${tld})`,
      severity: 'warning',
      detail: `The .${tld} registry is frequently associated with low-reputation or throwaway domains.`,
    });
  }

  return {
    domain,
    aRecords: aRecords.slice(0, 8),
    aaaaRecords: aaaaRecords.slice(0, 6),
    mxRecords: mxRecords.sort((a, b) => a.priority - b.priority).slice(0, 6),
    nsRecords: nsRecords.slice(0, 6),
    spfRecord,
    dmarcRecord,
    dmarcPolicy,
    heuristicScore: Math.min(100, baseScore),
    signals,
    resolvable: aRecords.length > 0 || aaaaRecords.length > 0 || mxRecords.length > 0,
  };
}

async function inspectTlsCertificate(hostname: string, port = 443): Promise<{
  available: boolean;
  valid: boolean;
  protocol: string | null;
  issuer: string | null;
  subject: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  error?: string;
}> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 6000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const protocol = socket.getProtocol();
          const authorized = socket.authorized;
          socket.end();
          if (!cert || !Object.keys(cert).length) {
            resolve({
              available: false,
              valid: false,
              protocol: protocol ?? null,
              issuer: null,
              subject: null,
              validFrom: null,
              validTo: null,
              daysRemaining: null,
              error: 'No TLS certificate presented.',
            });
            return;
          }
          const validToDate = cert.valid_to ? new Date(cert.valid_to) : null;
          const daysRemaining = validToDate
            ? Math.floor((validToDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24))
            : null;
          const pickCertField = (val: string | string[] | undefined): string | null =>
            Array.isArray(val) ? (val[0] ?? null) : (val ?? null);
          resolve({
            available: true,
            valid: Boolean(authorized) && (daysRemaining === null || daysRemaining >= 0),
            protocol: protocol ?? null,
            issuer:
              typeof cert.issuer === 'object'
                ? pickCertField(cert.issuer.O) ?? pickCertField(cert.issuer.CN)
                : null,
            subject:
              typeof cert.subject === 'object'
                ? pickCertField(cert.subject.CN) ?? hostname
                : hostname,
            validFrom: cert.valid_from ?? null,
            validTo: cert.valid_to ?? null,
            daysRemaining,
          });
        } catch (err) {
          socket.destroy();
          resolve({
            available: false,
            valid: false,
            protocol: null,
            issuer: null,
            subject: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            error: err instanceof Error ? err.message : 'TLS inspection error.',
          });
        }
      },
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({
        available: false,
        valid: false,
        protocol: null,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        error: 'TLS connection timed out.',
      });
    });

    socket.on('error', (err) => {
      socket.destroy();
      resolve({
        available: false,
        valid: false,
        protocol: null,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        error: err.message,
      });
    });
  });
}

export async function runWebsiteSecurityAudit(rawUrl: string) {
  const parsed = normalizeAndValidateUrl(rawUrl);
  const hostCheck = await assertSafePublicHost(parsed.hostname);
  if (!hostCheck.safe) {
    throw new Error(hostCheck.reason ?? 'Host could not be safely inspected.');
  }

  const startMs = Date.now();
  let statusCode: number | null = null;
  let finalUrl = parsed.href;
  let redirected = false;
  let responseError: string | null = null;
  const headerMap: Record<string, string> = {};

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7000);
    // Manual redirect mode prevents blind SSRF via 30x redirects to private hosts
    let currentUrl = parsed.href;
    let res: Response | null = null;
    for (let hop = 0; hop < 3; hop += 1) {
      res = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: { 'User-Agent': 'ShieldmarkSecurityScanner/1.0' },
      });
      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        if (!location) break;
        const nextParsed = normalizeAndValidateUrl(new URL(location, currentUrl).href);
        const nextCheck = await assertSafePublicHost(nextParsed.hostname);
        if (!nextCheck.safe) {
          responseError = `Blocked redirect to restricted address (${nextParsed.hostname}).`;
          break;
        }
        redirected = true;
        currentUrl = nextParsed.href;
        finalUrl = currentUrl;
      } else {
        break;
      }
    }
    clearTimeout(timer);

    if (res) {
      statusCode = res.status;
      res.headers.forEach((value, key) => {
        headerMap[key.toLowerCase()] = value;
      });
    }
  } catch (err) {
    responseError = err instanceof Error ? err.message : 'Unable to reach website.';
  }

  const latencyMs = Date.now() - startMs;
  const tlsTargetHost = new URL(finalUrl).hostname;
  const tlsInfo =
    new URL(finalUrl).protocol === 'https:'
      ? await inspectTlsCertificate(tlsTargetHost)
      : {
          available: false,
          valid: false,
          protocol: null,
          issuer: null,
          subject: null,
          validFrom: null,
          validTo: null,
          daysRemaining: null,
          error: 'Target uses plaintext HTTP rather than HTTPS.',
        };

  const securityChecks = [
    {
      name: 'Strict-Transport-Security (HSTS)',
      present: Boolean(headerMap['strict-transport-security']),
      value: headerMap['strict-transport-security'] ?? null,
      weight: 20,
      recommendation: 'Send Strict-Transport-Security with max-age=31536000; includeSubDomains.',
    },
    {
      name: 'Content-Security-Policy (CSP)',
      present: Boolean(headerMap['content-security-policy']),
      value: headerMap['content-security-policy']?.slice(0, 140) ?? null,
      weight: 22,
      recommendation: 'Define a restrictive Content-Security-Policy to mitigate XSS and data injection.',
    },
    {
      name: 'X-Frame-Options',
      present:
        Boolean(headerMap['x-frame-options']) ||
        Boolean(headerMap['content-security-policy']?.includes('frame-ancestors')),
      value: headerMap['x-frame-options'] ?? (headerMap['content-security-policy']?.includes('frame-ancestors') ? 'CSP frame-ancestors' : null),
      weight: 14,
      recommendation: 'Set X-Frame-Options: DENY or CSP frame-ancestors to prevent clickjacking.',
    },
    {
      name: 'X-Content-Type-Options',
      present: headerMap['x-content-type-options']?.toLowerCase() === 'nosniff',
      value: headerMap['x-content-type-options'] ?? null,
      weight: 12,
      recommendation: 'Add X-Content-Type-Options: nosniff to stop MIME-type sniffing attacks.',
    },
    {
      name: 'Referrer-Policy',
      present: Boolean(headerMap['referrer-policy']),
      value: headerMap['referrer-policy'] ?? null,
      weight: 10,
      recommendation: 'Configure Referrer-Policy: strict-origin-when-cross-origin.',
    },
    {
      name: 'Permissions-Policy',
      present: Boolean(headerMap['permissions-policy']),
      value: headerMap['permissions-policy']?.slice(0, 120) ?? null,
      weight: 8,
      recommendation: 'Restrict unused browser features (camera, microphone, geolocation) via Permissions-Policy.',
    },
    {
      name: 'Valid TLS Certificate',
      present: tlsInfo.valid,
      value: tlsInfo.valid
        ? `${tlsInfo.protocol ?? 'TLS'} · ${tlsInfo.issuer ?? 'Verified CA'}${tlsInfo.daysRemaining !== null ? ` (${tlsInfo.daysRemaining}d left)` : ''}`
        : tlsInfo.error ?? 'Missing or invalid certificate',
      weight: 14,
      recommendation: 'Serve the site over HTTPS with a valid, non-expired TLS 1.2/1.3 certificate.',
    },
  ];

  const earned = securityChecks.reduce((acc, c) => acc + (c.present ? c.weight : 0), 0);
  // Convert posture score (100 = strong) to risk score (0 = safest, 100 = highest risk)
  const riskScore = Math.max(0, Math.min(100, 100 - earned));
  const grade =
    earned >= 90 ? 'A' : earned >= 75 ? 'B' : earned >= 55 ? 'C' : earned >= 35 ? 'D' : 'F';
  const verdict: 'safe' | 'low' | 'suspicious' | 'malicious' =
    riskScore >= 75 ? 'malicious' : riskScore >= 45 ? 'suspicious' : riskScore >= 20 ? 'low' : 'safe';

  const signals: SignalFinding[] = securityChecks.map((check) => ({
    title: `${check.name}: ${check.present ? 'Pass' : 'Missing'}`,
    severity: check.present ? 'info' : check.weight >= 18 ? 'critical' : 'warning',
    detail: check.present && check.value ? check.value : check.recommendation,
  }));

  if (headerMap['server']) {
    signals.push({
      title: 'Server banner exposed',
      severity: 'info',
      detail: `Server header reports "${headerMap['server']}". Consider minimizing version disclosure.`,
    });
  }

  return {
    url: parsed.href,
    finalUrl,
    redirected,
    statusCode,
    latencyMs,
    responseError,
    postureScore: earned,
    riskScore,
    grade,
    verdict,
    tls: tlsInfo,
    headers: securityChecks,
    resolvedAddresses: hostCheck.addresses.slice(0, 6),
    signals,
    summary: responseError
      ? `Inspection completed with limited HTTP response (${responseError}). Posture grade ${grade} (${earned}/100).`
      : `Security audit graded ${parsed.hostname} as ${grade} (${earned}/100 posture score) with ${securityChecks.filter((c) => c.present).length} of ${securityChecks.length} checks passing.`,
    recommendations: securityChecks.filter((c) => !c.present).map((c) => c.recommendation),
  };
}

const HIGH_RISK_EXTENSIONS = new Set([
  'exe', 'scr', 'pif', 'bat', 'cmd', 'com', 'ps1', 'vbs', 'vbe', 'jse', 'wsf',
  'wsh', 'hta', 'msi', 'msp', 'reg', 'lnk', 'iso', 'img', 'vhd', 'dll', 'jar',
  'apk', 'sh', 'cpl',
]);

const MACRO_EXTENSIONS = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'xlsb', 'xll']);
const ARCHIVE_EXTENSIONS = new Set(['zip', 'rar', '7z', 'gz', 'tar', 'cab', 'ace']);
const SCRIPT_EXTENSIONS = new Set(['js', 'mjs', 'cjs', 'html', 'htm', 'svg', 'xml']);

function detectMagicType(buffer: Buffer): { label: string; isExecutable: boolean; isPdf: boolean; isZip: boolean } {
  if (buffer.length >= 2 && buffer[0] === 0x4d && buffer[1] === 0x5a) {
    return { label: 'Windows PE Executable (MZ)', isExecutable: true, isPdf: false, isZip: false };
  }
  if (buffer.length >= 4 && buffer[0] === 0x7f && buffer[1] === 0x45 && buffer[2] === 0x4c && buffer[3] === 0x46) {
    return { label: 'Linux ELF Executable', isExecutable: true, isPdf: false, isZip: false };
  }
  if (buffer.length >= 4 && buffer[0] === 0x25 && buffer[1] === 0x50 && buffer[2] === 0x44 && buffer[3] === 0x46) {
    return { label: 'PDF Document (%PDF)', isExecutable: false, isPdf: true, isZip: false };
  }
  if (buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && buffer[2] === 0x03 && buffer[3] === 0x04) {
    return { label: 'ZIP / OOXML Archive (PK)', isExecutable: false, isPdf: false, isZip: true };
  }
  if (buffer.length >= 4 && buffer[0] === 0xd0 && buffer[1] === 0xcf && buffer[2] === 0x11 && buffer[3] === 0xe0) {
    return { label: 'Legacy OLE2 Office Document', isExecutable: false, isPdf: false, isZip: false };
  }
  if (buffer.length >= 4 && buffer[0] === 0x52 && buffer[1] === 0x61 && buffer[2] === 0x72 && buffer[3] === 0x21) {
    return { label: 'RAR Archive', isExecutable: false, isPdf: false, isZip: true };
  }
  if (buffer.length >= 6 && buffer[0] === 0x37 && buffer[1] === 0x7a && buffer[2] === 0xbc && buffer[3] === 0xaf) {
    return { label: '7-Zip Archive', isExecutable: false, isPdf: false, isZip: true };
  }
  return { label: 'Text / Other binary stream', isExecutable: false, isPdf: false, isZip: false };
}

function calculateEntropy(buffer: Buffer): number {
  if (!buffer.length) return 0;
  const freq = new Uint32Array(256);
  const sampleSize = Math.min(buffer.length, 65536);
  for (let i = 0; i < sampleSize; i += 1) {
    freq[buffer[i]] += 1;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i += 1) {
    if (freq[i] === 0) continue;
    const p = freq[i] / sampleSize;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

export function analyzeAttachment(params: {
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  base64Sample?: string;
}) {
  const safeName = params.fileName.replace(/[\r\n]/g, '').trim().slice(0, 200);
  const parts = safeName.toLowerCase().split('.');
  const extension = parts.length > 1 ? parts[parts.length - 1] : '';
  const hasDoubleExtension =
    parts.length >= 3 &&
    ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'jpeg', 'png', 'txt', 'invoice'].includes(parts[parts.length - 2]) &&
    (HIGH_RISK_EXTENSIONS.has(extension) || SCRIPT_EXTENSIONS.has(extension) || MACRO_EXTENSIONS.has(extension));

  let buffer: Buffer = Buffer.alloc(0);
  if (params.base64Sample) {
    try {
      buffer = Buffer.from(params.base64Sample, 'base64');
    } catch {
      buffer = Buffer.alloc(0);
    }
  }

  const sha256 = buffer.length > 0 ? crypto.createHash('sha256').update(buffer).digest('hex') : null;
  const md5 = buffer.length > 0 ? crypto.createHash('md5').update(buffer).digest('hex') : null;
  const magic = buffer.length > 0 ? detectMagicType(buffer) : null;
  const entropy = buffer.length > 0 ? calculateEntropy(buffer) : null;

  const signals: SignalFinding[] = [];
  let riskScore = 0;

  if (HIGH_RISK_EXTENSIONS.has(extension)) {
    riskScore += 65;
    signals.push({
      title: `Executable or active installer extension (.${extension})`,
      severity: 'critical',
      detail: 'Email attachments of this type can execute arbitrary code directly on a user workstation.',
    });
  } else if (MACRO_EXTENSIONS.has(extension)) {
    riskScore += 48;
    signals.push({
      title: `Macro-enabled Office document (.${extension})`,
      severity: 'critical',
      detail: 'Macro-enabled documents are a primary delivery vector for malware loaders and credential stealers.',
    });
  } else if (SCRIPT_EXTENSIONS.has(extension)) {
    riskScore += 32;
    signals.push({
      title: `Active web or script file (.${extension})`,
      severity: 'warning',
      detail: 'HTML, SVG, and JavaScript attachments are frequently used for offline phishing login portals.',
    });
  } else if (ARCHIVE_EXTENSIONS.has(extension)) {
    riskScore += 24;
    signals.push({
      title: `Compressed archive container (.${extension})`,
      severity: 'warning',
      detail: 'Archives are often used to conceal executable payloads or bypass email gateway scanners.',
    });
  } else {
    signals.push({
      title: `Standard file extension (.${extension || 'none'})`,
      severity: 'info',
      detail: 'No inherently executable extension detected from the filename.',
    });
  }

  if (hasDoubleExtension) {
    riskScore += 38;
    signals.push({
      title: 'Double-extension masquerading detected',
      severity: 'critical',
      detail: `Filename "${safeName}" disguises a risky ".${extension}" file behind a harmless document extension.`,
    });
  }

  if (magic?.isExecutable && !HIGH_RISK_EXTENSIONS.has(extension)) {
    riskScore += 55;
    signals.push({
      title: 'File signature mismatch (disguised executable)',
      severity: 'critical',
      detail: `Magic bytes identify this file as "${magic.label}", contradicting the ".${extension}" filename.`,
    });
  }

  if (magic?.isZip && (extension === 'pdf' || extension === 'txt' || extension === 'jpg')) {
    riskScore += 35;
    signals.push({
      title: 'Hidden archive signature mismatch',
      severity: 'critical',
      detail: `Magic bytes indicate "${magic.label}", which does not match a standard ".${extension}" file.`,
    });
  }

  if (buffer.length > 0) {
    const sampleText = buffer.subarray(0, 32768).toString('latin1');
    const foundSuspicious: string[] = [];
    if (/\/JavaScript|\/JS\b|\/OpenAction|\/Launch/i.test(sampleText) && magic?.isPdf) {
      foundSuspicious.push('embedded PDF scripting (/JavaScript or /OpenAction)');
    }
    if (/powershell|cmd\.exe|wscript|mshta|CreateObject\(/i.test(sampleText)) {
      foundSuspicious.push('script execution commands');
    }
    if (/vbaProject\.bin|AutoOpen|Workbook_Open/i.test(sampleText)) {
      foundSuspicious.push('Office auto-run macro signatures');
    }
    if (/document\.forms|type=["']password["']|atob\(/i.test(sampleText) && SCRIPT_EXTENSIONS.has(extension)) {
      foundSuspicious.push('HTML credential form or obfuscated JavaScript');
    }
    if (foundSuspicious.length > 0) {
      riskScore += 35;
      signals.push({
        title: 'Suspicious embedded content markers',
        severity: 'critical',
        detail: `Detected ${foundSuspicious.join('; ')}.`,
      });
    }
  }

  if (entropy !== null && entropy >= 7.6 && !ARCHIVE_EXTENSIONS.has(extension)) {
    riskScore += 18;
    signals.push({
      title: `High byte entropy (${entropy} bits/byte)`,
      severity: 'warning',
      detail: 'Elevated randomness can indicate encrypted, packed, or obfuscated payloads.',
    });
  }

  if (/invoice|payment|remittance|wire|urgent|overdue|receipt|payroll/i.test(safeName)) {
    riskScore += 10;
    signals.push({
      title: 'Financial lure filename pattern',
      severity: 'info',
      detail: 'Invoice and payment-themed names are commonly chosen to pressure recipients into opening attachments.',
    });
  }

  const finalScore = Math.max(0, Math.min(100, riskScore));
  const verdict: 'safe' | 'low' | 'suspicious' | 'malicious' =
    finalScore >= 70 ? 'malicious' : finalScore >= 40 ? 'suspicious' : finalScore >= 18 ? 'low' : 'safe';

  const recommendations: string[] = [];
  if (finalScore >= 40) {
    recommendations.push('Do not open or extract this attachment on an unprotected workstation.');
    recommendations.push('Verify directly with the sender through an independent phone number or chat channel.');
    recommendations.push('Quarantine the email and report the sender address to your security team.');
  } else {
    recommendations.push('Confirm the sender address matches the expected organization before opening.');
    recommendations.push('Avoid enabling macros or external content prompts inside documents.');
  }

  return {
    fileName: safeName,
    extension: extension || 'none',
    mimeType: params.mimeType || 'application/octet-stream',
    sizeBytes: params.sizeBytes,
    magicType: magic?.label ?? 'Metadata-only inspection',
    entropy,
    sha256,
    md5,
    hasDoubleExtension,
    riskScore: finalScore,
    verdict,
    signals,
    recommendations,
    summary:
      finalScore >= 70
        ? `High-risk attachment indicators detected in "${safeName}". Quarantine immediately and do not execute.`
        : finalScore >= 40
          ? `"${safeName}" exhibits elevated risk patterns that warrant manual verification before opening.`
          : `Static inspection of "${safeName}" found no high-confidence malware indicators, though sender verification is still advised.`,
  };
}
