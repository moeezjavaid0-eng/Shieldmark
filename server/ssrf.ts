import dns from 'dns/promises';
import net from 'net';

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

function isPrivateIPv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && parts[2] === 2) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIPv6(ip: string): boolean {
  const normalized = ip.toLowerCase();
  if (normalized === '::' || normalized === '::1') return true;
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true;
  if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
    return true;
  }
  if (normalized.startsWith('ff')) return true;
  if (normalized.startsWith('::ffff:')) {
    const v4 = normalized.slice('::ffff:'.length);
    if (net.isIPv4(v4)) {
      return isPrivateIPv4(v4);
    }
    return true;
  }
  return false;
}

export function isBlockedIp(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) return isPrivateIPv4(ip);
  if (version === 6) return isPrivateIPv6(ip);
  return true;
}

export function normalizeAndValidateUrl(rawInput: string): URL {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 2048) {
    throw new Error('Please enter a valid web URL (maximum 2,048 characters).');
  }
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error('Invalid URL format. Example: https://example.com');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only HTTP and HTTPS URLs are supported.');
  }
  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || hostname.length > 253) {
    throw new Error('Invalid hostname.');
  }
  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost')
  ) {
    throw new Error('Internal or loopback addresses cannot be inspected.');
  }
  if (net.isIP(hostname) && isBlockedIp(hostname)) {
    throw new Error('Private or reserved IP addresses cannot be inspected.');
  }
  return parsed;
}

export function normalizeDomain(rawInput: string): string {
  const trimmed = rawInput.trim().toLowerCase();
  if (!trimmed) {
    throw new Error('Please enter a domain name.');
  }
  let candidate = trimmed;
  if (/^https?:\/\//i.test(candidate) || candidate.includes('/')) {
    const parsed = normalizeAndValidateUrl(candidate);
    candidate = parsed.hostname.toLowerCase();
  }
  candidate = candidate.replace(/\.+$/, '');
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(candidate) && !candidate.startsWith('xn--')) {
    throw new Error('Please enter a valid domain name (for example, example.com).');
  }
  if (
    BLOCKED_HOSTNAMES.has(candidate) ||
    candidate.endsWith('.local') ||
    candidate.endsWith('.internal')
  ) {
    throw new Error('Internal hostnames cannot be inspected.');
  }
  return candidate;
}

export async function assertSafePublicHost(hostname: string): Promise<{ addresses: string[]; safe: boolean; reason?: string }> {
  const lower = hostname.toLowerCase();
  if (BLOCKED_HOSTNAMES.has(lower) || lower.endsWith('.local') || lower.endsWith('.internal')) {
    return { addresses: [], safe: false, reason: 'Blocked internal hostname' };
  }
  if (net.isIP(lower)) {
    if (isBlockedIp(lower)) {
      return { addresses: [], safe: false, reason: 'Blocked private or reserved IP address' };
    }
    return { addresses: [lower], safe: true };
  }
  try {
    const results = await dns.lookup(lower, { all: true, verbatim: true });
    if (!results.length) {
      return { addresses: [], safe: false, reason: 'Domain did not resolve to any public address' };
    }
    for (const entry of results) {
      if (isBlockedIp(entry.address)) {
        return { addresses: [], safe: false, reason: 'Resolved to a private or reserved network address' };
      }
    }
    return { addresses: results.map((r) => r.address), safe: true };
  } catch {
    return { addresses: [], safe: false, reason: 'DNS resolution failed or domain does not exist' };
  }
}
