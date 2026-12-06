// Strict SSRF protection for the read-only /api/inspect conformance proxy.
// Allows only public http/https endpoints (plus an explicitly configured ALLOW_SELF_ORIGIN),
// rejecting loopback, RFC1918 private networks, link-local / cloud metadata IPs, ULA IPv6,
// IPv4-mapped IPv6 bypasses, embedded credentials, and unsafe redirect hops.

import { lookup } from "node:dns/promises";
import net from "node:net";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata.google.internal",
  "metadata",
]);

/**
 * Parse a dotted-quad IPv4 address into four 0..255 octets, or null if not strict dotted-quad.
 *
 * :param ip: Candidate IPv4 string.
 * :return: Array of four integers, or null.
 */
export function parseIpv4(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const octets = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      return null;
    }
    octets.push(n);
  }
  return octets;
}

/**
 * Return true if an IPv4 address belongs to a private, loopback, link-local,
 * CGNAT, multicast, broadcast, or reserved range.
 *
 * :param ip: IPv4 address string.
 * :return: True if the address must be blocked.
 */
export function isBlockedIpv4(ip) {
  const octets = parseIpv4(ip);
  if (!octets) {
    return true;
  }
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return false;
}

/**
 * Expand an IPv6 literal into eight 16-bit unsigned integers, handling :: and dotted-quad suffixes.
 *
 * :param raw: IPv6 string (without enclosing brackets).
 * :return: Array of eight 16-bit integers, or null if invalid.
 */
function expandIpv6(raw) {
  let addr = raw.toLowerCase();
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx !== -1) {
    addr = addr.slice(0, zoneIdx);
  }
  // Convert trailing dotted-quad IPv4 (e.g., ::ffff:127.0.0.1) to two hex groups.
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4(addr.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    addr = `${addr.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 1) return null;
  const parts = halves.length === 2
    ? [...left, ...Array(missing).fill("0"), ...right]
    : left;
  if (parts.length !== 8) return null;
  const groups = [];
  for (const part of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    groups.push(parseInt(part, 16));
  }
  return groups;
}

/**
 * Return true if an IPv6 address belongs to loopback, unspecified, ULA, link-local,
 * multicast, documentation, or an IPv4-mapped/NAT64 blocked address.
 *
 * :param ip: IPv6 address string.
 * :return: True if the address must be blocked.
 */
export function isBlockedIpv6(ip) {
  const g = expandIpv6(ip);
  if (!g) return true;
  const isZeroPrefix = (count) => g.slice(0, count).every((x) => x === 0);
  // :: (unspecified) and ::1 (loopback)
  if (isZeroPrefix(7) && (g[7] === 0 || g[7] === 1)) return true;
  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (isZeroPrefix(5) && g[5] === 0xffff) {
    const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
    return isBlockedIpv4(v4);
  }
  // 64:ff9b::/96 (NAT64 well-known prefix)
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
    const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
    return isBlockedIpv4(v4);
  }
  // fc00::/7 (Unique Local Addresses: fc00..fdff)
  if ((g[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (Link-local)
  if ((g[0] & 0xffc0) === 0xfe80) return true;
  // fec0::/10 (Deprecated site-local)
  if ((g[0] & 0xffc0) === 0xfec0) return true;
  // ff00::/8 (Multicast)
  if ((g[0] & 0xff00) === 0xff00) return true;
  // 2001:db8::/32 (Documentation)
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true;
  return false;
}

/**
 * Return true if an IP literal (IPv4 or IPv6) must be blocked.
 *
 * :param address: IP address string.
 * :return: True if blocked.
 */
export function isBlockedIp(address) {
  const clean = String(address || "").trim().replace(/^\[|\]$/g, "");
  const kind = net.isIP(clean);
  if (kind === 4) {
    return isBlockedIpv4(clean);
  }
  if (kind === 6) {
    return isBlockedIpv6(clean);
  }
  return true;
}

/**
 * Validate a target URL against strict SSRF policy, including DNS resolution.
 *
 * :param rawUrl: Candidate URL string.
 * :param options: Optional { allowSelfOrigin, resolveDns } overrides.
 * :return: { ok: true, url, selfOrigin } or { ok: false, reason }.
 */
export async function validateInspectTarget(rawUrl, options = {}) {
  const allowSelfOrigin = options.allowSelfOrigin || "";
  const resolveDns = options.resolveDns || ((host) => lookup(host, { all: true, verbatim: true }));

  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { ok: false, reason: "Missing target URL." };
  }
  if (rawUrl.length > 2048) {
    return { ok: false, reason: "Target URL exceeds maximum length." };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, reason: "Invalid URL format." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, reason: `Unsupported protocol "${parsed.protocol}". Only http: and https: are permitted.` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "URLs with embedded credentials are not permitted." };
  }
  if (allowSelfOrigin && parsed.origin === allowSelfOrigin) {
    return { ok: true, url: parsed, selfOrigin: true };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) {
    return { ok: false, reason: "URL has no hostname." };
  }
  if (
    BLOCKED_HOSTNAMES.has(host)
    || host.endsWith(".localhost")
    || host.endsWith(".local")
    || host.endsWith(".internal")
    || host.endsWith(".home.arpa")
  ) {
    return { ok: false, reason: `Blocked local/internal hostname "${host}".` };
  }

  // Reject alternative numeric IP notations (e.g. 0x7f000001, 2130706433, 0177.0.0.1).
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    return { ok: false, reason: `Blocked numeric host representation "${host}".` };
  }

  const ipKind = net.isIP(host);
  if (ipKind !== 0) {
    if (isBlockedIp(host)) {
      return { ok: false, reason: `Blocked non-public IP address "${host}".` };
    }
    return { ok: true, url: parsed, selfOrigin: false };
  }

  // Resolve DNS and inspect every returned record to prevent private network / rebinding targets.
  let records;
  try {
    records = await resolveDns(host);
  } catch (error) {
    return { ok: false, reason: `DNS resolution failed for "${host}": ${error.code || error.message}` };
  }
  if (!Array.isArray(records) || records.length === 0) {
    return { ok: false, reason: `DNS returned no records for "${host}".` };
  }
  for (const record of records) {
    const address = typeof record === "string" ? record : record.address;
    if (isBlockedIp(address)) {
      return { ok: false, reason: `Hostname "${host}" resolved to blocked non-public IP "${address}".` };
    }
  }

  return { ok: true, url: parsed, selfOrigin: false };
}
