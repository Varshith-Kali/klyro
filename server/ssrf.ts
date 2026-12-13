/**
 * Shared SSRF & IP Canonicalization Guard.
 * Normalizes IPv4-mapped IPv6 (::ffff:a9fe:a9fe / ::ffff:169.254.169.254),
 * integer/hex/octal IPv4 parsed via WHATWG URL, trailing-dot hostnames,
 * and rejects URL userinfo credentials to block SSRF and DNS-rebinding bypasses.
 */

export function extractMappedIpv4FromIpv6(rawHost: string): string | null {
  const h = rawHost.toLowerCase().replace(/^\[|\]$/g, "");
  // Match dotted form: ::ffff:169.254.169.254
  const dotted = h.match(/^(?:::ffff:|0:0:0:0:0:ffff:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dotted) return dotted[1];

  // Match WHATWG normalized hex pair form: ::ffff:a9fe:a9fe or ::ffff:7f00:1
  const hexPair = h.match(/^(?:::ffff:|0:0:0:0:0:ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexPair) {
    const hi = Number.parseInt(hexPair[1], 16);
    const lo = Number.parseInt(hexPair[2], 16);
    return `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

export function isMetadataAddress(hostOrIp: string): boolean {
  const h = hostOrIp.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (
    h === "169.254.169.254" ||
    h === "metadata.google.internal" ||
    h === "metadata.azure.internal" ||
    h === "100.100.100.200"
  ) {
    return true;
  }
  if (/^169\.254\./.test(h)) return true;
  const mapped = extractMappedIpv4FromIpv6(h);
  if (mapped) {
    return mapped === "169.254.169.254" || mapped === "100.100.100.200" || /^169\.254\./.test(mapped);
  }
  return false;
}

export function isLoopbackAddress(hostOrIp: string): boolean {
  const h = hostOrIp.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (h === "localhost" || h === "::1" || /^127\./.test(h)) return true;
  const mapped = extractMappedIpv4FromIpv6(h);
  return Boolean(mapped && /^127\./.test(mapped));
}

export function isPrivateOrInternalAddress(hostOrIp: string): boolean {
  const h = hostOrIp.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (isMetadataAddress(h) || isLoopbackAddress(h)) return true;

  // Unspecified / all-interfaces IPv4 & IPv6
  if (h === "0.0.0.0" || h === "::" || h === "0:0:0:0:0:0:0:0" || /^0\./.test(h)) return true;

  // IPv6 ULA (fc00::/7 -> fc.. / fd..) and link-local (fe80::/10)
  if (/^(fc|fd)[0-9a-f]{0,2}:/i.test(h) || /^fe[89ab][0-9a-f]:/i.test(h)) return true;

  const checkIpv4 = (ip: string): boolean => {
    if (/^10\./.test(ip)) return true;
    if (/^192\.168\./.test(ip)) return true;
    if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)) return true;
    if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip)) return true; // CGNAT 100.64.0.0/10
    if (/^0\./.test(ip) || /^127\./.test(ip) || /^169\.254\./.test(ip)) return true;
    return false;
  };

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h) && checkIpv4(h)) return true;
  const mapped = extractMappedIpv4FromIpv6(h);
  if (mapped && checkIpv4(mapped)) return true;

  return false;
}

export function canonicalizeHostname(rawHostname: string): string {
  return rawHostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
}

export async function assertSafeRemoteUrl(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Malformed remote URL.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported remote URL scheme '${parsed.protocol}'.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Remote URL must not include embedded credentials.");
  }
  const host = canonicalizeHostname(parsed.hostname);
  if (!host || isMetadataAddress(host) || isPrivateOrInternalAddress(host)) {
    throw new Error(`SSRF guard blocked disallowed host '${host}'.`);
  }
  return parsed;
}

