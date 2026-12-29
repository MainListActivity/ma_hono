// URI validation for untrusted MCP registration. Do not resolve or fetch these
// addresses. Preserve the original spelling for exact redirect comparisons.
// regex: is an internal legacy redirect matcher marker, never a public scheme.
const forbiddenSchemes = new Set([
  "javascript", "data", "file", "blob", "vbscript", "regex",
  // Browser-internal or privileged schemes are not app-private OAuth callbacks.
  "about", "filesystem", "view-source", "chrome", "chrome-extension", "resource",
  "moz-extension", "edge", "opera", "devtools",
  // Standard non-OAuth handlers are not private-use app schemes either.
  "mailto", "tel", "sms", "ftp", "ftps", "ssh", "sftp", "ws", "wss",
  "sip", "sips", "urn", "news", "nntp", "gopher", "magnet"
]);
const loopbackHosts = new Set(["127.0.0.1", "localhost", "[::1]"]);

interface ParsedRedirect {
  scheme: string;
  authority: string | undefined;
  pathAndQuery: string;
  loopbackHost: string | null;
}

function parseRedirect(value: string): ParsedRedirect | null {
  // RFC 3986 URI syntax: no raw spaces, controls, non-ASCII, backslashes,
  // fragments (including an empty #), or malformed percent escapes.
  if (/[\u0000-\u0020\u007f]/u.test(value) || !/^[A-Za-z][A-Za-z0-9+.-]*:[A-Za-z0-9._~!$&'()*+,;=:@/?\[\]%-]+$/u.test(value) ||
      /%(?![0-9a-fA-F]{2})|%(?:0[0-9a-f]|1[0-9a-f]|7f)/iu.test(value)) {
    return null;
  }
  const separator = value.indexOf(":");
  const scheme = value.slice(0, separator).toLowerCase();
  if (forbiddenSchemes.has(scheme)) return null;
  const rest = value.slice(separator + 1);
  const parts = /^(?:\/\/([^/?]*))?(.*)$/u.exec(rest);
  if (parts === null) return null;
  const [, authority, pathAndQuery] = parts;
  // Even an empty userinfo delimiter is forbidden. Brackets are URI authority
  // syntax only, not literal path/query characters.
  if (authority?.includes("@") || /[\[\]]/u.test(pathAndQuery)) return null;

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.username || url.password || url.protocol !== `${scheme}:`) return null;

  if (scheme === "https") {
    if (!authority || !url.hostname) return null;
    return { scheme, authority, pathAndQuery, loopbackHost: null };
  }
  if (scheme === "http") {
    // Only literal, well-known loopback names are allowed. Do not use
    // normalized WHATWG hosts (e.g. 127.1, 0x7f000001) for the allowlist.
    const hostMatch = /^(\[::1\]|127\.0\.0\.1|localhost)(?::[0-9]+)?$/iu.exec(authority ?? "");
    if (hostMatch === null) return null;
    const loopbackHost = hostMatch[1].toLowerCase();
    if (!loopbackHosts.has(loopbackHost) || url.hostname !== loopbackHost) return null;
    return { scheme, authority, pathAndQuery, loopbackHost };
  }
  // Native private-use URI schemes may be opaque or hierarchical, including
  // a single-slash path (com.vendor.app:/oauth/callback) and short schemes.
  return { scheme, authority, pathAndQuery, loopbackHost: null };
}

export const isMcpRedirectUri = (value: string): boolean => parseRedirect(value) !== null;

export const isNativeMcpRedirectUri = (value: string): boolean => {
  const parsed = parseRedirect(value);
  return parsed !== null && parsed.scheme !== "https";
};

export function matchesMcpRegisteredRedirect(
  registered: string[],
  actual: string,
  applicationType: string
): boolean {
  const request = parseRedirect(actual);
  if (request === null || (applicationType !== "native" && request.scheme !== "https")) {
    return false;
  }
  return registered.some((entry) => {
    const stored = parseRedirect(entry);
    if (stored === null) return false;
    if (entry === actual) return true;

    // RFC 8252 permits an ephemeral port only for native loopback HTTP.
    // Apart from port, keep the original host, scheme, path and query spelling
    // exact; URL normalization would incorrectly alias dot segments, encoding,
    // or an omitted path to another redirect.
    if (applicationType !== "native" || stored.loopbackHost === null ||
        request.loopbackHost !== stored.loopbackHost) return false;
    const stripPort = (authority: string) => authority.replace(/:[0-9]+$/u, "");
    return entry.slice(0, entry.indexOf(":")) === actual.slice(0, actual.indexOf(":")) &&
      stripPort(stored.authority!) === stripPort(request.authority!) &&
      stored.pathAndQuery === request.pathAndQuery;
  });
}
