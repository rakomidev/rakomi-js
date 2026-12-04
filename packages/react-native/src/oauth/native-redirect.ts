/**
 * Native redirect URI guard and callback match, the same rules as the Swift and Flutter SDKs.
 *
 * A native app never receives a plain `http` redirect, so the loopback `http` form the server can
 * register (RFC 8252 §7.3) is refused here. A claimed `https` redirect (RFC 8252 §7.2) must name a
 * domain the app can associate as a Universal Link or an App Link: a dotted DNS name on the default
 * port, without user information. Anything else is a private-use scheme, whose shape the server
 * rules decide (`redirectUriShapeError`).
 */

const BANNED_SCHEMES: ReadonlySet<string> = new Set(['javascript', 'data', 'file', 'vbscript', 'about']);

function isDnsLabel(label: string): boolean {
  if (label.length === 0 || label.length > 63) return false;
  if (label.startsWith('-') || label.endsWith('-')) return false;
  for (const ch of label) {
    const lower = ch >= 'a' && ch <= 'z';
    const digit = ch >= '0' && ch <= '9';
    if (!lower && !digit && ch !== '-') return false;
  }
  return true;
}

function isAllDigits(label: string): boolean {
  for (const ch of label) if (ch < '0' || ch > '9') return false;
  return true;
}

/**
 * True iff `host` is a DNS name of at least two labels (one trailing root dot dropped) of ASCII
 * letters, digits and inner hyphens, whose last label is not all digits (an IPv4 literal) and that is
 * not `localhost` or below it. An IPv6 literal, a single label and an empty host are refused.
 */
export function isClaimableDnsName(host: string): boolean {
  let name = host.toLowerCase();
  if (name.endsWith('.')) name = name.slice(0, -1);
  const labels = name.split('.');
  if (labels.length < 2 || !labels.every(isDnsLabel)) return false;
  const last = labels[labels.length - 1] ?? '';
  if (isAllDigits(last)) return false;
  return last !== 'localhost';
}

/**
 * The raw authority of an `https://` string, before any parser normalises it: WHATWG `URL` drops an
 * explicit default port (`:443`), reads a backslash as a path separator, skips extra slashes
 * (`https:///host`) and converts an internationalised host to its `xn--` form. `null` when the
 * string does not start with `https://`.
 */
function rawAuthority(uri: string): string | null {
  if (uri.slice(0, 'https://'.length).toLowerCase() !== 'https://') return null;
  const rest = uri.slice('https://'.length);
  let end = rest.length;
  for (const sep of ['/', '?', '#', '\\']) {
    const i = rest.indexOf(sep);
    if (i >= 0 && i < end) end = i;
  }
  return rest.slice(0, end);
}

/** Why `uri` is refused as a native redirect URI, or `undefined` when the native rules accept it. */
export function nativeRedirectUriError(uri: string): string | undefined {
  if (uri !== uri.trim()) return 'A redirectUri carries no leading or trailing whitespace';
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return 'Not a valid URI';
  }
  const scheme = parsed.protocol.slice(0, -1).toLowerCase();
  if (BANNED_SCHEMES.has(scheme)) return `Banned scheme: ${scheme}`;
  if (scheme === 'http') {
    return 'A native redirectUri is a claimed https URI or a private-use scheme; a native app never receives http';
  }
  if (scheme !== 'https') return undefined;
  if (uri.includes('\\')) return 'A claimed https redirectUri carries no backslash';
  const authority = rawAuthority(uri);
  if (authority === null || authority === '') return 'A claimed https redirectUri is written https://<host>/…';
  if (parsed.username !== '' || parsed.password !== '' || authority.includes('@')) {
    return 'A claimed https redirectUri carries no user information';
  }
  if (parsed.port !== '' || authority.includes(':')) {
    return 'A claimed https redirectUri carries no port: App Links and Universal Links are associated with a domain on the default port';
  }
  if (!isClaimableDnsName(authority)) {
    return 'A claimed https redirectUri needs a domain the app owns: a dotted DNS name, not a loopback host, an IP literal or a single label';
  }
  return undefined;
}

interface UriParts {
  scheme: string;
  authority: string;
  path: string;
}

function uriParts(uri: string): UriParts | null {
  const colon = uri.indexOf(':');
  if (colon <= 0) return null;
  const scheme = uri.slice(0, colon);
  const first = scheme.charCodeAt(0);
  const isAlpha = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  if (!isAlpha(first)) return null;
  for (let i = 1; i < scheme.length; i++) {
    const c = scheme.charCodeAt(i);
    const ok = isAlpha(c) || (c >= 48 && c <= 57) || c === 43 || c === 45 || c === 46;
    if (!ok) return null;
  }
  let rest = uri.slice(colon + 1);
  let end = rest.length;
  for (const sep of ['?', '#']) {
    const i = rest.indexOf(sep);
    if (i >= 0 && i < end) end = i;
  }
  rest = rest.slice(0, end);
  let authority = '';
  if (rest.startsWith('//')) {
    const slash = rest.indexOf('/', 2);
    authority = slash < 0 ? rest.slice(2) : rest.slice(2, slash);
    rest = slash < 0 ? '' : rest.slice(slash);
  }
  return { scheme: scheme.toLowerCase(), authority, path: rest };
}

/**
 * True iff `callback` has the scheme, authority (host and port, no user information) and path of
 * `redirectUri`; scheme and host compared lower-case. The query and fragment are the response and
 * are not compared. The system browser matches a private-use callback on its scheme alone, so a
 * redirect to another host or path of the same scheme is not this flow's answer.
 */
export function redirectMatches(callback: string, redirectUri: string): boolean {
  const got = uriParts(callback);
  const want = uriParts(redirectUri);
  if (!got || !want) return false;
  if (got.authority.includes('@') || got.authority.includes('\\')) return false;
  return (
    got.scheme === want.scheme &&
    got.authority.toLowerCase() === want.authority.toLowerCase() &&
    got.path === want.path
  );
}
