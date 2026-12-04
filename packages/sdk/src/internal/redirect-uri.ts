
const LOOPBACK_REDIRECT_HOSTS: readonly string[] = ['127.0.0.1', '[::1]', 'localhost'];

const PRIVATE_USE_SCHEME_PATTERN = /^[a-z][a-z0-9+.-]*$/;

export const PRIVATE_USE_SCHEME_DENYLIST: ReadonlySet<string> = new Set([
  'javascript', 'data', 'file', 'blob', 'about', 'vbscript', 'intent', 'filesystem',
  'chrome', 'ms-appx', 'ms-appx-web',
]);

export const PLATFORM_SCHEME_NAMESPACES: readonly string[] = [
  'apple', 'com.apple',
  'microsoft', 'com.microsoft', 'windows', 'com.windows',
  'google', 'com.google', 'android', 'com.android', 'chrome', 'org.chromium',
  'mozilla', 'org.mozilla',
];
export const PLATFORM_SCHEME_LABEL_PREFIXES: readonly string[] = ['ms-', 'x-apple', 'android-'];

/** True iff `scheme` (compared lower-case, RFC 3986 §3.1) sits in a platform vendor's namespace. */
function isPlatformReservedScheme(scheme: string): boolean {
  const lower = scheme.toLowerCase();
  if (PLATFORM_SCHEME_NAMESPACES.some((ns) => lower === ns || lower.startsWith(`${ns}.`))) return true;
  const firstLabel = lower.split('.')[0] ?? '';
  return PLATFORM_SCHEME_LABEL_PREFIXES.some((prefix) => firstLabel.startsWith(prefix));
}

function privateUseSchemeError(parsed: URL): string | undefined {
  const scheme = parsed.protocol.slice(0, -1);
  if (!PRIVATE_USE_SCHEME_PATTERN.test(scheme)) return 'Redirect URI scheme is not a valid URI scheme';
  if (!scheme.includes('.')) {
    return (
      'A private-use redirect URI scheme must be a reverse-DNS name (RFC 8252 §7.1), e.g. ' +
      '"com.example.app" — a bare scheme like "myapp" is not namespaced and can be squatted by ' +
      'another app on the same device'
    );
  }
  if (PRIVATE_USE_SCHEME_DENYLIST.has(scheme)) return 'This scheme is not allowed as a redirect URI';
  if (isPlatformReservedScheme(scheme)) {
    return (
      'This scheme belongs to an operating-system or browser vendor; a private-use redirect URI scheme must be ' +
      'a reverse-DNS name under a domain the app controls (RFC 8252 §7.1)'
    );
  }
  if (!parsed.hostname && (parsed.pathname === '' || parsed.pathname === '/')) {
    return 'Redirect URI must carry a host or a path beyond "/"';
  }
  return undefined;
}

/** The reason `uri` is refused as a redirect URI, or `undefined` when its shape is registrable. */
export function redirectUriShapeError(uri: string): string | undefined {
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return 'Invalid URL format';
  }
  if (parsed.hash) return 'Fragments (#) are not allowed in redirect URIs';
  if (uri.includes('*')) return 'Wildcards are not allowed in redirect URIs';
  if (parsed.protocol === 'http:' && LOOPBACK_REDIRECT_HOSTS.includes(parsed.hostname)) return undefined;
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return privateUseSchemeError(parsed);
  if (parsed.protocol !== 'https:') return 'Redirect URIs must use HTTPS (except localhost for development)';
  return undefined;
}
