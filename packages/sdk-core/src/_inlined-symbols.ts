
export const RAKOMI_PLATFORM_ISSUER = 'https://api.rakomi.com';

export const RATE_LIMIT_ERRORS = {
  /** A per-IP, per-user or per-resource request budget is spent. Honour `Retry-After`. */
  TOO_MANY_REQUESTS: 'ratelimit/too_many_requests',
  /**
   * A sign-in code was requested for the same address or phone number moments ago and the resend
   * cooldown has not run out: no new code is sent. Any code already sent stays valid; honour
   * `Retry-After` before asking for a new one. Answered alike whether or not an account has the
   * address.
   */
  RESEND_COOLDOWN: 'ratelimit/resend_cooldown',
  /** The calling agent's own request budget is spent. Honour `Retry-After`. */
  AGENT_EXCEEDED: 'ratelimit/agent_exceeded',
  /** Too many phone-verification codes requested for this number or account. */
  PHONE_VERIFY: 'ratelimit/phone_verify',
  /** Too many test SMS messages sent from the dashboard. */
  SMS_CANARY_LIMIT: 'ratelimit/sms_canary_limit',
  /** The tenant's monthly SMS quota is used up. */
  SMS_QUOTA_EXHAUSTED: 'ratelimit/sms_quota_exhausted',
  /** The platform-wide daily one-time-code budget is used up. */
  SYSTEM_DAILY_LIMIT: 'ratelimit/system_daily_limit',
  /** The tenant's daily one-time-code budget is used up. */
  TENANT_DAILY_LIMIT: 'ratelimit/tenant_daily_limit',
} as const;

export const GA_LOCALES = [
  'en',
  'pl',
  'bg',
  'cs',
  'da',
  'de',
  'el',
  'es',
  'et',
  'fi',
  'fr',
  'ga',
  'hr',
  'hu',
  'it',
  'lt',
  'lv',
  'mt',
  'nl',
  'pt',
  'ro',
  'sk',
  'sl',
  'sv',
] as const;

export type GaLocale = (typeof GA_LOCALES)[number];

export function isGaLocale(value: unknown): value is GaLocale {
  return typeof value === 'string' && (GA_LOCALES as readonly string[]).includes(value);
}

/** Verdict of {@link validateRedirectUriShape}; `reason` is a human-readable refusal message. */
export interface RedirectUriShapeVerdict {
  valid: boolean;
  reason?: string;
}

/**
 * Redirect URI shape rules — the one definition of which `redirect_uri` / `post_logout_redirect_uri`
 * values a client may register, shared by the registration write path and every later check that
 * pre-filters a candidate URI before the exact match against the registration.
 *
 * Pure: `new URL()` and string checks only, no I/O, no runtime dependencies. The server's
 * registration path adds one rule on top that needs an IP-address table (an `https:` host that is a
 * private or internal IP literal is refused); everything else is decided here.
 *
 * Accepted shapes:
 * - `https:` with a host;
 * - `http:` on a loopback literal only (RFC 8252 §7.3; `localhost` per §8.3), any port;
 * - a private-use URI scheme (RFC 8252 §7.1) named in reverse-DNS form (it contains a dot, e.g.
 *   `com.example.app:/callback`), outside {@link PRIVATE_USE_SCHEME_DENYLIST} and outside the namespace
 *   of an operating-system or browser vendor ({@link isPlatformReservedScheme}), carrying a host or a
 *   path beyond `/`.
 *
 * Refused everywhere: unparseable input, a fragment (RFC 6749 §3.1.2), a `*` anywhere, plain `http:`
 * to a non-loopback host, a bare scheme without a dot (`myapp:` can be claimed by any app on the
 * device), and script-capable or local-resource schemes (`javascript:`, `data:`, `file:` …).
 */
interface WhatwgRedirectUrl {
  protocol: string;
  hostname: string;
  pathname: string;
  hash: string;
}

declare const URL: {
  new (input: string): WhatwgRedirectUrl;
};

/**
 * The closed set of loopback redirect hosts, as WHATWG `URL.hostname` values (IPv6 keeps its
 * brackets). RFC 8252 §7.3 names `127.0.0.1` and `[::1]`; `localhost` is the §8.3 accommodation.
 */
export const LOOPBACK_REDIRECT_HOSTS = ['127.0.0.1', '[::1]', 'localhost'] as const;

/** True iff a parsed URL is `http:` on a host in {@link LOOPBACK_REDIRECT_HOSTS}. */
export function isLoopbackHttpUrl(parsed: { protocol: string; hostname: string }): boolean {
  return parsed.protocol === 'http:' && (LOOPBACK_REDIRECT_HOSTS as readonly string[]).includes(parsed.hostname);
}

const PRIVATE_USE_SCHEME_PATTERN = /^[a-z][a-z0-9+.-]*$/;

/**
 * Schemes never accepted as a redirect target: script or markup execution (`javascript`, `data`,
 * `vbscript`), local resources (`file`, `blob`, `filesystem`), privileged browser or OS surfaces
 * (`about`, `chrome`, `ms-appx`, `ms-appx-web`) and Android's cross-app dispatch (`intent`). Every
 * entry is dotless, so the reverse-DNS rule already refuses them; the list stays as an independent
 * second rule should the dot rule ever be relaxed. Frozen: no importer can add to or remove from it.
 */
export const PRIVATE_USE_SCHEME_DENYLIST: readonly string[] = Object.freeze([
  'javascript', 'data', 'file', 'blob', 'about', 'vbscript', 'intent', 'filesystem',
  'chrome', 'ms-appx', 'ms-appx-web',
]);

/**
 * Reverse-DNS namespaces held by operating-system and browser vendors, whose registered handlers open
 * system surfaces (`microsoft.windows.camera:`, `com.apple.…`, `x-apple.systempreferences:`). RFC 8252
 * §7.1: an app's scheme is "a reverse domain name based on a domain name under its control"; a client
 * cannot control these, so a scheme equal to one of them or below it (`<namespace>.…`) is refused. Frozen.
 */
export const PLATFORM_SCHEME_NAMESPACES: readonly string[] = Object.freeze([
  'apple', 'com.apple',
  'microsoft', 'com.microsoft', 'windows', 'com.windows',
  'google', 'com.google', 'android', 'com.android', 'chrome', 'org.chromium',
  'mozilla', 'org.mozilla',
]);

/**
 * Leading-label prefixes that name a vendor's handler family rather than a domain (`ms-settings`,
 * `ms-windows-store`, `x-apple-reminderkit`): a scheme whose first label starts with one is refused. Frozen.
 */
export const PLATFORM_SCHEME_LABEL_PREFIXES: readonly string[] = Object.freeze(['ms-', 'x-apple', 'android-']);

/**
 * True iff a scheme sits in an operating-system or browser vendor's namespace: it equals or falls below a
 * vendor namespace (`microsoft.windows.camera`, `com.apple.mobilenotes`), or its first label carries a
 * vendor handler prefix (`ms-…`, `x-apple…`, `android-…`). Case-insensitive (RFC 3986 §3.1): the
 * scheme is lower-cased first, so `Microsoft.Windows.Camera` is reserved too.
 */
export function isPlatformReservedScheme(scheme: string): boolean {
  const lower = scheme.toLowerCase();
  if (PLATFORM_SCHEME_NAMESPACES.some((ns) => lower === ns || lower.startsWith(`${ns}.`))) return true;
  const firstLabel = lower.split('.')[0] ?? '';
  return PLATFORM_SCHEME_LABEL_PREFIXES.some((prefix) => firstLabel.startsWith(prefix));
}

function validatePrivateUseScheme(parsed: WhatwgRedirectUrl): RedirectUriShapeVerdict {
  const scheme = parsed.protocol.slice(0, -1);

  if (!PRIVATE_USE_SCHEME_PATTERN.test(scheme)) {
    return { valid: false, reason: 'Redirect URI scheme is not a valid URI scheme' };
  }
  if (!scheme.includes('.')) {
    return {
      valid: false,
      reason:
        'A private-use redirect URI scheme must be a reverse-DNS name (RFC 8252 §7.1), e.g. ' +
        '"com.example.app" — a bare scheme like "myapp" is not namespaced and can be squatted by ' +
        'another app on the same device',
    };
  }
  if (PRIVATE_USE_SCHEME_DENYLIST.includes(scheme)) {
    return { valid: false, reason: 'This scheme is not allowed as a redirect URI' };
  }
  if (isPlatformReservedScheme(scheme)) {
    return {
      valid: false,
      reason:
        'This scheme belongs to an operating-system or browser vendor; a private-use redirect URI scheme must be ' +
        'a reverse-DNS name under a domain the app controls (RFC 8252 §7.1)',
    };
  }
  if (!parsed.hostname && (parsed.pathname === '' || parsed.pathname === '/')) {
    return { valid: false, reason: 'Redirect URI must carry a host or a path beyond "/"' };
  }
  return { valid: true };
}

/**
 * Checks the shape of a redirect URI against the rules in this module's header. It decides only
 * whether a value is registrable in form; whether a given client registered it is a separate,
 * exact-match decision.
 */
export function validateRedirectUriShape(uri: string): RedirectUriShapeVerdict {
  let parsed: WhatwgRedirectUrl;
  try {
    parsed = new URL(uri);
  } catch {
    return { valid: false, reason: 'Invalid URL format' };
  }

  if (parsed.hash) {
    return { valid: false, reason: 'Fragments (#) are not allowed in redirect URIs' };
  }
  if (uri.includes('*')) {
    return { valid: false, reason: 'Wildcards are not allowed in redirect URIs' };
  }
  if (isLoopbackHttpUrl(parsed)) {
    return { valid: true };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return validatePrivateUseScheme(parsed);
  }
  if (parsed.protocol !== 'https:') {
    return { valid: false, reason: 'Redirect URIs must use HTTPS (except localhost for development)' };
  }
  return { valid: true };
}
