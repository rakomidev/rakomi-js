/**
 * Whether `ASWebAuthenticationSession` can return a claimed `https` redirect (RFC 8252 §7.2) on
 * this OS (`Platform.OS`, `Platform.Version` of `react-native`).
 *
 * iOS before 17.4 and macOS before 14.4 have no `ASWebAuthenticationSession.Callback.https`; the
 * browser then treats `https` as a custom callback scheme, the sheet never intercepts the redirect
 * and sign-in never returns. A version that does not parse, or no OS, counts as unsupported.
 * Android (App Links, verified since API 23; React Native's minimum is 24) is not affected.
 */
export function httpsCallbackSupported(os: string | undefined, version: string | number | undefined): boolean {
  if (os === undefined) return false;
  const minimum: readonly [number, number] | null = os === 'ios' ? [17, 4] : os === 'macos' ? [14, 4] : null;
  if (minimum === null) return true;
  const match = /^(\d{1,4})(?:\.(\d{1,4}))?/.exec(String(version ?? '').trim());
  if (match === null) return false;
  const major = Number(match[1]);
  const minor = Number(match[2] ?? '0');
  return major > minimum[0] || (major === minimum[0] && minor >= minimum[1]);
}

/**
 * True iff `uri` is a claimed `https` redirect: the scheme a URL parser reads, so a value such as
 * `" https://…"` (leading whitespace a parser strips) counts as https too and meets the https rules.
 */
export function isHttpsRedirect(uri: string): boolean {
  try {
    return new URL(uri).protocol === 'https:';
  } catch {
    return false;
  }
}

/** The first `expo-web-browser` version that returns a claimed https redirect on iOS (`preferUniversalLinks`). */
export const EXPO_WEB_BROWSER_HTTPS_CALLBACK_MINIMUM: readonly [number, number, number] = [55, 0, 11];

/**
 * True iff `version` (an `expo-web-browser` package version) is at least
 * {@link EXPO_WEB_BROWSER_HTTPS_CALLBACK_MINIMUM}. Before it the module ignores
 * `preferUniversalLinks` (or has no https callback at all) and an https sign-in never returns on iOS.
 * A version that does not parse counts as too old.
 */
export function expoWebBrowserSupportsHttpsCallback(version: unknown): boolean {
  if (typeof version !== 'string') return false;
  const core = version.trim().split(/[-+]/)[0] ?? '';
  const parts = core.split('.');
  if (parts.length !== 3) return false;
  const nums = parts.map((part) => (part.length > 0 && part.length <= 6 && /^\d+$/.test(part) ? Number(part) : NaN));
  if (nums.some((n) => Number.isNaN(n))) return false;
  for (let i = 0; i < 3; i++) {
    const have = nums[i] ?? 0;
    const need = EXPO_WEB_BROWSER_HTTPS_CALLBACK_MINIMUM[i] ?? 0;
    if (have !== need) return have > need;
  }
  return true;
}
