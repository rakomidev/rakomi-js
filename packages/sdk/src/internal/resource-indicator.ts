/**
 * Resource indicators (RFC 8707). Pure — no I/O. Identical in behaviour to `@rakomi/sdk-core`'s
 * `oauth/resource.ts` (both run the same shared vectors).
 */

/** The longest resource string (and canonical form) the authorization server accepts, in bytes. */
export const MAX_RESOURCE_INDICATOR_LENGTH = 2048;

/** Why a resource is refused, for the error every SDK raises (RFC 8707 §2). */
export const RESOURCE_INDICATOR_REFUSAL =
  'must be an absolute https URI without a fragment, query or user information, in ASCII, at most 2048 bytes (RFC 8707 §2)';

const SCHEME_AND_AUTHORITY = /^https:\/\/([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?((?:\/[A-Za-z0-9\-._~!$&'()*+,;=:@%]*)*)$/i;
const UNRESERVED = /^[A-Za-z0-9\-._~]$/;
const WELL_FORMED_PERCENT = /%(?![0-9A-Fa-f]{2})/;
const NUMERIC_LAST_LABEL = /^(?:[0-9]+|0[xX][0-9A-Fa-f]*)$/;

function decodeUnreservedAndUpperCaseHex(path: string): string {
  return path.replace(/%([0-9A-Fa-f]{2})/g, (_match, hex: string) => {
    const decoded = String.fromCharCode(parseInt(hex, 16));
    return UNRESERVED.test(decoded) ? decoded : `%${hex.toUpperCase()}`;
  });
}

function removeDotSegments(path: string): string {
  const input = path.split('/');
  const output: string[] = [];
  for (let i = 0; i < input.length; i++) {
    const segment = input[i] ?? '';
    if (segment === '.') {
      if (i === input.length - 1) output.push('');
      continue;
    }
    if (segment === '..') {
      if (output.length > 1) output.pop();
      if (i === input.length - 1) output.push('');
      continue;
    }
    output.push(segment);
  }
  const joined = output.join('/');
  return joined.startsWith('/') ? joined : `/${joined}`;
}

const PUNY_MAX = 0x7fffffff;
const LETTER_MARK_NUMBER = /^[\p{L}\p{M}\p{N}]$/u;
const UPPER_CASE_LETTER = /^\p{Lu}$/u;

function punyAdapt(delta: number, count: number, first: boolean): number {
  let d = first ? Math.floor(delta / 700) : delta >> 1;
  d += Math.floor(d / count);
  let k = 0;
  while (d > 455) {
    d = Math.floor(d / 35);
    k += 36;
  }
  return k + Math.floor((36 * d) / (d + 38));
}

/** RFC 3492 decoding of a label without its `xn--` prefix; `undefined` when it is not valid Punycode. */
function decodePunycode(input: string): number[] | undefined {
  const out: number[] = [];
  const delimiter = input.lastIndexOf('-');
  const basic = delimiter < 0 ? 0 : delimiter;
  for (let j = 0; j < basic; j++) {
    const code = input.charCodeAt(j);
    if (code >= 0x80) return undefined;
    out.push(code);
  }
  let n = 128;
  let i = 0;
  let bias = 72;
  let index = basic > 0 ? basic + 1 : 0;
  while (index < input.length) {
    const oldI = i;
    let w = 1;
    for (let k = 36; ; k += 36) {
      if (index >= input.length) return undefined;
      const code = input.charCodeAt(index++);
      const digit = code >= 97 && code <= 122 ? code - 97 : code >= 48 && code <= 57 ? code - 22 : -1;
      if (digit < 0 || digit > Math.floor((PUNY_MAX - i) / w)) return undefined;
      i += digit * w;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < t) break;
      if (w > Math.floor(PUNY_MAX / (36 - t))) return undefined;
      w *= 36 - t;
    }
    const length = out.length + 1;
    bias = punyAdapt(i - oldI, length, oldI === 0);
    if (Math.floor(i / length) > PUNY_MAX - n) return undefined;
    n += Math.floor(i / length);
    i %= length;
    if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) return undefined;
    out.splice(i++, 0, n);
  }
  return out;
}

/**
 * Whether an `xn--` host label is valid Punycode of a label with at least one non-ASCII character
 * made of letters, marks and numbers (no upper-case letter). A label that is not is refused: the
 * server refuses an invalid A-label, and these SDKs do not carry the full IDNA tables.
 */
function isSupportedALabel(label: string): boolean {
  if (!label.startsWith('xn--')) return true;
  const decoded = decodePunycode(label.slice(4));
  if (decoded === undefined || !decoded.some((code) => code >= 0x80)) return false;
  return decoded.every((code) => {
    const char = String.fromCodePoint(code);
    return (code === 0x2d || /^[a-z0-9]$/.test(char) || (code >= 0x80 && LETTER_MARK_NUMBER.test(char))) && !UPPER_CASE_LETTER.test(char);
  });
}

/**
 * The canonical form of a resource indicator, which is what an SDK sends: the authorization server
 * puts the exact `resource` string it receives into the token's `aud` (RFC 8707 §2, RFC 9068 §3),
 * so a client that sends the canonical form knows the `aud` to expect.
 *
 * The form: lower-case scheme and host (a trailing root dot dropped), the port only when it is not
 * 443, percent-encoded unreserved characters decoded and the hex of the others upper-cased,
 * dot-segments removed, trailing slashes dropped, an empty path as `/`. It equals the form the
 * authorization server computes for the same input.
 *
 * Returns `undefined` for a value the server refuses: anything but an absolute `https` URI with a
 * host and no fragment, query or user information, a character at or below 0x20 or at or above
 * 0x7f, or more than 2048 bytes. It also returns `undefined` for what these SDKs cannot yet
 * canonicalize exactly as the server does (not supported yet): an IDN host (send its `xn--` form),
 * an IP address or number as host, an empty host label, a port of 0, a backslash, and a path
 * character outside RFC 3986's `pchar` or a malformed percent-encoding.
 */
export function canonicalResourceIndicator(resource: string): string | undefined {
  if (typeof resource !== 'string' || resource.length === 0 || resource.length > MAX_RESOURCE_INDICATOR_LENGTH) {
    return undefined;
  }
  for (let i = 0; i < resource.length; i++) {
    const code = resource.charCodeAt(i);
    if (code <= 0x20 || code >= 0x7f) return undefined;
  }
  const match = SCHEME_AND_AUTHORITY.exec(resource);
  if (match === null) return undefined;
  const [, rawHost = '', rawPort, rawPath = ''] = match;
  if (WELL_FORMED_PERCENT.test(rawPath)) return undefined;

  let host = rawHost.toLowerCase();
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (host === '' || host.split('.').some((label) => label === '')) return undefined;
  const labels = host.split('.');
  if (NUMERIC_LAST_LABEL.test(labels[labels.length - 1] ?? '')) return undefined;
  if (!labels.every(isSupportedALabel)) return undefined;

  let port = '';
  if (rawPort !== undefined) {
    const value = Number.parseInt(rawPort, 10);
    if (value < 1 || value > 65535) return undefined;
    if (value !== 443) port = `:${value}`;
  }

  let path = removeDotSegments(decodeUnreservedAndUpperCaseHex(rawPath));
  while (path.length > 1 && path.endsWith('/')) path = path.slice(0, -1);
  const canonical = `https://${host}${port}${path}`;
  return canonical.length > MAX_RESOURCE_INDICATOR_LENGTH ? undefined : canonical;
}

/** One resource, or several: each is sent as its own `resource` parameter (RFC 8707 §2). */
export type ResourceIndicator = string | readonly string[];

/**
 * The `resource` values to send, each in its canonical form ({@link canonicalResourceIndicator}): one
 * helper for every request this SDK builds (authorization URL, code, refresh, client credentials, token
 * exchange, device authorization and its token poll, CIBA), so the checks and the wire form cannot
 * drift. Values with the same canonical form are sent once. `undefined` gives none. An empty list,
 * or a value {@link canonicalResourceIndicator} refuses, is refused with the message of the error to
 * raise.
 */
export function resourceValues(resource: ResourceIndicator | undefined): { values: readonly string[] } | { refusal: string } {
  if (resource === undefined) return { values: [] };
  const list: readonly unknown[] = typeof resource === 'string' ? [resource] : Array.isArray(resource) ? resource : [undefined];
  if (list.length === 0) return { refusal: 'resource must not be an empty list' };
  const values: string[] = [];
  for (const value of list) {
    const canonical = typeof value === 'string' ? canonicalResourceIndicator(value) : undefined;
    if (canonical === undefined) return { refusal: `resource ${RESOURCE_INDICATOR_REFUSAL}` };
    if (!values.includes(canonical)) values.push(canonical);
  }
  return { values };
}

/** Adds each value as its own `resource` parameter. */
export function appendResources(params: URLSearchParams, values: readonly string[]): void {
  for (const value of values) params.append('resource', value);
}
