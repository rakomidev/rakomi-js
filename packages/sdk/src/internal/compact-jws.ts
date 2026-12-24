
const BASE64URL = /^[A-Za-z0-9_-]*$/;

/** `true` when `token` is `header.payload.signature` and each segment is the canonical base64url of its bytes. */
export function isCanonicalCompactJws(token: unknown): token is string {
  if (typeof token !== 'string') return false;
  const segments = token.split('.');
  if (segments.length !== 3) return false;
  return segments.every((segment) => BASE64URL.test(segment) && Buffer.from(segment, 'base64url').toString('base64url') === segment);
}
