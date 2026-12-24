
const BASE64URL = /^[A-Za-z0-9_-]*$/;

function isCanonicalSegment(segment: string): boolean {
  if (!BASE64URL.test(segment)) return false;
  if (segment.length % 4 === 1) return false;
  const standard = segment.replace(/-/g, '+').replace(/_/g, '/');
  try {
    const bytes = atob(standard + '='.repeat((4 - (standard.length % 4)) % 4));
    return btoa(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') === segment;
  } catch {
    return false;
  }
}

/** `true` when `token` is `header.payload.signature` and each segment is the canonical base64url of its bytes. */
export function isCanonicalCompactJws(token: unknown): token is string {
  if (typeof token !== 'string') return false;
  const segments = token.split('.');
  return segments.length === 3 && segments.every(isCanonicalSegment);
}
