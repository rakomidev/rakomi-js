
/** The JWS algorithms a Rakomi-issued token may be signed with. `none` and HMAC are never accepted. */
export const ALLOWED_SIGNING_ALGORITHMS = ['RS256', 'PS256', 'ES256'] as const;

export type AllowedSigningAlgorithm = (typeof ALLOWED_SIGNING_ALGORITHMS)[number];

export function isAllowedSigningAlgorithm(alg: unknown): alg is AllowedSigningAlgorithm {
  return typeof alg === 'string' && (ALLOWED_SIGNING_ALGORITHMS as readonly string[]).includes(alg);
}

/**
 * `true` when a JWK may verify a Rakomi token signature: it has a `kid`, names an allowed `alg`,
 * `use` is absent or `sig`, and the key type matches the algorithm (RSA for RS256/PS256, EC P-256
 * for ES256).
 */
export function isAcceptableSigningJwk(jwk: Record<string, unknown>): boolean {
  if (typeof jwk.kid !== 'string' || jwk.kid.length === 0) return false;
  if (jwk.use !== undefined && jwk.use !== 'sig') return false;
  if (!isAllowedSigningAlgorithm(jwk.alg)) return false;
  if (jwk.alg === 'ES256') return jwk.kty === 'EC' && jwk.crv === 'P-256' && isP256Coordinate(jwk.x) && isP256Coordinate(jwk.y);
  return jwk.kty === 'RSA' && isUsableRsaPublicKey(jwk);
}

const MIN_RSA_MODULUS_BITS = 2048;
const MIN_RSA_PUBLIC_EXPONENT = 65537n;
const MAX_RSA_PUBLIC_EXPONENT_BITS = 256;

/**
 * Base64url without padding (RFC 7515 §2), in the one form an encoder writes: no other character, and the unused bits of
 * the last character are zero. Key imports differ here: some skip a character they do not know.
 */
const BASE64URL = /^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-][AQgw]|[A-Za-z0-9_-]{2}[AEIMQUYcgkosw048])?$/;

/** 32 bytes are 43 base64url characters (RFC 7518 §6.2.1.2). */
function isP256Coordinate(value: unknown): boolean {
  return typeof value === 'string' && value.length === 43 && BASE64URL.test(value);
}

function base64urlToBigInt(value: unknown): bigint | null {
  if (typeof value !== 'string' || value.length === 0 || !BASE64URL.test(value)) return null;
  const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/'));
  let hex = '';
  for (let i = 0; i < binary.length; i += 1) hex += binary.charCodeAt(i).toString(16).padStart(2, '0');
  return hex.length === 0 ? null : BigInt(`0x${hex}`);
}

/**
 * An RSA verification key is usable only with a modulus of at least 2048 bits (RFC 7518 §3.3) and an odd public
 * exponent of at least 65537 and under 2^256 (NIST SP 800-56B Rev. 2 §6.2): with `e = 1` every padded digest is a
 * valid signature, and a small or even exponent is not an RSA public key a signer would publish.
 */
function isUsableRsaPublicKey(jwk: Record<string, unknown>): boolean {
  const n = base64urlToBigInt(jwk.n);
  const e = base64urlToBigInt(jwk.e);
  if (n === null || e === null) return false;
  if (n.toString(2).length < MIN_RSA_MODULUS_BITS) return false;
  return e >= MIN_RSA_PUBLIC_EXPONENT && e % 2n === 1n && e.toString(2).length <= MAX_RSA_PUBLIC_EXPONENT_BITS;
}
