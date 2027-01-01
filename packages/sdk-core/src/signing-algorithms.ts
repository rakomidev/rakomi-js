import type { JWK } from 'jose';

/**
 * The JWS algorithms a Rakomi-issued token may be signed with. Anything else — `none`, every
 * HMAC (`HS*`) variant, and any algorithm not listed here — is rejected before a key is chosen.
 */
export const ALLOWED_SIGNING_ALGORITHMS = ['RS256', 'PS256', 'ES256'] as const;

/** One of {@link ALLOWED_SIGNING_ALGORITHMS}. */
export type AllowedSigningAlgorithm = (typeof ALLOWED_SIGNING_ALGORITHMS)[number];

/** `true` when `alg` is one of {@link ALLOWED_SIGNING_ALGORITHMS}. */
export function isAllowedSigningAlgorithm(alg: unknown): alg is AllowedSigningAlgorithm {
  return typeof alg === 'string' && (ALLOWED_SIGNING_ALGORITHMS as readonly string[]).includes(alg);
}

/**
 * `true` when a JWK may be used to verify a Rakomi token signature.
 *
 * The key must name its own algorithm (`alg`), that algorithm must be allowed, and the key type
 * must match it: RSA for `RS256`/`PS256`, an EC key on curve P-256 for `ES256`. A key published
 * for another use (`use` other than `sig`) or without a `kid` is never used. Binding the
 * algorithm to the key — never to the token header alone — means a token whose header names a
 * different algorithm than its key is rejected.
 */
export function isAcceptableSigningJwk(jwk: JWK): boolean {
  if (typeof jwk.kid !== 'string' || jwk.kid.length === 0) return false;
  if (jwk.use !== undefined && jwk.use !== 'sig') return false;
  if (!isAllowedSigningAlgorithm(jwk.alg)) return false;
  if (jwk.alg === 'ES256') return jwk.kty === 'EC' && jwk.crv === 'P-256' && isP256Coordinate(jwk.x) && isP256Coordinate(jwk.y);
  return jwk.kty === 'RSA' && isUsableRsaPublicKey(jwk);
}

/**
 * `true` when `signature` (base64url) is a number below the modulus of the RSA key `jwk` (RFC 8017 §5.2.2, step 1).
 * WebCrypto in WebKit accepts a signature with the modulus added, so one token would have several valid spellings.
 */
export function isRsaSignatureInRange(signature: string, jwk: JWK): boolean {
  if (typeof jwk.n !== 'string' || signature.length > jwk.n.length) return false;
  const s = base64urlToBigInt(signature);
  const n = base64urlToBigInt(jwk.n);
  return s !== null && n !== null && s < n;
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
function isUsableRsaPublicKey(jwk: JWK): boolean {
  if (typeof jwk.e === 'string' && jwk.e.length > 48) return false;
  const n = base64urlToBigInt(jwk.n);
  const e = base64urlToBigInt(jwk.e);
  if (n === null || e === null) return false;
  if (n.toString(2).length < MIN_RSA_MODULUS_BITS) return false;
  return e >= MIN_RSA_PUBLIC_EXPONENT && e % 2n === 1n && e.toString(2).length <= MAX_RSA_PUBLIC_EXPONENT_BITS;
}
