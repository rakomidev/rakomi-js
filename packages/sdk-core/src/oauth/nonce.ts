/**
 * OpenID Connect `nonce` (OIDC Core §3.1.2.1 and §3.1.3.7 step 11): a random value a sign-in sends
 * in its authorization request and expects back, unchanged, in the ID token's `nonce` claim. It
 * binds the ID token to this sign-in, so an ID token issued for another one is refused.
 */

import type { CryptoProvider } from '../types/adapters.js';
import { base64url } from './pkce.js';
import { timingSafeStringEqual } from './state.js';

/** A fresh `nonce`: 32 random bytes from the platform's CSPRNG, base64url without padding (43 characters). */
export async function generateNonce(crypto: CryptoProvider): Promise<string> {
  return base64url(await crypto.getRandomBytes(32));
}

/**
 * Whether an ID token's `nonce` claim equals the `nonce` the authorization request sent, compared in
 * constant time. A missing claim, a claim that is not a string and an empty `expected` never match.
 */
export function idTokenNonceMatches(claim: unknown, expected: string): boolean {
  if (typeof claim !== 'string' || expected.length === 0) return false;
  return timingSafeStringEqual(claim, expected);
}
