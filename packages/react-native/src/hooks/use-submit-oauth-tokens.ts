/**
 * `useSubmitOAuthTokens` — bridge between `startSocialSignIn` (free function) and the
 * `<RakomiProvider>` runtime.
 *
 * this hook issues a fresh submit-nonce on every call (5-min TTL, single-use).
 * The nonce is invisible to the consumer — the public surface stays a single-arg function,
 * but the runtime is protected against arbitrary `OAuthTokenResponse` injection from
 * third-party components.
 *
 * Consumer pattern:
 * ```tsx
 * const submit = useSubmitOAuthTokens;
 * const outcome = await startSocialSignIn({... });
 * if (outcome.ok) await submit(outcome.tokens);
 * ```
 *
 * Calling `submit` persists the refresh token to secure storage and dispatches
 * `SIGN_IN_SUCCESS` so `useAuth.isSignedIn` flips to `true` and `getToken` becomes available. It
 * resolves `{ ok: false, error }` when the tokens were refused and nothing was stored (for example an
 * ID token that fails verification): the sign-in failed. The tokens are taken as those of a browser
 * sign-in, so `signOut()` also ends its hosted login.
 */

'use client';

import type { OAuthTokenResponse } from '@rakomi/sdk-core';

import { useRakomiContext } from '../context.js';
import type { SignInSubmitResult } from '../internal/token-runtime.js';

export function useSubmitOAuthTokens(): (tokens: OAuthTokenResponse) => Promise<SignInSubmitResult> {
  const ctx = useRakomiContext();
  return async (tokens: OAuthTokenResponse) => {
    const nonce = await ctx.beginAuthFlow();
    return ctx.submitOAuthTokens(tokens, nonce, { browserSignIn: true });
  };
}
