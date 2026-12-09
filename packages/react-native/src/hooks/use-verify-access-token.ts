/**
 * `useVerifyAccessToken` — verify an access token on the device, without a network round trip once
 * the issuer's signing keys are cached.
 *
 * The returned function checks the token against the `<RakomiProvider issuer>` only: its signature
 * must come from a key in that issuer's key set (read from that issuer's discovery document), its
 * `iss` must equal that issuer, and it must not be expired. A token of any other issuer is refused.
 *
 * The keys are kept for `offlineMaxAgeSeconds` (default 24 hours, at most 7 days). Older keys are
 * fetched again; while they cannot be (the device is offline), every token is refused with
 * `reason: 'keys_expired'`.
 *
 * ```tsx
 * const verify = useVerifyAccessToken();
 * const result = await verify(token);
 * if (result.ok) show(result.payload['sub']);
 * ```
 *
 * The result is for the app's own use (for example, showing content while offline). Your API must
 * still verify every token it receives.
 */

'use client';

import { useRakomiContext } from '../context.js';
import type { VerifyAccessTokenResult } from '../internal/token-runtime.js';

export function useVerifyAccessToken(): (token: string) => Promise<VerifyAccessTokenResult> {
  return useRakomiContext().verifyAccessToken;
}
