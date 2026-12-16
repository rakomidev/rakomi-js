/**
 * Magic link auth — POST /v1/auth/magic-link, POST /v1/auth/magic-link/verify.
 * Send magic link email and verify tokens from email links.
 */

import {
  checkMagicLinkSession,
  extractRequestId,
  magicLinkDeviceBinding,
  type MagicLinkPendingRequest,
  magicLinkRequestRefusal,
  normalizeMagicLinkEmail,
  rateLimitedError,
  type UserResource,
} from '@rakomi/sdk-core';

import { normalizeNetworkError,sdkFetch } from '../lib/fetch-client.js';
import type { AuthError, OAuthTokenResponse } from '../types.js';
import { requiresHttpsUpgrade } from '../utils/safe-url.js';
import { bearerHeaders } from './bearer-headers.js';
import { magicLinkDeviceSecret, newMagicLinkDeviceSecret, newMagicLinkNonce } from './magic-link-device-key.js';
import { webCryptoProvider } from './pkce.js';

type SendMagicLinkResult =
  | { ok: true; resendAfterSeconds: number }
  | { ok: false; error: AuthError };

/**
 * `nextStep: 'link_resent'`: the link was opened by an automated mail scanner, so it was not used for
 * sign-in and a new link was e-mailed — not an error; the user checks their inbox again.
 */
type VerifyMagicLinkResult =
  | { ok: true; data: OAuthTokenResponse }
  | {
      ok: true;
      nextStep: 'mfa_challenge';
      challengeToken: string;
      expiresIn: number;
      /** The link's request record: pass it to `verifyMfaLogin` so the account is checked after the second factor. */
      magicLink: MagicLinkPendingRequest;
    }
  | { ok: true; nextStep: 'link_resent' }
  | { ok: false; error: AuthError };

/**
 * The record that this browser asked for a magic link: the address, the time and a per-request
 * nonce, kept in `localStorage` so the link opened in another tab of the same browser still finds it.
 * The record holds no secret. The device secret whose hash went with the request is derived from the
 * nonce under a non-extractable key this browser keeps in IndexedDB, and is recomputed at verify;
 * the record alone cannot produce it. {@link verifyMagicLinkToken} refuses a link without the record
 * or the key, and the API completes the link only for the secret: a link someone else sent cannot
 * sign the user in to the sender's account. A link opened in another browser or profile, or on
 * another device, is refused; ask for a new link there. The record is forgotten once the link is used.
 */
interface KeptMagicLinkRequest {
  readonly email: string;
  readonly requestedAt: number;
  readonly nonce: string;
}

const pendingKey = (apiKey: string) => `rakomi:${apiKey}:magic_link_request`;

function keepPendingRequest(apiKey: string, request: KeptMagicLinkRequest): void {
  const kept: KeptMagicLinkRequest = { email: request.email, requestedAt: request.requestedAt, nonce: request.nonce };
  try { window.localStorage.setItem(pendingKey(apiKey), JSON.stringify(kept)); } catch { }
}

function readKeptRequest(apiKey: string): KeptMagicLinkRequest | null {
  try {
    const raw = window.localStorage.getItem(pendingKey(apiKey));
    if (!raw) return null;
    const v = JSON.parse(raw) as Record<string, unknown>;
    if ('deviceSecret' in v) {
      forgetPendingRequest(apiKey);
      return null;
    }
    return typeof v['email'] === 'string' && typeof v['requestedAt'] === 'number' && typeof v['nonce'] === 'string'
      ? { email: v['email'], requestedAt: v['requestedAt'], nonce: v['nonce'] }
      : null;
  } catch {
    return null;
  }
}

/** The kept record with its device secret recomputed in this browser, or `null` without either. */
async function readPendingRequest(apiKey: string): Promise<{ kept: KeptMagicLinkRequest; pending: MagicLinkPendingRequest } | null> {
  const kept = readKeptRequest(apiKey);
  if (!kept) return null;
  const deviceSecret = await magicLinkDeviceSecret(apiKey, kept.nonce);
  return deviceSecret ? { kept, pending: { email: kept.email, requestedAt: kept.requestedAt, deviceSecret } } : null;
}

function forgetPendingRequest(apiKey: string): void {
  try { window.localStorage.removeItem(pendingKey(apiKey)); } catch { }
}

export async function sendMagicLink(options: {
  baseUrl: string;
  email: string;
  apiKey: string;
}): Promise<SendMagicLinkResult> {
  const { baseUrl, email, apiKey } = options;

  if (requiresHttpsUpgrade(baseUrl)) {
    return { ok: false, error: { code: 'INVALID_CONFIG' as const, message: 'baseUrl must use HTTPS for non-localhost origins' } };
  }

  let device: { nonce: string; deviceBinding: string };
  try {
    const nonce = newMagicLinkNonce();
    const deviceSecret = await newMagicLinkDeviceSecret(apiKey, nonce);
    device = { nonce, deviceBinding: await magicLinkDeviceBinding(webCryptoProvider, deviceSecret) };
  } catch (err) {
    return { ok: false, error: { code: 'INVALID_CONFIG' as const, message: err instanceof Error ? err.message : 'Web Crypto API unavailable' } };
  }

  let response: Response;
  try {
    response = await sdkFetch(`${baseUrl}/v1/auth/magic-link`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
      body: JSON.stringify({ email, device_binding: device.deviceBinding }),
    });
  } catch (err) {
    return { ok: false, error: { code: 'NETWORK_ERROR' as const, message: normalizeNetworkError(err) } };
  }

  let json: unknown;
  try {
    json = await response.json();
  } catch {
    return { ok: false, error: { code: 'NETWORK_ERROR' as const, message: 'Invalid JSON response' } };
  }

  if (response.status === 429) {
    return { ok: false, error: rateLimitedError(json, response.headers.get('Retry-After')) };
  }

  if (!response.ok) {
    const body = json as { detail?: string; request_id?: string };
    return { ok: false, error: { code: 'SIGN_IN_FAILED' as const, message: body?.detail ?? 'Magic link request failed', ...(extractRequestId(body) && { requestId: extractRequestId(body) }) } };
  }

  keepPendingRequest(apiKey, { email: normalizeMagicLinkEmail(email), requestedAt: Date.now(), nonce: device.nonce });
  const r = json as Record<string, unknown>;
  const resendAfterSeconds = typeof r['resend_after_seconds'] === 'number' ? r['resend_after_seconds'] : 60;
  return { ok: true, resendAfterSeconds };
}

export async function verifyMagicLinkToken(options: {
  baseUrl: string;
  token: string;
  apiKey: string;
  /** Optional caller-controlled AbortSignal for unmount cancellation */
  signal?: AbortSignal;
  /** The id of the user signed in in this browser, if any. */
  signedInUserId?: string | null;
  /**
   * Asked when the link signs in a different account than the one signed in. Resolve `true` to
   * switch; without it, or on `false`, the link is refused (`MAGIC_LINK_REFUSED`).
   */
  confirmAccountSwitch?: (to: UserResource) => boolean | Promise<boolean>;
}): Promise<VerifyMagicLinkResult> {
  const { baseUrl, token, apiKey, signal: callerSignal } = options;

  const request = await readPendingRequest(apiKey);
  const early = magicLinkRequestRefusal(request?.pending ?? null);
  if (early || !request) return early ?? { ok: false, error: { code: 'MAGIC_LINK_REFUSED', reason: 'not_requested', message: 'This browser did not ask for a sign-in link.' } };
  const { kept, pending } = request;
  if (callerSignal?.aborted) return { ok: false, error: { code: 'NETWORK_ERROR' as const, message: normalizeNetworkError(callerSignal.reason) } };

  let response: Response;
  try {
    response = await sdkFetch(`${baseUrl}/v1/auth/magic-link/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
      body: JSON.stringify({ token, device_secret: pending.deviceSecret }),
      signal: callerSignal,
    });
  } catch (err) {
    return { ok: false, error: { code: 'NETWORK_ERROR' as const, message: normalizeNetworkError(err) } };
  }

  let json: unknown;
  try {
    json = await response.json();
  } catch {
    return { ok: false, error: { code: 'NETWORK_ERROR' as const, message: 'Invalid JSON response from magic link verify' } };
  }

  if (!response.ok) {
    const body = json as { detail?: string; request_id?: string };
    return { ok: false, error: { code: 'SIGN_IN_FAILED' as const, message: body?.detail ?? 'Magic link verification failed', ...(extractRequestId(body) && { requestId: extractRequestId(body) }) } };
  }

  const r = json as Record<string, unknown>;

  if (r['next_step'] === 'link_resent') {
    keepPendingRequest(apiKey, { ...kept, requestedAt: Date.now() });
    return { ok: true, nextStep: 'link_resent' };
  }

  if (r['next_step'] === 'oauth_code') {
    return { ok: false, error: { code: 'MAGIC_LINK_REFUSED', reason: 'not_requested', message: 'This browser did not ask for this sign-in link.' } };
  }

  if (r['next_step'] === 'mfa_verify') {
    const challengeToken = typeof r['mfa_challenge_token'] === 'string' ? r['mfa_challenge_token'] : '';
    if (!challengeToken) {
      return { ok: false, error: { code: 'NETWORK_ERROR' as const, message: 'Missing MFA challenge token in magic link verify response' } };
    }
    forgetPendingRequest(apiKey);
    return {
      ok: true,
      nextStep: 'mfa_challenge',
      challengeToken,
      expiresIn: typeof r['expires_in'] === 'number' ? r['expires_in'] : 300,
      magicLink: pending,
    };
  }

  if (
    typeof r['access_token'] !== 'string' ||
    r['access_token'].length === 0 ||
    r['access_token'].length > 8192 ||
    typeof r['expires_in'] !== 'number' ||
    typeof r['token_type'] !== 'string'
  ) {
    return { ok: false, error: { code: 'NETWORK_ERROR' as const, message: 'Invalid magic link verify response shape' } };
  }

  const refusal = await checkMagicLinkSession({ fetch: sdkFetch }, r['access_token'], {
    baseUrl,
    presentToken: bearerHeaders,
    pending,
    signedInUserId: options.signedInUserId,
    confirmAccountSwitch: options.confirmAccountSwitch,
  });
  if (refusal) return refusal;
  forgetPendingRequest(apiKey);

  const data: OAuthTokenResponse = {
    access_token: r['access_token'],
    token_type: r['token_type'],
    expires_in: r['expires_in'],
    ...(typeof r['refresh_token'] === 'string' && r['refresh_token'].length > 0
      ? { refresh_token: r['refresh_token'] }
      : {}),
  };
  return { ok: true, data };
}
