/**
 * Direct-auth helpers.
 *
 * Platform-neutral wrappers around the Rakomi authn endpoints:
 * - POST /v1/auth/magic-link
 * - POST /v1/auth/magic-link/verify
 * - POST /v1/auth/email-otp
 * - POST /v1/auth/email-otp/verify
 * - POST /v1/auth/register
 * - POST /v1/auth/login
 * - POST /v1/auth/forgot-password
 * - POST /v1/auth/verify-email
 * - POST /v1/auth/resend-verification
 *
 * Both magic-link and email-otp verify endpoints can return a token bundle directly, an MFA
 * challenge (`next_step: 'mfa_verify'` + `mfa_challenge_token`) or an OAuth
 * `authorization_code` to be exchanged via `/oauth/token`. Callers normalise
 * via the discriminated `MagicLinkVerifyResult` / `EmailOtpVerifyResult` shapes.
 */

import { botChallengeError, type BotChallengeOptions, resolveBotChallengeToken } from './bot-challenge.js';
import { extractRequestId } from './internal/request-id.js';
import { decodeUser } from './jwt-decode.js';
import { networkError } from './oauth/errors.js';
import { base64url } from './oauth/pkce.js';
import { rateLimitedError } from './rate-limit.js';
import type { CryptoProvider, HttpClient } from './types/adapters.js';
import type { OAuthTokenResponse, UserResource } from './types/auth.js';
import type { AuthError } from './types/auth-error.js';

/**
 * `/v1/auth/*` non-2xx responses are `application/problem+json` (RFC 9457) — `code`/`detail`/
 * `request_id` are top-level fields. None of these endpoints carry the `/oauth/` prefix, so —
 * unlike the `/oauth/token` grant endpoints this module also drives — they never use the RFC 6749
 * §5.2 `{error, error_description}` shape. Parsing them with the OAuth-family parser silently drops
 * the server's actual message and mislabels the failure as `REFRESH_FAILED`/`CODE_EXCHANGE_FAILED`
 * even though no session or code exchange is involved in a magic-link/email-OTP/register call.
 */
function parseAuthEndpointError(status: number, body: { detail?: string; request_id?: string }, headers?: Headers): AuthError {
  if (status === 429) return rateLimitedError(body, headers?.get('Retry-After'));
  const challenge = botChallengeError(body);
  if (challenge) return challenge;
  const requestId = extractRequestId(body);
  return { code: 'SIGN_IN_FAILED', message: body.detail ?? `Request failed with HTTP ${status}`, ...(requestId && { requestId }) };
}

export interface RequestMagicLinkInput {
  http: HttpClient;
  baseUrl: string;
  clientId: string;
  email: string;
  /** CSPRNG and SHA-256 for the device secret that binds the link to this device. */
  crypto: CryptoProvider;
}

export type RequestResult =
  | { ok: true }
  | { ok: false; error: AuthError };

/**
 * The record of a magic link this device asked for. Keep it from {@link requestMagicLink} until the
 * link is verified, and pass it to {@link verifyMagicLink}: a link this device never asked for is refused, so a link
 * sent by someone else cannot sign the user in to that sender's account. It holds the device secret
 * the server checks the link against: keep the secret only on this device and never in clear text in
 * storage another script can read (web storage, plain files) — keep it in memory, in the platform's
 * secure storage (Keychain, Keystore), or derive it again at verify from a non-extractable key (see
 * {@link magicLinkDeviceBinding}). Forget it once the link is used.
 */
export interface MagicLinkPendingRequest {
  /** The address the link was requested for, trimmed, NFC-normalised and lower-cased. */
  readonly email: string;
  /** When the link was requested (milliseconds since the epoch). */
  readonly requestedAt: number;
  /**
   * The device secret (32 random bytes, base64url) whose SHA-256 the request sent as
   * `device_binding`. The server completes the link only for a verify that presents it.
   */
  readonly deviceSecret: string;
}

/** The shape of a device secret and of its `device_binding`: 43 base64url characters. */
const MAGIC_LINK_DEVICE_VALUE = /^[A-Za-z0-9_-]{43}$/;

/**
 * The `device_binding` of a device secret: the base64url SHA-256 of the secret's ASCII text (the
 * PKCE S256 transform, RFC 7636 §4.2). Use it when the secret is derived on the device rather than
 * drawn at random, for example from a non-extractable key; the secret must be 43 base64url
 * characters (32 bytes).
 */
export async function magicLinkDeviceBinding(crypto: CryptoProvider, deviceSecret: string): Promise<string> {
  if (!MAGIC_LINK_DEVICE_VALUE.test(deviceSecret)) {
    throw new Error('A magic-link device secret must be 43 base64url characters (32 bytes).');
  }
  const ascii = new Uint8Array(deviceSecret.length);
  for (let i = 0; i < deviceSecret.length; i++) ascii[i] = deviceSecret.charCodeAt(i);
  return base64url(await crypto.digestSha256(ascii));
}

/**
 * A fresh device secret for one magic-link request (32 bytes from the CSPRNG, base64url) and its
 * `device_binding` ({@link magicLinkDeviceBinding}).
 */
export async function createMagicLinkDeviceBinding(crypto: CryptoProvider): Promise<{ deviceSecret: string; deviceBinding: string }> {
  const bytes = await crypto.getRandomBytes(32);
  if (bytes.length !== 32) {
    throw new Error('CryptoProvider.getRandomBytes returned wrong length (expected 32).');
  }
  const deviceSecret = base64url(bytes);
  return { deviceSecret, deviceBinding: await magicLinkDeviceBinding(crypto, deviceSecret) };
}

/** A pending request older than this is refused; ask for a new link. */
export const MAGIC_LINK_PENDING_MAX_AGE_MS = 15 * 60 * 1000;

export type RequestMagicLinkResult =
  | { ok: true; pending: MagicLinkPendingRequest }
  | { ok: false; error: AuthError };

export function normalizeMagicLinkEmail(email: string): string {
  return email.normalize('NFC').trim().toLowerCase();
}

/**
 * Asks for a magic link bound to this device: a fresh device secret is generated, its hash goes with
 * the request (`device_binding`), and the secret comes back in `pending` for {@link verifyMagicLink}.
 */
export async function requestMagicLink(input: RequestMagicLinkInput): Promise<RequestMagicLinkResult> {
  const { deviceSecret, deviceBinding } = await createMagicLinkDeviceBinding(input.crypto);
  const result = await postNoContent(input.http, `${input.baseUrl}/v1/auth/magic-link`, input.clientId, {
    email: input.email,
    device_binding: deviceBinding,
  });
  if (!result.ok) return result;
  return { ok: true, pending: { email: normalizeMagicLinkEmail(input.email), requestedAt: Date.now(), deviceSecret } };
}

export interface VerifyMagicLinkInput {
  http: HttpClient;
  baseUrl: string;
  clientId: string;
  token: string;
  /** The record {@link requestMagicLink} returned on this device; `null` when it asked for no link. */
  pending: MagicLinkPendingRequest | null;
  /** The id of the user signed in on this device, if any. */
  signedInUserId?: string | null;
  /**
   * Asked when the link signs in a different account than the one signed in on this device. Resolve
   * `true` to switch accounts; without it, or on `false`, the link is refused.
   */
  confirmAccountSwitch?: (to: UserResource) => boolean | Promise<boolean>;
  /** Presents the access token on the logout of a session the link produced and the SDK refuses (see {@link TokenPresenter}). */
  presentToken: TokenPresenter;
}

function magicLinkRefused(
  reason: 'not_requested' | 'request_expired' | 'other_account' | 'account_switch_declined',
  message: string,
): { ok: false; error: AuthError } {
  return { ok: false, error: { code: 'MAGIC_LINK_REFUSED', reason, message } };
}

/**
 * Why a magic link must not be verified on this device before it is sent to the server, or `null`
 * when it may be.
 */
export function magicLinkRequestRefusal(pending: MagicLinkPendingRequest | null, now = Date.now()): { ok: false; error: AuthError } | null {
  if (!pending || typeof pending.deviceSecret !== 'string' || !MAGIC_LINK_DEVICE_VALUE.test(pending.deviceSecret)) {
    return magicLinkRefused('not_requested', 'This device did not ask for a sign-in link. Ask for a new link.');
  }
  const age = now - pending.requestedAt;
  if (!(age >= 0 && age <= MAGIC_LINK_PENDING_MAX_AGE_MS)) {
    return magicLinkRefused('request_expired', 'The sign-in link request on this device has expired. Ask for a new link.');
  }
  return null;
}

/**
 * Why the session a magic link produced must not be kept, or `null` when it may be: it is for
 * another address than the one requested, or it would replace a different signed-in account without
 * the app's confirmation.
 */
async function magicLinkAccountRefusal(input: {
  accessToken: string;
  pending: MagicLinkPendingRequest;
  signedInUserId?: string | null;
  confirmAccountSwitch?: (to: UserResource) => boolean | Promise<boolean>;
}): Promise<{ ok: false; error: AuthError } | null> {
  const user = decodeUser(input.accessToken);
  if (!user || normalizeMagicLinkEmail(user.email) !== input.pending.email) {
    return magicLinkRefused('other_account', 'The sign-in link is for a different account than the one requested on this device.');
  }
  if (input.signedInUserId && input.signedInUserId !== user.id) {
    const confirmed = input.confirmAccountSwitch ? await input.confirmAccountSwitch(user) : false;
    if (confirmed !== true) {
      return magicLinkRefused('account_switch_declined', 'The sign-in link is for a different account than the one signed in.');
    }
  }
  return null;
}

/**
 * Builds the headers that present `accessToken` on ONE request: `Authorization`, and for a DPoP-bound
 * token the `DPoP` proof for exactly this `method` and `url` with the token's `ath` (RFC 9449 section 4.2).
 * A Bearer app returns `{ Authorization: 'Bearer <token>' }`. It rejects when the headers cannot be
 * built; the request is then not sent.
 */
export type TokenPresenter = (accessToken: string, method: string, url: string) => Promise<Record<string, string>>;

/**
 * Ends a first-party session the SDK refused to keep (`POST /v1/auth/logout`); best effort. Returns the
 * reason when the request was NOT sent because its headers could not be built (a bound token is never
 * sent as Bearer); a request that was sent and failed is not reported, as before.
 */
export async function endRefusedSession(http: HttpClient, baseUrl: string, accessToken: string, presentToken: TokenPresenter): Promise<string | undefined> {
  const url = `${baseUrl}/v1/auth/logout`;
  let headers: Record<string, string>;
  try {
    headers = await presentToken(accessToken, 'POST', url);
  } catch (err) {
    return err instanceof Error ? err.message : 'the logout could not be authorized';
  }
  try {
    await http.fetch(url, { method: 'POST', headers });
  } catch {
  }
  return undefined;
}

/**
 * What a session produced by a magic link (directly, or after its second factor) is checked against
 * before it is kept: the record of the request on this device, the signed-in user, and the app's
 * answer to an account switch.
 */
export interface MagicLinkSessionCheck {
  baseUrl: string;
  /** Presents the refused session's access token on its logout (see {@link TokenPresenter}). */
  presentToken: TokenPresenter;
  pending: MagicLinkPendingRequest;
  signedInUserId?: string | null;
  confirmAccountSwitch?: (to: UserResource) => boolean | Promise<boolean>;
}

/**
 * Checks the session a magic link produced ({@link MagicLinkSessionCheck}); on a refusal ends that
 * session (`POST /v1/auth/logout` with its access token) and returns the `MAGIC_LINK_REFUSED` error,
 * otherwise `null`.
 */
export async function checkMagicLinkSession(
  http: HttpClient,
  accessToken: string,
  check: MagicLinkSessionCheck,
): Promise<{ ok: false; error: AuthError } | null> {
  const refusal = await magicLinkAccountRefusal({
    accessToken,
    pending: check.pending,
    signedInUserId: check.signedInUserId,
    confirmAccountSwitch: check.confirmAccountSwitch,
  });
  if (!refusal) return null;
  const notEnded = await endRefusedSession(http, check.baseUrl, accessToken, check.presentToken);
  return notEnded === undefined || refusal.error.code !== 'MAGIC_LINK_REFUSED'
    ? refusal
    : { ok: false, error: { ...refusal.error, sessionNotEnded: notEnded } };
}

/**
 * `mfa`: the account has a second factor — verify it with the challenge token. From a magic link it
 * carries `magicLink`, the request record: pass it to `verifyTotp` so the account is checked after
 * the second factor too.
 * `linkResent` (magic link only): the link was opened by an automated mail scanner, so it was not
 * used for sign-in and a new link was e-mailed — not an error; tell the user to check their inbox.
 */
export type VerifyResult =
  | { ok: true; tokens: OAuthTokenResponse }
  | { ok: true; oauthCode: string; redirectUri: string; codeVerifier?: string }
  | { ok: false; error: AuthError }
  | { ok: false; mfa: { challengeToken: string; expiresIn: number; magicLink?: MagicLinkPendingRequest } }
  | { ok: false; linkResent: true };

/**
 * Verifies a magic link — only when this device asked for it ({@link MagicLinkPendingRequest}), only
 * for the address it was asked for, and never replacing a different signed-in account unless
 * `confirmAccountSwitch` agrees. A refusal is an `AuthError` with code `MAGIC_LINK_REFUSED`; a
 * session refused after the server created it is ended.
 */
export async function verifyMagicLink(input: VerifyMagicLinkInput): Promise<VerifyResult> {
  const pending = input.pending;
  const early = magicLinkRequestRefusal(pending);
  if (early || !pending) return early ?? magicLinkRefused('not_requested', 'This device did not ask for a sign-in link.');
  const result = await postAuthVerify(input.http, `${input.baseUrl}/v1/auth/magic-link/verify`, input.clientId, {
    token: input.token,
    device_secret: pending.deviceSecret,
  });
  if (result.ok && 'oauthCode' in result) {
    return magicLinkRefused('not_requested', 'This device did not ask for this sign-in link.');
  }
  if (!result.ok && 'mfa' in result) {
    return { ok: false, mfa: { ...result.mfa, magicLink: pending } };
  }
  if (result.ok && 'tokens' in result) {
    const refusal = await checkMagicLinkSession(input.http, result.tokens.access_token, {
      baseUrl: input.baseUrl,
      presentToken: input.presentToken,
      pending,
      signedInUserId: input.signedInUserId,
      confirmAccountSwitch: input.confirmAccountSwitch,
    });
    if (refusal) return refusal;
  }
  return result;
}

export interface RequestEmailOtpInput {
  http: HttpClient;
  baseUrl: string;
  clientId: string;
  email: string;
  mode?: 'login' | 'login_or_create';
}

/**
 * `challenge`: the handle of this request. Keep it until the code is entered and pass it to {@link verifyEmailOtp}: a code is
 * checked only together with the handle of the request that sent it, so only the device that asked can use it. The answer is
 * the same whether or not the address has an account. Keep it in memory, never in a URL or a log.
 */
export type RequestEmailOtpResult =
  | { ok: true; challenge: string }
  | { ok: false; error: AuthError };

export async function requestEmailOtp(input: RequestEmailOtpInput): Promise<RequestEmailOtpResult> {
  const result = await postJson(input.http, `${input.baseUrl}/v1/auth/email-otp`, input.clientId, {
    email: input.email,
    mode: input.mode ?? 'login',
  });
  if (!result.ok) return result;
  const challenge = result.data['challenge'];
  if (typeof challenge !== 'string' || challenge.length === 0) {
    return { ok: false, error: { code: 'SIGN_IN_FAILED', message: 'The answer to the code request has no challenge' } };
  }
  return { ok: true, challenge };
}

export interface VerifyEmailOtpInput {
  http: HttpClient;
  baseUrl: string;
  clientId: string;
  email: string;
  code: string;
  /** What {@link requestEmailOtp} returned for the request that sent this code. */
  challenge: string;
}

export async function verifyEmailOtp(input: VerifyEmailOtpInput): Promise<VerifyResult> {
  return postAuthVerify(input.http, `${input.baseUrl}/v1/auth/email-otp/verify`, input.clientId, {
    email: input.email,
    code: input.code,
    challenge: input.challenge,
  });
}

export interface RegisterInput extends BotChallengeOptions {
  http: HttpClient;
  baseUrl: string;
  clientId: string;
  email: string;
  password: string;
  /** The user ticked the consent to the tenant's terms and privacy policy. The API refuses a registration without it. */
  consent: boolean;
}

/**
 * `signupBinding` — the value the device or browser that registered keeps and sends back with the
 * verification token ({@link verifyEmail}): only then does the password chosen at registration survive
 * the first verification. Keep it for this flow only (a browser: `sessionStorage`; a native app: in
 * memory), never in persistent storage. When no link was mailed it is a random value of the same shape.
 */
export type RegisterFlowResult =
  | { ok: true; signupBinding?: string }
  | { ok: false; error: AuthError };

export async function register(input: RegisterInput): Promise<RegisterFlowResult> {
  const turnstileToken = await resolveBotChallengeToken(input, 'register');
  const result = await postJson(input.http, `${input.baseUrl}/v1/auth/register`, input.clientId, {
    email: input.email,
    password: input.password,
    consent: input.consent,
    ...(turnstileToken ? { turnstile_token: turnstileToken } : {}),
  });
  if (!result.ok) return result;
  const signupBinding = bindingOf(result.data);
  return signupBinding ? { ok: true, signupBinding } : { ok: true };
}

export interface SignInWithPasswordInput extends BotChallengeOptions {
  http: HttpClient;
  baseUrl: string;
  clientId: string;
  email: string;
  password: string;
}

/**
 * `mfa`: the account has a second factor — verify it with the challenge token (`verifyMfaLogin`).
 * `mfaSetupRequired`: the tenant requires a second factor the account has not set up; it may still
 * sign in until `graceDeadlineAt`, through a flow that enrols one.
 */
export type SignInWithPasswordResult =
  | { ok: true; tokens: OAuthTokenResponse }
  | { ok: false; mfa: { challengeToken: string; expiresIn: number } }
  | { ok: false; mfaSetupRequired: { graceDeadlineAt: string } }
  | { ok: false; error: AuthError };

/** Email + password sign-in (`POST /v1/auth/login`). */
export async function signInWithPassword(input: SignInWithPasswordInput): Promise<SignInWithPasswordResult> {
  const turnstileToken = await resolveBotChallengeToken(input, 'login');
  const result = await postJson(input.http, `${input.baseUrl}/v1/auth/login`, input.clientId, {
    email: input.email,
    password: input.password,
    ...(turnstileToken ? { turnstile_token: turnstileToken } : {}),
  });
  if (!result.ok) return result;
  const data = result.data;
  if (data['next_step'] === 'mfa_verify') {
    const challengeToken = data['mfa_challenge_token'];
    if (typeof challengeToken !== 'string' || challengeToken.length === 0) {
      return { ok: false, error: { code: 'SIGN_IN_FAILED', message: 'MFA challenge token missing from response' } };
    }
    return {
      ok: false,
      mfa: { challengeToken, expiresIn: typeof data['expires_in'] === 'number' ? data['expires_in'] : 300 },
    };
  }
  if (data['next_step'] === 'mfa_setup_required') {
    return {
      ok: false,
      mfaSetupRequired: { graceDeadlineAt: typeof data['grace_deadline_at'] === 'string' ? data['grace_deadline_at'] : '' },
    };
  }
  const accessToken = data['access_token'];
  if (typeof accessToken !== 'string' || accessToken.length === 0 || typeof data['expires_in'] !== 'number' || typeof data['token_type'] !== 'string') {
    return { ok: false, error: { code: 'SIGN_IN_FAILED', message: 'login response did not match the expected shape' } };
  }
  const refreshToken = data['refresh_token'];
  return {
    ok: true,
    tokens: {
      access_token: accessToken,
      token_type: data['token_type'],
      expires_in: data['expires_in'],
      ...(typeof refreshToken === 'string' && refreshToken.length > 0 ? { refresh_token: refreshToken } : {}),
    },
  };
}

export interface ForgotPasswordInput extends BotChallengeOptions {
  http: HttpClient;
  baseUrl: string;
  clientId: string;
  email: string;
}

/**
 * Asks for a password-reset e-mail (`POST /v1/auth/forgot-password`). The answer is the same whether
 * or not an account exists for the address; an error means the request itself was refused.
 */
export async function forgotPassword(input: ForgotPasswordInput): Promise<RequestResult> {
  const turnstileToken = await resolveBotChallengeToken(input, 'reset');
  return postNoContent(input.http, `${input.baseUrl}/v1/auth/forgot-password`, input.clientId, {
    email: input.email,
    ...(turnstileToken ? { turnstile_token: turnstileToken } : {}),
  });
}

export interface VerifyEmailInput {
  http: HttpClient;
  baseUrl: string;
  clientId: string;
  /** The token from the verification link. */
  token: string;
  /** Every binding kept since {@link register} and each {@link resendVerification} on this device (at most 5, newest last). */
  signupBindings?: readonly string[];
}

/**
 * `credentialsReset` — the verification was the first proof of the address and carried no matching
 * `signupBinding` (another tab, browser or device): every credential set before it ended, the
 * registration password included. Tell the user and send them to set a password (forgot password).
 */
export type VerifyEmailResult =
  | { ok: true; email?: string; alreadyVerified: boolean; credentialsReset: boolean }
  | { ok: false; error: AuthError };

export async function verifyEmail(input: VerifyEmailInput): Promise<VerifyEmailResult> {
  const result = await postJson(input.http, `${input.baseUrl}/v1/auth/verify-email`, input.clientId, {
    token: input.token,
    ...(input.signupBindings && input.signupBindings.length > 0 ? { signup_binding: [...input.signupBindings] } : {}),
  });
  if (!result.ok) return result;
  const email = typeof result.data['email'] === 'string' ? result.data['email'] : undefined;
  return {
    ok: true,
    ...(email ? { email } : {}),
    alreadyVerified: result.data['already_verified'] === true,
    credentialsReset: result.data['credentials_reset'] === true,
  };
}

export interface ResendVerificationInput {
  http: HttpClient;
  baseUrl: string;
  clientId: string;
  email: string;
  /** The bindings kept on this device; the answer then carries the binding of the new link. */
  signupBindings?: readonly string[];
}

/**
 * `signupBinding` is ADDED to the kept list (the new link's, or a decoy of the same shape — indistinguishable, so never
 * put in place of an earlier link's binding, which may still be the one clicked). Keep at most the 5 newest.
 */
export async function resendVerification(input: ResendVerificationInput): Promise<RegisterFlowResult> {
  const result = await postJson(input.http, `${input.baseUrl}/v1/auth/resend-verification`, input.clientId, {
    email: input.email,
    ...(input.signupBindings && input.signupBindings.length > 0 ? { signup_binding: [...input.signupBindings] } : {}),
  });
  if (!result.ok) return result;
  const signupBinding = bindingOf(result.data);
  return signupBinding ? { ok: true, signupBinding } : { ok: true };
}

const SIGNUP_BINDING_SHAPE = /^[0-9a-f]{64}$/;

function bindingOf(data: Record<string, unknown>): string | undefined {
  const value = data['signup_binding'];
  return typeof value === 'string' && SIGNUP_BINDING_SHAPE.test(value) ? value : undefined;
}

async function postJson(
  http: HttpClient,
  url: string,
  clientId: string,
  body: Record<string, unknown>,
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; error: AuthError }> {
  let response: Response;
  try {
    response = await http.fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-API-Key': clientId },
      body: JSON.stringify(body),
    });
  } catch (err) {
    return { ok: false, error: networkError(err instanceof Error ? err.message : 'fetch failed') };
  }
  if (!response.ok) {
    let parsed: { detail?: string; request_id?: string } = {};
    try { parsed = (await response.json()) as typeof parsed; } catch { }
    return { ok: false, error: parseAuthEndpointError(response.status, parsed, response.headers) };
  }
  try {
    const data = (await response.json()) as unknown;
    return { ok: true, data: data && typeof data === 'object' ? (data as Record<string, unknown>) : {} };
  } catch {
    return { ok: true, data: {} };
  }
}

async function postNoContent(http: HttpClient, url: string, clientId: string, body: Record<string, unknown>): Promise<RequestResult> {
  let response: Response;
  try {
    response = await http.fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-API-Key': clientId },
      body: JSON.stringify(body),
    });
  } catch (err) {
    return { ok: false, error: networkError(err instanceof Error ? err.message : 'fetch failed') };
  }
  if (!response.ok) {
    let parsed: { detail?: string; request_id?: string } = {};
    try { parsed = (await response.json()) as typeof parsed; } catch { }
    return { ok: false, error: parseAuthEndpointError(response.status, parsed, response.headers) };
  }
  return { ok: true };
}

async function postAuthVerify(http: HttpClient, url: string, clientId: string, body: Record<string, unknown>): Promise<VerifyResult> {
  let response: Response;
  try {
    response = await http.fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-API-Key': clientId },
      body: JSON.stringify(body),
    });
  } catch (err) {
    return { ok: false, error: networkError(err instanceof Error ? err.message : 'fetch failed') };
  }
  if (!response.ok) {
    let parsed: { detail?: string; request_id?: string } = {};
    try { parsed = (await response.json()) as typeof parsed; } catch { }
    return { ok: false, error: parseAuthEndpointError(response.status, parsed, response.headers) };
  }
  let data: Record<string, unknown>;
  try {
    data = (await response.json()) as Record<string, unknown>;
  } catch {
    return { ok: false, error: { code: 'SIGN_IN_FAILED', message: 'verify response not JSON' } };
  }
  if (data['next_step'] === 'mfa_verify') {
    const challengeToken = data['mfa_challenge_token'];
    if (typeof challengeToken !== 'string' || challengeToken.length === 0) {
      return { ok: false, error: { code: 'SIGN_IN_FAILED', message: 'MFA challenge token missing from verify response' } };
    }
    return {
      ok: false,
      mfa: {
        challengeToken,
        expiresIn: typeof data['expires_in'] === 'number' ? data['expires_in'] : 300,
      },
    };
  }
  if (data['next_step'] === 'link_resent') {
    return { ok: false, linkResent: true };
  }
  if (data['next_step'] === 'oauth_code') {
    const code = data['authorization_code'];
    const redirectUri = data['redirect_uri'];
    if (typeof code === 'string' && code.length > 0 && typeof redirectUri === 'string') {
      return { ok: true, oauthCode: code, redirectUri };
    }
    return { ok: false, error: { code: 'SIGN_IN_FAILED', message: 'authorization code missing from verify response' } };
  }
  if (typeof data['access_token'] === 'string' && typeof data['expires_in'] === 'number') {
    return { ok: true, tokens: data as unknown as OAuthTokenResponse };
  }
  return { ok: false, error: { code: 'SIGN_IN_FAILED', message: 'verify response did not match any expected shape' } };
}
