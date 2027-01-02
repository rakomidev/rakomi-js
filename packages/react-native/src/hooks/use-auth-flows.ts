/**
 * Direct-auth hooks — (magic-link, email-OTP, register, verify-email, password sign-in, forgot-password).
 *
 * Bot challenge: when `useAuthConfig().config.botChallenge` is present, register, password sign-in and
 * forgot-password must carry a Cloudflare Turnstile token. This package renders no widget; pass a token
 * your app obtained (for example from a WebView hosting the Turnstile widget on one of the environment's
 * allowed redirect URI hosts) as `{ turnstileToken }` or `{ turnstileTokenProvider }`. A refusal is an
 * `AuthError` with code `BOT_CHALLENGE_FAILED`.
 *
 * Wraps `@rakomi/sdk-core` direct-auth helpers with `useRakomiContext` wiring so
 * consumers don't have to thread `http` / `baseUrl` / `clientId` themselves.
 *
 * On verify success:
 * - `tokens` variant → calls `submitOAuthTokens` (dispatches SIGN_IN_SUCCESS).
 * - `oauthCode` variant → caller is responsible for the code → token exchange (PKCE binding).
 * - `mfa` variant → caller drives MFA UI; SDK does not auto-dispatch MFA_REQUIRED here
 * (component layer owns that decision).
 * - `linkResent` variant (magic link) → the link was opened by a mail scanner and a new one was e-mailed;
 *   not an error, no `sign_in_failed` event — tell the user to check their inbox.
 */

'use client';

import {
  type AuthError,
  type BotChallengeOptions,
  forgotPassword as coreForgotPassword,
  register as coreRegister,
  type RegisterFlowResult,
  requestEmailOtp as coreRequestEmailOtp,
  requestMagicLink as coreRequestMagicLink,
  type RequestMagicLinkResult,
  type RequestResult,
  resendVerification as coreResendVerification,
  signInWithPassword as coreSignInWithPassword,
  type SignInWithPasswordResult,
  type UserResource,
  verifyEmail as coreVerifyEmail,
  verifyEmailOtp as coreVerifyEmailOtp,
  type VerifyEmailResult,
  verifyMagicLink as coreVerifyMagicLink,
  type VerifyResult,
  verifyTotp as coreVerifyTotp,
} from '@rakomi/sdk-core';

import { type SignInScope,useRakomiContext } from '../context.js';
import { presentIssuedToken } from '../internal/dpop-http.js';
import { forgetEmailOtpChallenge, keepEmailOtpChallenge, readEmailOtpChallenge } from '../internal/email-otp-challenge-memory.js';
import {
  forgetMagicLinkMfaBinding,
  forgetMagicLinkRequest,
  keepMagicLinkMfaBinding,
  keepMagicLinkRequest,
  readMagicLinkMfaBinding,
  readMagicLinkRequest,
} from '../internal/magic-link-request-memory.js';
import { forgetSignupBindings, keepSignupBinding, readSignupBindings } from '../internal/signup-binding-memory.js';

export interface VerifyMagicLinkOptions {
  /**
   * Asked when the link signs in a different account than the one signed in. Resolve `true` to
   * switch accounts; without it, or on `false`, the link is refused (`MAGIC_LINK_REFUSED`,
   * `account_switch_declined`).
   */
  confirmAccountSwitch?: (to: UserResource) => boolean | Promise<boolean>;
}

export interface UseMagicLinkResult {
  /**
   * Asks for a link bound to this app: a fresh device secret (the adapter CSPRNG) whose SHA-256 goes with the
   * request; the record and the secret stay in memory for this app process and are forgotten once the link is used.
   */
  request: (email: string) => Promise<RequestMagicLinkResult>;
  /**
   * Verifies a link only when this app asked for it, for that address, and never replaces a
   * different signed-in account without `confirmAccountSwitch`; a refusal is `MAGIC_LINK_REFUSED`.
   */
  verify: (token: string, options?: VerifyMagicLinkOptions) => Promise<VerifyResult>;
}

export function useMagicLink(): UseMagicLinkResult {
  const ctx = useRakomiContext();
  return {
    request: async (email: string) => {
      ctx.events.push({ type: 'sign_in_attempted', severity: 'info', metadata: { method: 'magic_link' } });
      const result = await coreRequestMagicLink({ http: ctx.http, baseUrl: ctx.baseUrl, clientId: ctx.publishableKey, email, crypto: ctx.adapter.crypto });
      if (result.ok) keepMagicLinkRequest(ctx.publishableKey, result.pending);
      return result;
    },
    verify: async (token: string, options?: VerifyMagicLinkOptions) => {
      const pending = readMagicLinkRequest(ctx.publishableKey);
      const scope = ctx.beginSignIn();
      const result = dpopSignInOutcome(ctx, scope, await coreVerifyMagicLink({
        http: scope.http,
        baseUrl: ctx.baseUrl,
        clientId: ctx.publishableKey,
        token,
        pending,
        signedInUserId: ctx.user?.id ?? null,
        confirmAccountSwitch: options?.confirmAccountSwitch,
        presentToken: presentIssuedToken(ctx.dpopSession, ctx.adapter.crypto),
      }));
      if (!result.ok && 'linkResent' in result && pending) {
        keepMagicLinkRequest(ctx.publishableKey, { ...pending, requestedAt: Date.now() });
      }
      if (!result.ok && 'mfa' in result && result.mfa.magicLink) {
        forgetMagicLinkRequest(ctx.publishableKey);
        keepMagicLinkMfaBinding(ctx.publishableKey, result.mfa.challengeToken, result.mfa.magicLink);
      }
      if (result.ok && 'tokens' in result) {
        forgetMagicLinkRequest(ctx.publishableKey);
        const nonce = await ctx.beginAuthFlow();
        const stored = await ctx.submitOAuthTokens(result.tokens, nonce);
        if (!stored.ok) return { ok: false, error: stored.error };
      } else if (!result.ok && 'error' in result) {
        emitError(ctx.events, result.error);
      }
      return result;
    },
  };
}

export interface UseEmailOtpResult {
  request: (email: string, mode?: 'login' | 'login_or_create') => Promise<RequestResult>;
  /** Checks the code of the last `request` for this address on this device; without one it answers with an error and sends nothing. */
  verify: (email: string, code: string) => Promise<VerifyResult>;
}

export function useEmailOtp(): UseEmailOtpResult {
  const ctx = useRakomiContext();
  return {
    request: async (email, mode) => {
      ctx.events.push({ type: 'sign_in_attempted', severity: 'info', metadata: { method: 'email_otp', mode } });
      const result = await coreRequestEmailOtp({ http: ctx.http, baseUrl: ctx.baseUrl, clientId: ctx.publishableKey, email, mode });
      if (!result.ok) return result;
      keepEmailOtpChallenge(ctx.publishableKey, email, result.challenge);
      return { ok: true };
    },
    verify: async (email, code) => {
      const challenge = readEmailOtpChallenge(ctx.publishableKey, email);
      if (challenge === null) {
        return { ok: false, error: { code: 'SIGN_IN_FAILED', message: 'This device did not ask for a code for this address. Request a code first.' } };
      }
      const scope = ctx.beginSignIn();
      const result = dpopSignInOutcome(ctx, scope, await coreVerifyEmailOtp({ http: scope.http, baseUrl: ctx.baseUrl, clientId: ctx.publishableKey, email, code, challenge }));
      if (result.ok && 'tokens' in result) {
        forgetEmailOtpChallenge(ctx.publishableKey);
        const nonce = await ctx.beginAuthFlow();
        const stored = await ctx.submitOAuthTokens(result.tokens, nonce);
        if (!stored.ok) return { ok: false, error: stored.error };
      } else if (!result.ok && 'error' in result) {
        emitError(ctx.events, result.error);
      }
      return result;
    },
  };
}

export interface UseRegisterResult {
  /** `consent`: the user accepted the tenant's terms and privacy policy (the API refuses a registration without it). The
   *  answer's signup binding is kept in memory for {@link useVerifyEmail} (never persisted). */
  register: (email: string, password: string, consent: boolean, options?: BotChallengeOptions) => Promise<RegisterFlowResult>;
  /** Resends the verification e-mail with the binding kept in memory, and keeps the new link's binding instead. */
  resendVerification: (email: string) => Promise<RegisterFlowResult>;
}

export function useRegister(): UseRegisterResult {
  const ctx = useRakomiContext();
  return {
    register: async (email, password, consent, options) => {
      ctx.events.push({ type: 'sign_in_attempted', severity: 'info', metadata: { method: 'register' } });
      const result = await coreRegister({ ...options, http: ctx.http, baseUrl: ctx.baseUrl, clientId: ctx.publishableKey, email, password, consent });
      if (result.ok) keepSignupBinding(ctx.publishableKey, result.signupBinding);
      return result;
    },
    resendVerification: async (email) => {
      const result = await coreResendVerification({
        http: ctx.http, baseUrl: ctx.baseUrl, clientId: ctx.publishableKey, email, signupBindings: readSignupBindings(ctx.publishableKey),
      });
      if (result.ok) keepSignupBinding(ctx.publishableKey, result.signupBinding);
      return result;
    },
  };
}

export interface UseVerifyEmailResult {
  /**
   * Verifies the token from the verification link with the binding kept in memory since `register` in this app process,
   * then forgets it. `credentialsReset: true` (the link was opened on another device, or after the app restarted) means
   * the registration password was removed: send the user to set a new one (forgot password).
   */
  verify: (token: string) => Promise<VerifyEmailResult>;
}

export function useVerifyEmail(): UseVerifyEmailResult {
  const ctx = useRakomiContext();
  return {
    verify: async (token) => {
      const result = await coreVerifyEmail({
        http: ctx.http, baseUrl: ctx.baseUrl, clientId: ctx.publishableKey, token, signupBindings: readSignupBindings(ctx.publishableKey),
      });
      if (result.ok) forgetSignupBindings(ctx.publishableKey);
      else emitError(ctx.events, result.error);
      return result;
    },
  };
}

export interface UsePasswordSignInResult {
  /**
   * Email + password sign-in. On `tokens` the session is stored; `mfa` / `mfaSetupRequired` are returned
   * for the app to drive (`useMfa`). `options`: the Turnstile token when the environment requires one.
   */
  signIn: (email: string, password: string, options?: BotChallengeOptions) => Promise<SignInWithPasswordResult>;
}

export function usePasswordSignIn(): UsePasswordSignInResult {
  const ctx = useRakomiContext();
  return {
    signIn: async (email, password, options) => {
      ctx.events.push({ type: 'sign_in_attempted', severity: 'info', metadata: { method: 'password' } });
      const scope = ctx.beginSignIn();
      const result = dpopSignInOutcome(ctx, scope, await coreSignInWithPassword({ ...options, http: scope.http, baseUrl: ctx.baseUrl, clientId: ctx.publishableKey, email, password }));
      if (result.ok) {
        const nonce = await ctx.beginAuthFlow();
        const stored = await ctx.submitOAuthTokens(result.tokens, nonce);
        if (!stored.ok) return { ok: false, error: stored.error };
      } else if ('error' in result) {
        emitError(ctx.events, result.error);
      }
      return result;
    },
  };
}

export interface UseForgotPasswordResult {
  /** Asks for a password-reset e-mail; the answer is the same whether or not the account exists. */
  request: (email: string, options?: BotChallengeOptions) => Promise<RequestResult>;
}

export function useForgotPassword(): UseForgotPasswordResult {
  const ctx = useRakomiContext();
  return {
    request: async (email, options) => coreForgotPassword({ ...options, http: ctx.http, baseUrl: ctx.baseUrl, clientId: ctx.publishableKey, email }),
  };
}

/**
 * A sign-in that failed because its DPoP proof could not be built is reported as that
 * (`INVALID_CONFIG` / `dpop_prover_unavailable`, the code `getToken` uses), not as the network failure
 * the HTTP layer saw; and a sign-in that did not yield a stored session leaves the DPoP state as it was.
 */
function dpopSignInOutcome<T extends { ok: boolean }>(ctx: ReturnType<typeof useRakomiContext>, scope: SignInScope, result: T): T {
  const proofFailed = scope.issuance !== undefined && ctx.dpopSession?.takeProofFailure(scope.issuance) === true;
  if (!(result.ok && 'tokens' in result) && scope.issuance !== undefined) ctx.dpopSession?.rollbackIssuance(scope.issuance);
  if (proofFailed && !result.ok) {
    return { ok: false, error: { code: 'INVALID_CONFIG', message: 'dpop_prover_unavailable' } satisfies AuthError } as unknown as T;
  }
  return result;
}

function emitError(events: ReturnType<typeof useRakomiContext>['events'], error: AuthError): void {
  events.push({ type: 'sign_in_failed', severity: 'warning', error });
}

export interface UseMfaResult {
  /**
   * Verify a TOTP code against the MFA challenge token surfaced by `verifyMagicLink`
   * or `verifyEmailOtp` when their result is the `mfa` variant.
   *
   * On success, server-issued tokens are submitted to the runtime and `SIGN_IN_SUCCESS`
   * is dispatched. On failure, returns the error so the caller can surface it in UI.
   *
   * A challenge from `useMagicLink().verify` keeps that link's checks: the session is kept only for
   * the address this app asked the link for, and never replaces a different signed-in account unless
   * `options.confirmAccountSwitch` resolves `true` (`MAGIC_LINK_REFUSED` otherwise).
   */
  verifyTotp: (challengeToken: string, code: string, endpoint?: string, options?: VerifyMagicLinkOptions) => Promise<{ ok: true } | { ok: false; error: AuthError }>;
}

export function useMfa(): UseMfaResult {
  const ctx = useRakomiContext();
  return {
    verifyTotp: async (challengeToken, code, endpoint, options) => {
      const url = endpoint ?? `${ctx.baseUrl}/v1/auth/mfa/verify-login`;
      const magicLinkRequest = readMagicLinkMfaBinding(ctx.publishableKey, challengeToken);
      const scope = ctx.beginSignIn();
      const result = dpopSignInOutcome(ctx, scope, await coreVerifyTotp({
        http: scope.http,
        endpoint: url,
        apiKey: ctx.publishableKey,
        challengeToken,
        code,
        ...(magicLinkRequest && {
          magicLink: {
            baseUrl: ctx.baseUrl,
            presentToken: presentIssuedToken(ctx.dpopSession, ctx.adapter.crypto),
            pending: magicLinkRequest,
            signedInUserId: ctx.user?.id ?? null,
            confirmAccountSwitch: options?.confirmAccountSwitch,
          },
        }),
      }));
      if (magicLinkRequest && (result.ok || result.error.code === 'MAGIC_LINK_REFUSED')) forgetMagicLinkMfaBinding(ctx.publishableKey);
      if (result.ok) {
        const nonce = await ctx.beginAuthFlow();
        const stored = await ctx.submitOAuthTokens({
          access_token: result.tokens.access_token,
          token_type: result.tokens.token_type,
          expires_in: result.tokens.expires_in,
          refresh_token: result.tokens.refresh_token,
        }, nonce);
        if (!stored.ok) return { ok: false, error: stored.error };
        ctx.events.push({ type: 'signed_in', severity: 'info', metadata: { method: 'mfa_totp' } });
        return { ok: true };
      }
      emitError(ctx.events, result.error);
      return { ok: false, error: result.error };
    },
  };
}
