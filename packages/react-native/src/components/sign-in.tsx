/**
 * `<SignIn />` — RN port. **Preview:** `@rakomi/react-native` is a pre-1.0 preview package — see the
 * package README for the full "what's wired today" boundary.
 *
 * Renders a sign-in flow using ONLY RN primitives (`<View>`, `<Text>`, `<Pressable>`) — no HTML.
 * Supports the social provider list (Google, GitHub, …) via `startSocialSignIn`. The second factor
 * of an account with MFA (TOTP) is asked on the hosted login, in the system browser, before the
 * authorization code is issued, so this component has no MFA step of its own.
 *
 * There is no email/password field in this component — direct email+password sign-in is not wired in
 * the current release. Use `useRegister()` for account creation, or one of the other working sign-in
 * paths (magic link, email OTP, passkeys).
 *
 * Accessibility:
 * - Every interactive element has `accessibilityLabel` + `accessibilityRole`.
 * - i18n keys come from `useRakomiContext.translate`.
 * - `branding`/`theme` props supported.
 */

'use client';

import { type ReactNode,useState } from 'react';

import { type AuthError } from '@rakomi/sdk-core';

import { useRakomiContext } from '../context.js';
import { loadRnPrimitives as loadRn } from '../internal/rn-primitives.js';
import { startSocialSignIn } from '../oauth/social-auth.js';

export interface SignInProps {
  /**
   * Full authorization-endpoint URL to open the system browser to. Default: the
   * `authorization_endpoint` of the issuer's discovery document (`RakomiProvider issuer`), which
   * must name that issuer and be https. When it cannot be read or trusted the sign-in fails before
   * the browser opens; nothing is built from `baseUrl`.
   */
  authorizationEndpoint?: string;
  /**
   * RFC 6749 §3.2 token endpoint used for the PKCE code→token exchange. Default: the
   * `token_endpoint` of the issuer's discovery document.
   */
  tokenEndpoint?: string;
  /** Social providers to render. Default: ['google']. */
  providers?: string[];
  /** OAuth scope. Default `openid profile email`. */
  scope?: string;
  /** Customize the rendered title. */
  title?: string;
  /** RN style prop. */
  style?: any;
}

type Step =
  | { kind: 'methods' }
  | { kind: 'error'; error: AuthError }
  | { kind: 'success' };

export function SignIn(props: SignInProps): ReactNode {
  const ctx = useRakomiContext();
  const { View, Text, Pressable } = loadRn();
  const [step, setStep] = useState<Step>({ kind: 'methods' });
  const [busy, setBusy] = useState(false);

  const providers = props.providers ?? ['google'];

  async function onProviderPress(provider: string) {
    if (busy) return;
    setBusy(true);
    ctx.events.push({ type: 'sign_in_attempted', severity: 'info', metadata: { provider } });

    const outcome = await startSocialSignIn({
      adapter: ctx.adapter,
      http: ctx.http,
      ...(props.authorizationEndpoint !== undefined ? { authorizationEndpoint: props.authorizationEndpoint } : {}),
      ...(props.tokenEndpoint !== undefined ? { tokenEndpoint: props.tokenEndpoint } : {}),
      clientId: ctx.publishableKey,
      redirectUri: ctx.redirectUri,
      expectedIssuer: ctx.issuer,
      provider,
      scope: props.scope ?? 'openid profile email',
      preferEphemeralSession: ctx.browserPreferEphemeralSession,
      ...(ctx.dpopSession ? { dpopSession: ctx.dpopSession } : {}),
    });
    if (outcome.ok) {
      const stored = await ctx.submitOAuthTokens(outcome.tokens, await ctx.beginAuthFlow(), { browserSignIn: true });
      if (stored.ok) {
        ctx.events.push({ type: 'signed_in', severity: 'info' });
        setStep({ kind: 'success' });
      } else {
        ctx.events.push({ type: 'sign_in_failed', severity: 'warning', error: stored.error });
        setStep({ kind: 'error', error: stored.error });
      }
    } else {
      ctx.events.push({ type: 'sign_in_failed', severity: 'warning', error: outcome.error });
      setStep({ kind: 'error', error: outcome.error });
    }
    setBusy(false);
  }

  if (step.kind === 'success') {
    return (
      <View style={props.style} accessibilityRole="alert">
        <Text accessibilityLabel={ctx.translate('common.continue')}>{ctx.translate('common.continue')}</Text>
      </View>
    );
  }

  return (
    <View style={props.style}>
      <Text accessibilityRole="header">{props.title ?? ctx.translate('signin.title')}</Text>
      {providers.map((provider) => (
        <Pressable
          key={provider}
          accessibilityRole="button"
          accessibilityLabel={`Sign in with ${provider}`}
          onPress={() => onProviderPress(provider)}
          disabled={busy}
        >
          <Text>Sign in with {provider}</Text>
        </Pressable>
      ))}
      {step.kind === 'error' ? (
        <Text accessibilityRole="alert" accessibilityLabel={ctx.translate('common.error.unknown')}>
          {('description' in step.error ? step.error.description : 'message' in step.error ? step.error.message : ctx.translate('common.error.unknown'))}
        </Text>
      ) : null}
    </View>
  );
}
