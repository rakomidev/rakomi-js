/**
 * Magic-link request record — which link this app process asked for (address, time and the device secret the
 * server checks the link against), keyed by
 * publishable key. `useMagicLink().verify` refuses a link without it, so a link someone else sent
 * cannot sign the user in (to the sender's account). Like the sign-up binding it lives ONLY in memory,
 * never in persistent storage: it ends with the app process, and a link opened after a restart or on
 * another device is refused — the user asks for a new link there.
 */
import type { MagicLinkPendingRequest } from '@rakomi/sdk-core';

const pending = new Map<string, MagicLinkPendingRequest>();

export function keepMagicLinkRequest(publishableKey: string, request: MagicLinkPendingRequest): void {
  pending.set(publishableKey, request);
}

export function readMagicLinkRequest(publishableKey: string): MagicLinkPendingRequest | null {
  return pending.get(publishableKey) ?? null;
}

/** Forgets the record of one publishable key, or of every key when called without one. */
export function forgetMagicLinkRequest(publishableKey?: string): void {
  if (publishableKey === undefined) pending.clear();
  else pending.delete(publishableKey);
}

/**
 * A magic link answered with a second-factor challenge: the request record moves here, keyed by the
 * challenge token, so `useMfa().verifyTotp` checks the account after the second factor. One per key.
 */
const mfaBindings = new Map<string, { challengeToken: string; request: MagicLinkPendingRequest }>();

export function keepMagicLinkMfaBinding(publishableKey: string, challengeToken: string, request: MagicLinkPendingRequest): void {
  mfaBindings.set(publishableKey, { challengeToken, request });
}

export function readMagicLinkMfaBinding(publishableKey: string, challengeToken: string): MagicLinkPendingRequest | null {
  const b = mfaBindings.get(publishableKey);
  return b && b.challengeToken === challengeToken ? b.request : null;
}

/** Forgets the challenge binding of one publishable key, or of every key when called without one. */
export function forgetMagicLinkMfaBinding(publishableKey?: string): void {
  if (publishableKey === undefined) mfaBindings.clear();
  else mfaBindings.delete(publishableKey);
}
