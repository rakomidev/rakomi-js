/**
 * The handle of the last e-mail code this app instance asked for, per publishable key. In memory only: it is needed to check the
 * code and is worth nothing after it. A restarted app asks for a new code.
 */
const asked = new Map<string, { email: string; challenge: string }>();

const normalized = (email: string): string => email.normalize('NFC').trim().toLowerCase();

export function keepEmailOtpChallenge(publishableKey: string, email: string, challenge: string): void {
  asked.set(publishableKey, { email: normalized(email), challenge });
}

export function readEmailOtpChallenge(publishableKey: string, email: string): string | null {
  const last = asked.get(publishableKey);
  return last !== undefined && last.email === normalized(email) ? last.challenge : null;
}

/** Forgets the handle of one publishable key, or of every key when called without one. */
export function forgetEmailOtpChallenge(publishableKey?: string): void {
  if (publishableKey === undefined) asked.clear();
  else asked.delete(publishableKey);
}
