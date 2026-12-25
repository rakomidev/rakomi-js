import type { IssuerMetadataSource } from './sign-out.js';

/** Why an authorization response's `iss` (RFC 9207) refuses it. */
export type CallbackIssFailure = 'iss_duplicate' | 'iss_mismatch' | 'iss_missing';

/** `code` or `state` given more than once in an authorization response (RFC 6749 §3.1). */
export type CallbackRepeatFailure = 'code_duplicate' | 'state_duplicate';

/** RFC 6749 §3.1: a response parameter comes once. Two values: which one the response means is not decidable. */
export function callbackRepeatFailure(params: URLSearchParams): CallbackRepeatFailure | undefined {
  if (params.getAll('state').length > 1) return 'state_duplicate';
  return params.getAll('code').length > 1 ? 'code_duplicate' : undefined;
}

/**
 * RFC 9207 §2.4 on an authorization response: an `iss` must equal the configured issuer (simple
 * string comparison, RFC 8414 §3.3), and a response without one is refused when the issuer's
 * discovery document announces `authorization_response_iss_parameter_supported`, or cannot be read
 * or names another issuer, or there is no source for it (fail closed). `undefined` when the
 * response may be used.
 */
export async function callbackIssFailure(
  issValues: readonly string[],
  issuer: string,
  metadata: IssuerMetadataSource | undefined,
): Promise<CallbackIssFailure | undefined> {
  if (issValues.length > 1) return 'iss_duplicate';
  if (issValues.length === 1) return issValues[0] === issuer ? undefined : 'iss_mismatch';
  if (metadata === undefined) return 'iss_missing';
  return (await metadata.issParameterRequired()) ? 'iss_missing' : undefined;
}
