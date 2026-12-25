/**
 * Resolve the `authorization_endpoint` a browser sign-in must target: the one the issuer's discovery
 * document names (RFC 8414 §2), never one built from the API base URL. The document's `issuer`
 * must equal the expected issuer exactly (RFC 8414 §3.3), and its endpoints must be https.
 */

import { type DiscoveryRequestOptions, resolveIssuerEndpoint } from './internal/issuer-endpoints.js';
import type { VerifyResult } from './types.js';

export interface ResolveAuthorizationEndpointOptions {
  /**
   * Where a platform issuer's discovery document is fetched from: the API host your client uses.
   * Ignored for any other issuer (a custom domain serves its own document).
   */
  baseUrl?: string;
  /**
   * Time limit of the discovery read in milliseconds, both well-known URLs, connection, response and
   * body included (default: 5 000; an unusable value such as 0, NaN or one out of range uses the
   * default). On expiry the result is `oauth/discovery_unavailable`.
   */
  timeoutMs?: number;
  /**
   * Cancels the discovery read; the result is `oauth/discovery_unavailable`. A trusted document
   * already kept is returned without a request, so a cancelled signal does not refuse it.
   */
  signal?: AbortSignal;
  /** The `fetch` the discovery read is sent with (a proxy agent, instrumentation, tests). Default: the global `fetch`. */
  fetch?: typeof globalThis.fetch;
}

function discoveryRequestOf(options: ResolveAuthorizationEndpointOptions): DiscoveryRequestOptions {
  return {
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    ...(options.signal !== undefined ? { signal: options.signal } : {}),
    ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
  };
}

/**
 * The `authorization_endpoint` of `issuer`, read from its discovery document. Pass it as
 * {@link AuthorizeUrlOptions.authorizationEndpoint} to {@link buildAuthorizeUrl}. Never throws:
 * `oauth/discovery_unavailable` when the document cannot be read, `oauth/discovery_untrusted` when
 * it names another issuer or a non-https endpoint, `oauth/endpoint_missing` when it names no
 * authorization endpoint, `config/missing_issuer` without an issuer. A trusted document is kept for
 * an hour. `timeoutMs` (default 5 000) bounds the read, `signal` cancels it and `fetch` sends it; a
 * call with any of them reads on its own, and a failure of a read it cut short is not kept. A document
 * read with `fetch` is kept for calls with the same `fetch` only.
 */
export async function resolveAuthorizationEndpoint(
  issuer: string,
  options: ResolveAuthorizationEndpointOptions = {},
): Promise<VerifyResult<string>> {
  return resolveIssuerEndpoint(issuer, options.baseUrl, 'authorization_endpoint', discoveryRequestOf(options));
}

/**
 * The RFC 7009 `revocation_endpoint` of `issuer`, read from its discovery document; it must be on
 * the origin the document was read from (the client's credentials go there), otherwise the
 * document is refused (`oauth/discovery_untrusted`). Same answers, options and caching as
 * {@link resolveAuthorizationEndpoint}. To revoke a token there, use {@link revokeToken}.
 */
export async function resolveRevocationEndpoint(
  issuer: string,
  options: ResolveAuthorizationEndpointOptions = {},
): Promise<VerifyResult<string>> {
  return resolveIssuerEndpoint(issuer, options.baseUrl, 'revocation_endpoint', discoveryRequestOf(options));
}
