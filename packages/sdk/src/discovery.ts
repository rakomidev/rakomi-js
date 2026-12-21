/**
 * Resolve the `authorization_endpoint` a browser sign-in must target: the one the issuer's discovery
 * document names (RFC 8414 §2), never one built from the API base URL. The document's `issuer`
 * must equal the expected issuer exactly (RFC 8414 §3.3), and its endpoints must be https.
 */

import { resolveIssuerEndpoint } from './internal/issuer-endpoints.js';
import type { VerifyResult } from './types.js';

export interface ResolveAuthorizationEndpointOptions {
  /**
   * Where a platform issuer's discovery document is fetched from: the API host your client uses.
   * Ignored for any other issuer (a custom domain serves its own document).
   */
  baseUrl?: string;
}

/**
 * The `authorization_endpoint` of `issuer`, read from its discovery document. Pass it as
 * {@link AuthorizeUrlOptions.authorizationEndpoint} to {@link buildAuthorizeUrl}. Never throws:
 * `oauth/discovery_unavailable` when the document cannot be read, `oauth/discovery_untrusted` when
 * it names another issuer or a non-https endpoint, `oauth/endpoint_missing` when it names no
 * authorization endpoint, `config/missing_issuer` without an issuer. A trusted document is kept for
 * an hour.
 */
export async function resolveAuthorizationEndpoint(
  issuer: string,
  options: ResolveAuthorizationEndpointOptions = {},
): Promise<VerifyResult<string>> {
  return resolveIssuerEndpoint(issuer, options.baseUrl, 'authorization_endpoint');
}

/**
 * The RFC 7009 `revocation_endpoint` of `issuer`, read from its discovery document; it must be on
 * the origin the document was read from (the client's credentials go there), otherwise the
 * document is refused (`oauth/discovery_untrusted`). Same answers and caching as {@link resolveAuthorizationEndpoint}.
 */
export async function resolveRevocationEndpoint(
  issuer: string,
  options: ResolveAuthorizationEndpointOptions = {},
): Promise<VerifyResult<string>> {
  return resolveIssuerEndpoint(issuer, options.baseUrl, 'revocation_endpoint');
}
