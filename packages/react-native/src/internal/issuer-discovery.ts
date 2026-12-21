/**
 * Reading the issuer's discovery document (RFC 8414, then the OpenID Connect form), shared by the
 * browser sign-in, the token refresh and sign-out. An endpoint the SDK calls is always one this
 * document names, never one built from the API base URL.
 */

import type { AuthError, HttpClient } from '@rakomi/sdk-core';

import { isHttpsOrLocalhost } from './https-endpoint.js';

export const DISCOVERY_UNAVAILABLE: AuthError = { code: 'NETWORK_ERROR', message: 'discovery_unavailable' };
export const DISCOVERY_UNTRUSTED: AuthError = { code: 'INVALID_CONFIG', message: 'discovery_untrusted' };

/** The endpoints of the document the SDK may call. */
export type DiscoveryEndpointName = 'authorization_endpoint' | 'token_endpoint' | 'revocation_endpoint' | 'end_session_endpoint';

export type DiscoveryRead =
  | { ok: true; doc: Record<string, unknown> }
  | {
      ok: false;
      error: AuthError;
      /** The document could not be reached or answered with an error: worth trying again later. */
      retryable: boolean;
      /** Neither well-known URL held a document (HTTP 404). */
      notFound: boolean;
    };

/**
 * The endpoints the SDK sends a token, a code or a credential to server-side: on the origin the
 * document was read from, or the document is refused. Checked whenever the document names them,
 * even if the caller does not use them (a refused sign-in revokes its tokens there). The browser
 * endpoints (authorization, end-session) may live on another origin (the hosted login page).
 */
const ALWAYS_SAME_ORIGIN: readonly DiscoveryEndpointName[] = ['token_endpoint', 'revocation_endpoint'];

/**
 * Fetches the document from `urls` in order. Its `issuer` must equal `expectedIssuer` exactly
 * (RFC 8414 §3.3, so a trailing slash names another issuer), and each of `endpointFields` it names
 * must be https (plain http only on localhost), and a `token_endpoint` or `revocation_endpoint` must
 * be on the origin the document was read from, or the whole document is refused
 * (`INVALID_CONFIG` `discovery_untrusted`). One that cannot be read is `NETWORK_ERROR`
 * `discovery_unavailable`. Never rejects.
 */
export async function readDiscoveryDocument(
  http: HttpClient,
  expectedIssuer: string,
  urls: readonly string[],
  endpointFields: readonly DiscoveryEndpointName[],
): Promise<DiscoveryRead> {
  let unreachable = false;
  for (const url of urls) {
    let response: Response;
    try {
      response = await http.fetch(url, { method: 'GET', headers: { Accept: 'application/json' } });
    } catch {
      unreachable = true;
      continue;
    }
    if (response.status === 404) continue;
    if (!response.ok) {
      unreachable = true;
      continue;
    }
    const doc = (await response.json().catch(() => null)) as Record<string, unknown> | null;
    if (typeof doc?.['issuer'] !== 'string' || expectedIssuer === '' || doc['issuer'] !== expectedIssuer) {
      return { ok: false, error: DISCOVERY_UNTRUSTED, retryable: false, notFound: false };
    }
    for (const name of endpointFields) {
      const value = doc[name];
      if (value === undefined || value === null || isEmptyRevocationEndpoint(name, value)) continue;
      if (!isHttpsOrLocalhost(value)) return { ok: false, error: DISCOVERY_UNTRUSTED, retryable: false, notFound: false };
    }
    for (const name of ALWAYS_SAME_ORIGIN) {
      const value = doc[name];
      if (value === undefined || value === null || isEmptyRevocationEndpoint(name, value)) continue;
      if (!sameOrigin(value, url)) return { ok: false, error: DISCOVERY_UNTRUSTED, retryable: false, notFound: false };
    }
    return { ok: true, doc };
  }
  return { ok: false, error: DISCOVERY_UNAVAILABLE, retryable: unreachable, notFound: !unreachable };
}

/** An empty `revocation_endpoint` names no endpoint: it is read as absent (sign-out then reports `revocation_endpoint_missing`), not as a reason to refuse the document. */
export function isEmptyRevocationEndpoint(name: DiscoveryEndpointName, value: unknown): boolean {
  return name === 'revocation_endpoint' && value === '';
}

/** The endpoint `name` the document names, or why there is none (`<name>_missing`). */
export function discoveredEndpoint(doc: Record<string, unknown>, name: DiscoveryEndpointName): { endpoint: string } | { error: AuthError } {
  const value = doc[name];
  if (typeof value !== 'string' || value === '') return { error: { code: 'INVALID_CONFIG', message: `${name}_missing` } };
  return { endpoint: value };
}

/** `true` when both URLs have the same scheme, host and port. */
export function sameOrigin(candidate: unknown, documentUrl: string): boolean {
  if (typeof candidate !== 'string') return false;
  try {
    return new URL(candidate).origin === new URL(documentUrl).origin;
  } catch {
    return false;
  }
}
