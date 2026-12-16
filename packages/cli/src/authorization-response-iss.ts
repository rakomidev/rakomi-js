// SPDX-License-Identifier: MIT

import { CliError, EXIT } from './errors.js';
import { type HttpDeps, request } from './http.js';

/** What a browser sign-in needs to know about its authorization server, from one verified document. */
export interface AuthorizationServer {
  readonly issuer: string;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  /** RFC 7009, when the document names one. */
  readonly revocationEndpoint?: string;
}

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
const PRINTABLE_ASCII = /^[\x21-\x7e]+$/;

/**
 * An absolute URL without a fragment or credentials: https, or plain http on a loopback host only
 * when `loopbackHttp` (the document itself was read from a loopback host). Otherwise `undefined`.
 */
function endpointUrl(value: unknown, loopbackHttp: boolean): URL | undefined {
  if (typeof value !== 'string' || value === '') return undefined;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  if (url.hash !== '' || url.username !== '' || url.password !== '') return undefined;
  if (url.protocol === 'https:') return url;
  return loopbackHttp && url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname) ? url : undefined;
}

/**
 * `true` for `rakomi.com`, its subdomains (DNS-label boundary) and a local dev host. Every Rakomi
 * deployment builds its issuers on the platform issuer, so the metadata of such an issuer is served
 * by the deployment the CLI is configured for (its API URL), not by the issuer's own origin.
 */
function isPlatformHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (LOOPBACK_HOSTS.has(lower)) return true;
  return lower === 'rakomi.com' || lower.endsWith('.rakomi.com');
}

/**
 * `value` without its trailing slashes, by a linear scan: the regex `/\/+$/` backtracks in
 * polynomial time on a long run of slashes followed by another character (js/polynomial-redos).
 */
export function withoutTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end--;
  return value.slice(0, end);
}

/**
 * The RFC 8414 §3.1 metadata URL of `issuer`: the well-known path inserted before the issuer's path
 * (none for an issuer without a path or with `/` alone), on `origin`.
 */
export function authorizationServerMetadataUrl(issuer: string, origin: string): string {
  const path = withoutTrailingSlashes(new URL(issuer).pathname);
  return `${origin}/.well-known/oauth-authorization-server${path}`;
}

/** A value from the network or the caller, safe to print: printable ASCII only (others escaped), at most 200 characters. */
export function shown(value: string): string {
  const escaped = JSON.stringify(value).replace(/[^\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
  return escaped.length > 200 ? `${escaped.slice(0, 200)}…` : escaped;
}

/**
 * Reads and checks the authorization server's metadata; throws a `CliError` (before any browser
 * opens) when it cannot be read, redirects, names another issuer, or lacks a usable endpoint.
 */
export async function discoverAuthorizationServer(
  deps: HttpDeps,
  apiUrl: string,
  explicitIssuer: string | undefined,
): Promise<AuthorizationServer> {
  const apiOrigin = new URL(apiUrl).origin;
  let metadataUrl: string;
  if (explicitIssuer !== undefined) {
    const issuerUrl = PRINTABLE_ASCII.test(explicitIssuer) ? endpointUrl(explicitIssuer, true) : undefined;
    if (issuerUrl === undefined || issuerUrl.search !== '') {
      throw new CliError(
        `The issuer ${shown(explicitIssuer)} is not an https:// URL without a query or fragment (plain http:// only on localhost).`,
        EXIT.USAGE,
      );
    }
    metadataUrl = authorizationServerMetadataUrl(explicitIssuer, isPlatformHost(issuerUrl.hostname) ? apiOrigin : issuerUrl.origin);
  } else {
    metadataUrl = `${withoutTrailingSlashes(apiUrl)}/.well-known/oauth-authorization-server`;
  }
  const loopbackHttp = (() => {
    const u = new URL(metadataUrl);
    return u.protocol === 'http:' && LOOPBACK_HOSTS.has(u.hostname);
  })();
  let result: Awaited<ReturnType<typeof request<unknown>>>;
  try {
    result = await request<unknown>(deps, { method: 'GET', url: metadataUrl, noRedirects: true });
  } catch (err) {
    const reason = err instanceof Error ? `: ${err.message}` : '';
    throw new CliError(`Could not read the authorization server metadata at ${metadataUrl}${reason}`, EXIT.FAIL);
  }
  if (result.status !== 200) {
    throw new CliError(`Could not read the authorization server metadata at ${metadataUrl} (HTTP ${result.status}).`, EXIT.FAIL);
  }
  const body = result.body;
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw new CliError(`The authorization server metadata at ${metadataUrl} is not a JSON object.`, EXIT.FAIL);
  }
  const doc = body as Record<string, unknown>;
  const issuer = doc['issuer'];
  if (typeof issuer !== 'string' || !PRINTABLE_ASCII.test(issuer) || endpointUrl(issuer, true) === undefined) {
    throw new CliError(`The authorization server metadata at ${metadataUrl} names no valid issuer.`, EXIT.FAIL);
  }
  if (explicitIssuer !== undefined && issuer !== explicitIssuer) {
    throw new CliError(
      `The authorization server metadata at ${metadataUrl} names the issuer ${shown(issuer)}, not ${shown(explicitIssuer)}.`,
      EXIT.FAIL,
    );
  }
  const authorizationEndpoint = endpointUrl(doc['authorization_endpoint'], loopbackHttp);
  const tokenEndpoint = endpointUrl(doc['token_endpoint'], loopbackHttp);
  if (authorizationEndpoint === undefined || tokenEndpoint === undefined) {
    throw new CliError(
      `The authorization server metadata at ${metadataUrl} has no usable authorization_endpoint and token_endpoint.`,
      EXIT.FAIL,
    );
  }
  const revocationEndpoint = endpointUrl(doc['revocation_endpoint'], loopbackHttp);
  return {
    issuer,
    authorizationEndpoint: authorizationEndpoint.toString(),
    tokenEndpoint: tokenEndpoint.toString(),
    ...(revocationEndpoint !== undefined ? { revocationEndpoint: revocationEndpoint.toString() } : {}),
  };
}

/**
 * RFC 9207 §2.4 on the authorization response: exactly one `iss`, equal to the issuer (simple
 * string comparison, RFC 8414 §3.3). Rakomi announces `authorization_response_iss_parameter_supported`
 * on every issuer, so a response without one is refused too. Returns why the response is refused,
 * naming what was received and expected, or `undefined`.
 */
export function callbackIssRefusal(server: AuthorizationServer, issValues: readonly string[]): string | undefined {
  const expected = `expected ${shown(server.issuer)}`;
  if (issValues.length > 1) {
    return `iss_duplicate: received ${issValues.slice(0, 3).map(shown).join(' and ')}, ${expected}`;
  }
  if (issValues.length === 1) {
    return issValues[0] === server.issuer ? undefined : `iss_mismatch: received ${shown(issValues[0]!)}, ${expected}`;
  }
  return `iss_missing: received none, ${expected}`;
}
