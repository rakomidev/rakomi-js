// SPDX-License-Identifier: MIT

import { shown, withoutTrailingSlashes } from './authorization-response-iss.js';
import { CliError, EXIT } from './errors.js';
import { type HttpDeps, request } from './http.js';

/** The lookup route, named in the message of its 404. */
export const TENANT_SIGN_IN_ISSUER_PATH = '/.well-known/rakomi-sign-in-issuer';

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * An https URL without a query, fragment or credentials; plain http only on a loopback host, and only
 * when the answer itself came from a loopback API URL (local development).
 */
function isIssuerUrl(value: unknown, loopbackHttp: boolean): value is string {
  if (typeof value !== 'string' || value === '') return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.search !== '' || url.hash !== '' || url.username !== '' || url.password !== '') return false;
  if (url.protocol === 'https:') return true;
  return loopbackHttp && url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname);
}

/**
 * Reads the issuer a sign-in naming `tenantId` is answered by; throws a `CliError` (before any browser
 * opens) when the API URL does not know the tenant, cannot be read, redirects, or names no valid issuer.
 */
export async function resolveTenantSignInIssuer(deps: HttpDeps, apiUrl: string, tenantId: string): Promise<string> {
  const url = `${withoutTrailingSlashes(apiUrl)}${TENANT_SIGN_IN_ISSUER_PATH}/${encodeURIComponent(tenantId)}`;
  let result: Awaited<ReturnType<typeof request<unknown>>>;
  try {
    result = await request<unknown>(deps, { method: 'GET', url, noRedirects: true });
  } catch (err) {
    const reason = err instanceof Error ? `: ${err.message}` : '';
    throw new CliError(`Could not read the issuer of tenant ${shown(tenantId)} at ${url}${reason}`, EXIT.FAIL);
  }
  if (result.status === 404) {
    throw new CliError(
      `The API at ${new URL(url).origin} does not know tenant ${shown(tenantId)} or does not serve ${TENANT_SIGN_IN_ISSUER_PATH}/{tenantId} ` +
        '(HTTP 404). Check --tenant-id / RAKOMI_PLATFORM_TENANT_ID and RAKOMI_API_URL; an API without that route needs --issuer <its issuer>.',
      EXIT.FAIL,
    );
  }
  if (result.status !== 200) {
    throw new CliError(`Could not read the issuer of tenant ${shown(tenantId)} at ${url} (HTTP ${result.status}).`, EXIT.FAIL);
  }
  const body = result.body;
  const issuer = body !== null && typeof body === 'object' && !Array.isArray(body) ? (body as Record<string, unknown>)['issuer'] : undefined;
  const served = new URL(url);
  if (!isIssuerUrl(issuer, served.protocol === 'http:' && LOOPBACK_HOSTS.has(served.hostname))) {
    throw new CliError(`The answer at ${url} names no valid issuer for tenant ${shown(tenantId)}.`, EXIT.FAIL);
  }
  return issuer;
}
