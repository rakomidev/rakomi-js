// SPDX-License-Identifier: MIT

import { CliError, EXIT } from './errors.js';
import { describeError, errorCode, type HttpDeps, request } from './http.js';
import type { StoredInstallKey } from './install-key.js';

export const ENVIRONMENT_HEADER = 'x-rakomi-environment';

/** A non-2xx answer of the OAuth-client API, with the server's own error code (if the body carried one). */
export class OAuthClientApiError extends CliError {
  readonly status: number;
  readonly code: string | undefined;

  constructor(action: string, status: number, body: unknown) {
    const code = errorCode(body);
    super(`Could not ${action}: HTTP ${status}${code ? ` ${code}` : ''}: ${describeError(body, status)}`, EXIT.FAIL);
    this.name = 'OAuthClientApiError';
    this.status = status;
    this.code = code;
  }
}

export interface TenantAdminCall {
  readonly apiBaseUrl: string;
  readonly accessToken: string;
  readonly dpop: StoredInstallKey;
  readonly tenantId: string;
  /** Slug of the tenant's environment to act in. */
  readonly environment: string;
}

/** The fields of the create response this CLI uses; the server returns more. */
export interface CreatedOAuthClient {
  /** The client's record id — the `{clientId}` path parameter of the per-client routes. */
  readonly id: string;
  /** The OAuth `client_id` a token request sends. */
  readonly client_id: string;
  readonly client_secret: string | null;
  readonly environment: string;
}

const SESSION_EXPIRED = 'Your tenant-administration session has expired. Run `rakomi login --tenant-admin` again.';

function base(call: TenantAdminCall): string {
  return `${call.apiBaseUrl}/v1/tenants/${encodeURIComponent(call.tenantId)}/oauth-clients`;
}

/** Registers a confidential client with the `client_credentials` grant only (no redirect URI: that grant has none). */
export async function createClientCredentialsClient(deps: HttpDeps, call: TenantAdminCall, name: string): Promise<CreatedOAuthClient> {
  const result = await request<CreatedOAuthClient>(deps, {
    method: 'POST',
    url: base(call),
    headers: { [ENVIRONMENT_HEADER]: call.environment },
    body: { name, client_type: 'confidential', grant_types: ['client_credentials'], redirect_uris: [] },
    dpop: { key: call.dpop, accessToken: call.accessToken },
  });
  if (result.status === 401) throw new CliError(SESSION_EXPIRED, EXIT.NOT_LOGGED_IN);
  if (result.status !== 201) throw new OAuthClientApiError('create the OAuth client', result.status, result.body);
  const body = result.body;
  if (typeof body?.id !== 'string' || typeof body.client_id !== 'string') {
    throw new CliError('The Rakomi API returned a response the CLI could not understand.', EXIT.FAIL);
  }
  return body;
}

/** Marks (`enabled: true`) a client as a bot-challenge principal; returns the server's `bot_challenge_exempt`. */
export async function markBotChallengePrincipal(deps: HttpDeps, call: TenantAdminCall, clientRecordId: string): Promise<boolean> {
  const result = await request<{ client_id?: string; bot_challenge_exempt?: boolean }>(deps, {
    method: 'PUT',
    url: `${base(call)}/${encodeURIComponent(clientRecordId)}/bot-challenge-exemption`,
    headers: { [ENVIRONMENT_HEADER]: call.environment },
    body: { enabled: true },
    dpop: { key: call.dpop, accessToken: call.accessToken },
  });
  if (result.status === 401) throw new CliError(SESSION_EXPIRED, EXIT.NOT_LOGGED_IN);
  if (result.status !== 200) throw new OAuthClientApiError('mark the client as a bot-challenge principal', result.status, result.body);
  return result.body?.bot_challenge_exempt === true;
}

/** The fields of a listed client this CLI prints; the server returns more (never a secret). */
export interface ListedOAuthClient {
  readonly id: string;
  readonly client_id: string;
  readonly name: string;
  readonly environment: string;
  readonly client_type: string;
  readonly grant_types: readonly string[];
  readonly bot_challenge_exempt: boolean;
}

interface ListPage {
  readonly data?: readonly ListedOAuthClient[];
  readonly pagination?: { readonly next_cursor: string | null; readonly has_more: boolean };
}

/** The most pages read before giving up: a server that keeps answering `has_more` is not followed forever. */
const LIST_MAX_PAGES = 100;
const LIST_PAGE_SIZE = 100;

/** Every client of the named environment, all pages (`GET /v1/tenants/{tenantId}/oauth-clients`). */
export async function listOAuthClients(deps: HttpDeps, call: () => TenantAdminCall): Promise<ListedOAuthClient[]> {
  const out: ListedOAuthClient[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < LIST_MAX_PAGES; page += 1) {
    const current = call();
    const url = new URL(base(current));
    url.searchParams.set('limit', String(LIST_PAGE_SIZE));
    if (cursor !== undefined) url.searchParams.set('cursor', cursor);
    const result = await request<ListPage>(deps, {
      method: 'GET',
      url: url.toString(),
      headers: { [ENVIRONMENT_HEADER]: current.environment },
      dpop: { key: current.dpop, accessToken: current.accessToken },
    });
    if (result.status === 401) throw new CliError(SESSION_EXPIRED, EXIT.NOT_LOGGED_IN);
    if (result.status !== 200) throw new OAuthClientApiError('list the OAuth clients', result.status, result.body);
    out.push(...(result.body?.data ?? []));
    const next = result.body?.pagination;
    if (!next?.has_more || !next.next_cursor) return out;
    cursor = next.next_cursor;
  }
  throw new CliError(`Could not list the OAuth clients: the API kept answering more pages after ${LIST_MAX_PAGES}.`, EXIT.FAIL);
}
