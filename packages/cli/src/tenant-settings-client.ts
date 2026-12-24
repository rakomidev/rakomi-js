// SPDX-License-Identifier: MIT

import { CliError, EXIT } from './errors.js';
import { describeError, errorCode, type HttpDeps, request } from './http.js';
import { ENVIRONMENT_HEADER, type TenantAdminCall } from './oauth-clients-client.js';

/** A non-2xx answer of the tenant settings API, with the server's own error code (if the body carried one). */
export class TenantSettingsApiError extends CliError {
  readonly status: number;
  readonly code: string | undefined;

  constructor(action: string, status: number, body: unknown) {
    const code = errorCode(body);
    super(`Could not ${action}: HTTP ${status}${code ? ` ${code}` : ''}: ${describeError(body, status)}`, EXIT.FAIL);
    this.name = 'TenantSettingsApiError';
    this.status = status;
    this.code = code;
  }
}

export interface TenantGeneralSettings {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
}

const SESSION_EXPIRED = 'Your tenant-administration session has expired. Run `rakomi login --tenant-admin` again.';

function parse(body: unknown): TenantGeneralSettings {
  const b = body as Partial<TenantGeneralSettings> | null | undefined;
  if (typeof b?.id !== 'string' || typeof b.slug !== 'string' || typeof b.name !== 'string') {
    throw new CliError('The Rakomi API returned a response the CLI could not understand.', EXIT.FAIL);
  }
  return { id: b.id, slug: b.slug, name: b.name };
}

export async function getTenantGeneralSettings(deps: HttpDeps, call: TenantAdminCall): Promise<TenantGeneralSettings> {
  const result = await request<unknown>(deps, {
    method: 'GET',
    url: `${call.apiBaseUrl}/v1/tenants/${encodeURIComponent(call.tenantId)}/settings/general`,
    headers: { [ENVIRONMENT_HEADER]: call.environment },
    dpop: { key: call.dpop, accessToken: call.accessToken },
  });
  if (result.status === 401) throw new CliError(SESSION_EXPIRED, EXIT.NOT_LOGGED_IN);
  if (result.status !== 200) throw new TenantSettingsApiError('read the tenant', result.status, result.body);
  return parse(result.body);
}

export async function renameTenant(deps: HttpDeps, call: TenantAdminCall, name: string): Promise<TenantGeneralSettings> {
  const result = await request<unknown>(deps, {
    method: 'PATCH',
    url: `${call.apiBaseUrl}/v1/tenants/${encodeURIComponent(call.tenantId)}/settings/general`,
    headers: { [ENVIRONMENT_HEADER]: call.environment },
    body: { name },
    dpop: { key: call.dpop, accessToken: call.accessToken },
  });
  if (result.status === 401) throw new CliError(SESSION_EXPIRED, EXIT.NOT_LOGGED_IN);
  if (result.status !== 200) throw new TenantSettingsApiError('rename the tenant', result.status, result.body);
  return parse(result.body);
}
