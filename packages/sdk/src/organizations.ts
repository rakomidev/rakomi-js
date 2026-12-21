/**
 * Organizations client (`@rakomi/node`).
 *
 * Wraps the `/v1/organizations/*` endpoints, `GET /v1/users/me/organizations` and the public invitation
 * lookup. Server-to-server: every call carries the application's API key (`X-API-Key`). Calls that act
 * on behalf of a signed-in member also carry that member's access token (`Authorization: Bearer`); the
 * token is passed per call as the first argument and is never stored. Calls that only need the API key
 * (listing, reading, roles, SSO connections) take no user token. `validateOrgInvitation` sends no
 * credentials at all.
 *
 * Failures throw {@link OrganizationsError} with the API `code` and the HTTP status. Nothing is retried:
 * accepting an invitation is single-use, and most calls change state.
 */

import { parseRetryAfterSeconds } from './errors.js';
import { extractRequestId } from './internal/request-id.js';

/** Thrown for any non-2xx answer (or an unreadable 2xx body) from an organizations call. */
export class OrganizationsError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly httpStatus: number,
    /** The server's per-request correlation id, when the response carried one. */
    readonly requestId?: string,
    /** Seconds the server asked the caller to wait (`Retry-After`), when the response carried one. Never retried automatically. */
    readonly retryAfter?: number,
  ) {
    super(message);
    this.name = 'OrganizationsError';
  }
}

export type OrgEnrollmentMode = 'invite_only' | 'public' | 'public_with_approval';
export type OrgManagementRole = 'owner' | 'admin' | 'member';

export interface OrgPagination {
  next_cursor: string | null;
  has_more: boolean;
}

export interface OrgPage<T> {
  data: T[];
  pagination: OrgPagination;
}

export interface OrgPageParams {
  /** Opaque cursor from the previous page's `pagination.next_cursor`. */
  cursor?: string;
  limit?: number;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  enrollment_mode: OrgEnrollmentMode;
  member_count: number;
  created_by: string | null;
  created_at: string;
  updated_at: string;
  logo_url?: string;
  metadata?: unknown;
  allowed_email_domains?: string[];
  max_members_override?: number | null;
}

export interface OrgMember {
  id: string;
  org_id: string;
  user_id: string;
  /** The management tier: the built-in role's key, `member` for a custom role. */
  role: OrgManagementRole;
  role_id: string;
  status: 'active' | 'suspended';
  joined_at: string;
  expires_at?: string;
  membership_public_metadata?: unknown;
}

/** A member list entry. `email` and `display_name` are present only for an owner or admin caller. */
export interface OrgMemberListItem extends OrgMember {
  email?: string;
  display_name?: string;
}

export interface OrgInvitation {
  id: string;
  org_id: string;
  invited_email: string;
  role: string;
  status: string;
  expires_at: string;
  created_at: string;
}

export interface OrgPendingInvitation {
  id: string;
  invited_email: string;
  role: string;
  expires_at: string;
  created_at: string;
}

export interface OrgInvitationLookup {
  email: string;
  tenant_id: string;
  org_name: string;
  /** Whether the invited e-mail already has an account in the invitation's environment. */
  has_account: boolean;
}

export interface OrgJoinRequest {
  id: string;
  org_id: string;
  user_id: string;
  status: string;
  created_at: string;
  decided_at?: string;
  decided_by?: string;
}

export type OrgJoinResult =
  | { status: 'joined'; org_id: string }
  | { status: 'pending_approval'; request_id: string };

export interface OrgAuthPolicy {
  org_id: string;
  mfa_required: boolean;
  sso_required: boolean;
  allowed_email_domains: string[] | null;
  session_timeout_seconds: number | null;
  auto_join_verified_domains: boolean;
}

export interface OrgDomain {
  id: string;
  org_id: string;
  domain: string;
  txt_record_name: string;
  verification_token: string;
  status: 'pending' | 'verified' | 'failed';
  verified_at?: string;
  last_checked_at?: string;
  failure_reason?: string;
  created_at: string;
  updated_at: string;
}

export interface OrgSsoConnection {
  id: string;
  name: string;
  type: string;
  status: string;
  last_used_at?: string;
  idp_certificate_expires_at?: string;
  idp_certificate_days_until_expiry?: number;
  error_message?: string;
  users_count: number;
  created_at: string;
  updated_at: string;
}

export interface OrgRole {
  id: string;
  org_id: string;
  /** The role key: `owner`, `admin`, `member` (built-in) or a custom key. */
  key: string;
  name: string;
  description?: string;
  builtin: boolean;
  permissions: string[];
  member_count: number;
  created_at: string;
  updated_at: string;
}

export interface OrgMemberMetadata {
  membership_public_metadata?: unknown;
  membership_private_metadata?: unknown;
}

/** An access token issued for the chosen organization (or none). */
export interface OrgSwitchResult {
  access_token: string;
  expires_in: number;
  token_type: 'Bearer' | 'DPoP';
  org_id: string | null;
  org_role: string | null;
  org_permissions: string[];
  org_slug: string | null;
}

export interface UserOrganization {
  org_id: string;
  org_slug: string;
  org_name: string;
  org_role: string;
  membership_public_metadata?: unknown;
  expires_at?: string;
}

export interface CreateOrganizationInput {
  name: string;
  /** Lowercase letters, digits and hyphens. Derived from `name` when omitted. */
  slug?: string;
  logo_url?: string;
  metadata?: Record<string, unknown>;
  enrollment_mode?: OrgEnrollmentMode;
  allowed_email_domains?: string[];
}

export interface UpdateOrganizationInput {
  name?: string;
  slug?: string;
  logo_url?: string | null;
  metadata?: Record<string, unknown> | null;
  enrollment_mode?: OrgEnrollmentMode;
  allowed_email_domains?: string[] | null;
  max_members_override?: number | null;
}

export interface ListOrganizationsParams extends OrgPageParams {
  environment?: string;
}

export interface InviteOrgMemberInput {
  email: string;
  /** Defaults to `member`. An owner invitation is always refused. */
  role?: 'admin' | 'member';
  expires_at?: string;
  /** Sent as `Idempotency-Key`; a repeated call with the same key does not send a second invitation. */
  idempotencyKey?: string;
}

export interface UpdateOrgMemberRoleInput {
  role?: OrgManagementRole;
  membership_expires_at?: string | null;
}

export interface UpdateOrgMemberMetadataInput {
  membership_public_metadata?: Record<string, unknown> | null;
  membership_private_metadata?: Record<string, unknown> | null;
}

export interface UpdateOrgPolicyInput {
  mfa_required?: boolean;
  sso_required?: boolean;
  allowed_email_domains?: string[] | null;
  /** 300 to 43200 seconds, or null for no limit. */
  session_timeout_seconds?: number | null;
  auto_join_verified_domains?: boolean;
}

export interface CreateOrgRoleInput {
  key: string;
  name: string;
  description?: string | null;
  /** `namespace:action` strings, e.g. `patients:read`. */
  permissions?: string[];
}

export interface UpdateOrgRoleInput {
  name?: string;
  description?: string | null;
  /** Replaces the whole permission set. */
  permissions?: string[];
}

export interface OrganizationsClientContext {
  baseUrl: string;
  apiKey: string;
  fetchImpl?: typeof fetch;
}

type Query = Record<string, string | number | undefined>;

/** How `removeOrgMember` is authorized: as a signed-in member, or by the API key alone (an explicit opt-in). */
export type RemoveOrgMemberAuth = { userToken: string } | { apiKeyOnly: true };

interface RequestSpec {
  method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
  path: string;
  userToken?: string;
  /** No credentials at all (public lookup). */
  anonymous?: boolean;
  query?: Query;
  body?: unknown;
  headers?: Record<string, string>;
}

/** Percent-encodes one path segment; an empty, blank, `.` or `..` value is refused locally (dot segments survive encoding). */
function enc(value: string): string {
  if (typeof value !== 'string' || value.trim() === '' || value === '.' || value === '..') {
    throw new OrganizationsError('organizations/invalid_argument', 'A path identifier is empty, blank or a dot segment', 0);
  }
  return encodeURIComponent(value);
}

function page(p?: OrgPageParams): Query {
  return { cursor: p?.cursor, limit: p?.limit };
}

export class OrganizationsClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly fetchImpl: typeof fetch;

  constructor(ctx: OrganizationsClientContext) {
    this.baseUrl = ctx.baseUrl;
    this.apiKey = ctx.apiKey;
    this.fetchImpl = ctx.fetchImpl ?? ((input, init) => fetch(input, { ...init, redirect: 'error' }));
  }

  async createOrganization(userToken: string, input: CreateOrganizationInput): Promise<Organization> {
    return this.call({ method: 'POST', path: '/v1/organizations', userToken, body: input });
  }

  async listOrganizations(params: ListOrganizationsParams = {}): Promise<OrgPage<Organization>> {
    return this.call({
      method: 'GET',
      path: '/v1/organizations',
      query: { environment: params.environment, ...page(params) },
    });
  }

  async getOrganization(orgId: string, opts: { environment?: string } = {}): Promise<Organization> {
    return this.call({ method: 'GET', path: `/v1/organizations/${enc(orgId)}`, query: { environment: opts.environment } });
  }

  async updateOrganization(userToken: string, orgId: string, input: UpdateOrganizationInput): Promise<Organization> {
    return this.call({ method: 'PATCH', path: `/v1/organizations/${enc(orgId)}`, userToken, body: input });
  }

  async deleteOrganization(userToken: string, orgId: string): Promise<void> {
    return this.call({ method: 'DELETE', path: `/v1/organizations/${enc(orgId)}`, userToken });
  }

  async validateOrgSlug(userToken: string, slug: string): Promise<{ available: boolean }> {
    return this.call({ method: 'GET', path: '/v1/organizations/validate-slug', userToken, query: { slug } });
  }

  /** Issues an access token for the chosen organization; pass `null` to clear the organization context. */
  async switchOrganization(userToken: string, orgId: string | null): Promise<OrgSwitchResult> {
    return this.call({ method: 'POST', path: '/v1/organizations/switch', userToken, body: { org_id: orgId } });
  }

  /** The organizations the signed-in user belongs to (`GET /v1/users/me/organizations`). */
  async listUserOrganizations(userToken: string): Promise<OrgPage<UserOrganization>> {
    return this.call({ method: 'GET', path: '/v1/users/me/organizations', userToken });
  }

  async transferOrgOwnership(userToken: string, orgId: string, newOwnerUserId: string): Promise<Organization> {
    return this.call({
      method: 'POST',
      path: `/v1/organizations/${enc(orgId)}/transfer-ownership`,
      userToken,
      body: { new_owner_user_id: newOwnerUserId },
    });
  }

  async listOrganizationMembers(userToken: string, orgId: string, params?: OrgPageParams): Promise<OrgPage<OrgMemberListItem>> {
    return this.call({ method: 'GET', path: `/v1/organizations/${enc(orgId)}/members`, userToken, query: page(params) });
  }

  async inviteOrgMember(userToken: string, orgId: string, input: InviteOrgMemberInput): Promise<OrgInvitation> {
    const { idempotencyKey, ...body } = input;
    return this.call({
      method: 'POST',
      path: `/v1/organizations/${enc(orgId)}/members/invite`,
      userToken,
      body,
      headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : undefined,
    });
  }

  async listOrganizationInvitations(userToken: string, orgId: string, params?: OrgPageParams): Promise<OrgPage<OrgPendingInvitation>> {
    return this.call({ method: 'GET', path: `/v1/organizations/${enc(orgId)}/invitations`, userToken, query: page(params) });
  }

  /** Single-use: a second accept of the same token fails with HTTP 410. */
  async acceptOrgInvitation(userToken: string, invitationToken: string): Promise<{ org_id: string; role: string }> {
    return this.call({ method: 'POST', path: `/v1/organizations/invitations/${enc(invitationToken)}/accept`, userToken });
  }

  /** Public lookup of an invitation by its token. Sends no credentials. */
  async validateOrgInvitation(invitationToken: string): Promise<OrgInvitationLookup> {
    return this.call({ method: 'GET', path: `/v1/auth/org-invitations/${enc(invitationToken)}`, anonymous: true });
  }

  async updateOrgMemberRole(userToken: string, orgId: string, userId: string, input: UpdateOrgMemberRoleInput): Promise<OrgMember> {
    return this.call({ method: 'PATCH', path: `/v1/organizations/${enc(orgId)}/members/${enc(userId)}`, userToken, body: input });
  }

  /**
   * Removes a member. The caller chooses the authorization explicitly: `{ userToken }` acts as that signed-in member,
   * `{ apiKeyOnly: true }` is authorized by the API key alone. Anything else is refused before sending.
   */
  async removeOrgMember(orgId: string, userId: string, auth: RemoveOrgMemberAuth): Promise<void> {
    const path = `/v1/organizations/${enc(orgId)}/members/${enc(userId)}`;
    if (auth !== null && typeof auth === 'object' && 'apiKeyOnly' in auth && auth.apiKeyOnly === true && !('userToken' in auth)) {
      return this.call({ method: 'DELETE', path });
    }
    if (auth !== null && typeof auth === 'object' && 'userToken' in auth && !('apiKeyOnly' in auth)) {
      return this.call({ method: 'DELETE', path, userToken: auth.userToken });
    }
    throw new OrganizationsError(
      'organizations/invalid_argument',
      'removeOrgMember needs either { userToken } or { apiKeyOnly: true }',
      0,
    );
  }

  /** The signed-in user leaves the organization. */
  async leaveOrganization(userToken: string, orgId: string): Promise<void> {
    return this.call({ method: 'DELETE', path: `/v1/organizations/${enc(orgId)}/members/me`, userToken });
  }

  async getOrgMemberMetadata(userToken: string, orgId: string, userId: string): Promise<OrgMemberMetadata> {
    return this.call({ method: 'GET', path: `/v1/organizations/${enc(orgId)}/members/${enc(userId)}/metadata`, userToken });
  }

  async updateOrgMemberMetadata(
    userToken: string,
    orgId: string,
    userId: string,
    input: UpdateOrgMemberMetadataInput,
  ): Promise<OrgMemberMetadata> {
    return this.call({
      method: 'PATCH',
      path: `/v1/organizations/${enc(orgId)}/members/${enc(userId)}/metadata`,
      userToken,
      body: input,
    });
  }

  /** Joins an open organization: `joined`, or `pending_approval` when the organization approves requests. */
  async joinOrganization(userToken: string, orgId: string): Promise<OrgJoinResult> {
    return this.call({ method: 'POST', path: `/v1/organizations/${enc(orgId)}/join`, userToken });
  }

  async listOrgJoinRequests(userToken: string, orgId: string): Promise<OrgPage<OrgJoinRequest>> {
    return this.call({ method: 'GET', path: `/v1/organizations/${enc(orgId)}/join-requests`, userToken });
  }

  async decideOrgJoinRequest(
    userToken: string,
    orgId: string,
    requestId: string,
    decision: 'approve' | 'reject',
  ): Promise<{ status: string }> {
    return this.call({
      method: 'POST',
      path: `/v1/organizations/${enc(orgId)}/join-requests/${enc(requestId)}/${enc(decision)}`,
      userToken,
    });
  }

  async getOrganizationPolicy(userToken: string, orgId: string): Promise<OrgAuthPolicy> {
    return this.call({ method: 'GET', path: `/v1/organizations/${enc(orgId)}/policy`, userToken });
  }

  async updateOrganizationPolicy(userToken: string, orgId: string, input: UpdateOrgPolicyInput): Promise<OrgAuthPolicy> {
    return this.call({ method: 'PUT', path: `/v1/organizations/${enc(orgId)}/policy`, userToken, body: input });
  }

  async proposeOrganizationDomain(userToken: string, orgId: string, domain: string): Promise<OrgDomain> {
    return this.call({ method: 'POST', path: `/v1/organizations/${enc(orgId)}/domains`, userToken, body: { domain } });
  }

  async listOrganizationDomains(userToken: string, orgId: string): Promise<OrgPage<OrgDomain>> {
    return this.call({ method: 'GET', path: `/v1/organizations/${enc(orgId)}/domains`, userToken });
  }

  async verifyOrganizationDomain(userToken: string, orgId: string, domainId: string): Promise<OrgDomain> {
    return this.call({
      method: 'POST',
      path: `/v1/organizations/${enc(orgId)}/domains/${enc(domainId)}/verify`,
      userToken,
    });
  }

  async deleteOrganizationDomain(userToken: string, orgId: string, domainId: string): Promise<void> {
    return this.call({ method: 'DELETE', path: `/v1/organizations/${enc(orgId)}/domains/${enc(domainId)}`, userToken });
  }

  async listOrganizationSsoConnections(orgId: string): Promise<OrgPage<OrgSsoConnection>> {
    return this.call({ method: 'GET', path: `/v1/organizations/${enc(orgId)}/sso-connections` });
  }

  async listOrganizationRoles(orgId: string): Promise<OrgPage<OrgRole>> {
    return this.call({ method: 'GET', path: `/v1/organizations/${enc(orgId)}/roles` });
  }

  async createOrganizationRole(orgId: string, input: CreateOrgRoleInput): Promise<OrgRole> {
    return this.call({ method: 'POST', path: `/v1/organizations/${enc(orgId)}/roles`, body: input });
  }

  async getOrganizationRole(orgId: string, roleId: string): Promise<OrgRole> {
    return this.call({ method: 'GET', path: `/v1/organizations/${enc(orgId)}/roles/${enc(roleId)}` });
  }

  async updateOrganizationRole(orgId: string, roleId: string, input: UpdateOrgRoleInput): Promise<OrgRole> {
    return this.call({ method: 'PATCH', path: `/v1/organizations/${enc(orgId)}/roles/${enc(roleId)}`, body: input });
  }

  async deleteOrganizationRole(orgId: string, roleId: string): Promise<void> {
    return this.call({ method: 'DELETE', path: `/v1/organizations/${enc(orgId)}/roles/${enc(roleId)}` });
  }

  async assignOrganizationMemberRole(orgId: string, userId: string, roleId: string): Promise<OrgMember> {
    return this.call({
      method: 'PUT',
      path: `/v1/organizations/${enc(orgId)}/members/${enc(userId)}/role`,
      body: { role_id: roleId },
    });
  }

  private async call<T>(spec: RequestSpec): Promise<T> {
    const url = new URL(`${this.baseUrl}${spec.path}`);
    for (const [k, v] of Object.entries(spec.query ?? {})) {
      if (v !== undefined) url.searchParams.set(k, String(v));
    }
    const headers: Record<string, string> = { Accept: 'application/json', ...spec.headers };
    if (!spec.anonymous) {
      headers['X-API-Key'] = this.apiKey;
      if (Object.prototype.hasOwnProperty.call(spec, 'userToken')) {
        const t = spec.userToken;
        if (typeof t !== 'string' || t.trim() === '') {
          throw new OrganizationsError(
            'organizations/user_token_required',
            "This call acts for a signed-in member and needs that member's access token",
            0,
          );
        }
        headers.Authorization = `Bearer ${t}`;
      }
    }
    if (spec.body !== undefined) headers['Content-Type'] = 'application/json';

    let res: Response;
    try {
      res = await this.fetchImpl(url, {
        method: spec.method,
        headers,
        body: spec.body !== undefined ? JSON.stringify(spec.body) : undefined,
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
      });
    } catch {
      throw new OrganizationsError('organizations/network_error', 'The organizations request could not be completed', 0);
    }

    if (!res.ok) throw await toError(res);
    if (res.status === 204) return undefined as T;
    try {
      return (await res.json()) as T;
    } catch {
      throw new OrganizationsError('organizations/invalid_response', 'The response body was not valid JSON', res.status);
    }
  }
}

async function toError(res: Response): Promise<OrganizationsError> {
  let code = 'organizations/request_failed';
  const message = `organizations_http_${res.status}`;
  let requestId: string | undefined;
  try {
    const body = (await res.json()) as { code?: string; error?: { code?: string } };
    const c = body.code ?? body.error?.code;
    if (typeof c === 'string' && c) code = c;
    requestId = extractRequestId(body);
  } catch {
  }
  return new OrganizationsError(code, message, res.status, requestId, parseRetryAfterSeconds(res.headers.get('retry-after')));
}
