'use client';

import { useMemo, useRef } from 'react';

import {
  type AuthHeadersProvider,
  createOrganizationsClient,
  type OrganizationInvitationLookup,
  type OrganizationResult,
  type OrganizationsClient,
  validateOrgInvitation,
} from '@rakomi/sdk-core';

import { useRakomiContext } from '../context.js';

export interface UseOrganizationsResult extends OrganizationsClient {
  /**
   * Look up an organization invitation by the token in its e-mail link. Public: sends no access token, so it
   * works for an invitee who is not signed in (and may not have an account yet).
   */
  validateOrgInvitation: (token: string, options?: { signal?: AbortSignal }) => Promise<OrganizationResult<OrganizationInvitationLookup>>;
}

/**
 * The signed-in user's organizations: list and create organizations, choose the active one, answer
 * invitations, and (for an admin or owner) manage members and invitations.
 *
 * Every authenticated call presents the access token the same way the SDK's other calls do: a DPoP-bound
 * session sends `Authorization: DPoP` and a proof for exactly that request, any other session sends
 * `Bearer`. Every method resolves to `{ ok: true, data }` or `{ ok: false, error }` and never throws; a call
 * made while signed out, or when the proof cannot be built, resolves `error.kind === 'request_not_authorized'`
 * and sends nothing. The returned object is stable across renders.
 *
 * Changing the active organization with `setMyActiveOrganization` records the user's choice; it does not
 * re-issue the access token, so the `org_*` claims that `useOrganization()` reads change at the next token
 * refresh.
 */
export function useOrganizations(): UseOrganizationsResult {
  const { http, baseUrl, getToken } = useRakomiContext();
  const getTokenRef = useRef(getToken);
  getTokenRef.current = getToken;

  return useMemo(() => {
    const authHeaders: AuthHeadersProvider = async (method, url) => {
      const presented = await getTokenRef.current({ method, url });
      if (!presented.ok) throw new Error('message' in presented.error ? presented.error.message : presented.error.code);
      return presented.headers;
    };
    const client = createOrganizationsClient({ http, baseUrl, authHeaders });
    return {
      ...client,
      validateOrgInvitation: (token, options = {}) =>
        validateOrgInvitation({ http, baseUrl, token, ...(options.signal === undefined ? {} : { signal: options.signal }) }),
    };
  }, [http, baseUrl]);
}
