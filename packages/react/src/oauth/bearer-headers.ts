/** This package has no DPoP: a token is presented as `Bearer`. */
export async function bearerHeaders(accessToken: string): Promise<Record<string, string>> {
  return { Authorization: `Bearer ${accessToken}` };
}
