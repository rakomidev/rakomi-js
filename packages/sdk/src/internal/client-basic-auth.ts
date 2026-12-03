
/**
 * application/x-www-form-urlencoded encoding of one value (RFC 6749 Appendix B): UTF-8, every byte
 * outside `A-Z a-z 0-9 - . _ ~` percent-encoded, a space written as `+`. `encodeURIComponent`
 * leaves `! ' ( ) *` as they are, so those are percent-encoded here too.
 */
export function formUrlEncode(value: string): string {
  return encodeURIComponent(value)
    .replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)
    .replace(/%20/g, '+');
}

/** The `Authorization` header value for HTTP Basic client authentication (RFC 6749 §2.3.1). */
export function clientBasicAuthorization(clientId: string, clientSecret: string): string {
  const raw = `${formUrlEncode(clientId)}:${formUrlEncode(clientSecret)}`;
  if (typeof Buffer !== 'undefined') return `Basic ${Buffer.from(raw, 'ascii').toString('base64')}`;
  return `Basic ${btoa(raw)}`;
}
