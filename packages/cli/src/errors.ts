// SPDX-License-Identifier: MIT

/**
 * Fixed POSIX exit-code map for the CLI. Mirrors `create-rakomi-app`'s contract (this repo's
 * precedent for a publishable CLI package) so the two tools' scripting behaviour is consistent.
 *
 * - `OK` (0): success.
 * - `FAIL` (1): a runtime failure (network / auth / server error).
 * - `USAGE` (2): a usage error (unknown verb, bad flag, missing required argument).
 * - `NOT_LOGGED_IN` (3): a command that needs a session found none — distinct from a generic
 *   auth failure so a script can tell "never logged in" from "token rejected" apart.
 * - `INTERACTIVE_REQUIRED` (4): `--ci`/`--yes` (or a non-TTY) hit a step that can only be
 *   completed by a human in a browser (an owner's write-access approval, a login prompt).
 *
 * The CLI never uses codes >= 126 (reserved by POSIX shells).
 */
export const EXIT = {
  OK: 0,
  FAIL: 1,
  USAGE: 2,
  NOT_LOGGED_IN: 3,
  INTERACTIVE_REQUIRED: 4,
} as const;

export type ExitCode = (typeof EXIT)[keyof typeof EXIT];

/**
 * A user-facing CLI error. `message` is already user-safe (no stack traces, internal paths,
 * tokens, or dependency versions) and is printed to stderr; `exitCode` drives the process exit.
 * A dedicated subclass keeps the codebase free of bare `throw new Error()`.
 */
export class CliError extends Error {
  readonly exitCode: ExitCode;

  constructor(message: string, exitCode: ExitCode = EXIT.FAIL) {
    super(message);
    this.name = 'CliError';
    this.exitCode = exitCode;
  }
}

/**
 * A transport failure of one HTTP attempt (no response was read). `requestNotSent` is `true` only when the request
 * provably never left: the connection was refused or timed out, the host did not resolve, the network was unreachable, or
 * the server's certificate was refused, all before the request was written. An answer timeout, a reset or any other failure is not proof — the server may have received the
 * request and answered, so a caller that sends a one-use credential must treat it as sent.
 */
export class TransportError extends CliError {
  readonly requestNotSent: boolean;

  constructor(message: string, requestNotSent: boolean) {
    super(message, EXIT.FAIL);
    this.name = 'TransportError';
    this.requestNotSent = requestNotSent;
  }
}

/**
 * Error codes (undici `cause.code`, Node `code`) that prove no request was written: the same as in `@rakomi/sdk-core`
 * (`oauth/refresh-retry.ts`, which says why each is a proof); packages/sdk/test/refresh-retry-once-parity.test.ts compares them.
 */
const NEVER_SENT_CODES: ReadonlySet<string> = new Set([
  'ECONNREFUSED',
  'ENOTFOUND',
  'EAI_AGAIN',
  'UND_ERR_CONNECT_TIMEOUT',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'ERR_TLS_CERT_ALTNAME_INVALID',
]);

/** No route to the server: proof only from `connect`, because an open connection can report it too, after the request was written. */
const NO_ROUTE_CODES: ReadonlySet<string> = new Set(['ENETUNREACH', 'EHOSTUNREACH']);

/** `true` iff a `fetch` rejection proves the request never left (see {@link TransportError}). */
export function isRequestNotSent(err: unknown): boolean {
  let current: unknown = err;
  for (let depth = 0; depth < 4 && typeof current === 'object' && current !== null; depth += 1) {
    const e = current as { code?: unknown; syscall?: unknown; cause?: unknown; errors?: unknown };
    if (typeof e.code === 'string' && NEVER_SENT_CODES.has(e.code)) return true;
    if (typeof e.code === 'string' && e.syscall === 'connect' && NO_ROUTE_CODES.has(e.code)) return true;
    if (Array.isArray(e.errors) && e.errors.length > 0 && e.errors.every((x) => isRequestNotSent(x))) return true;
    current = e.cause;
  }
  return false;
}

/** A usage error — bad/unknown argument or verb (exit 2). */
export class UsageError extends CliError {
  constructor(message: string) {
    super(message, EXIT.USAGE);
    this.name = 'UsageError';
  }
}

/** No local session found for a command that requires one (exit 3). */
export class NotLoggedInError extends CliError {
  constructor(message = 'Not logged in. Run `rakomi login` first.') {
    super(message, EXIT.NOT_LOGGED_IN);
    this.name = 'NotLoggedInError';
  }
}

/** A step needs an interactive human (browser approval, TTY prompt) but ran under `--ci`/`--yes`/non-TTY (exit 4). */
export class InteractiveRequiredError extends CliError {
  constructor(message: string) {
    super(message, EXIT.INTERACTIVE_REQUIRED);
    this.name = 'InteractiveRequiredError';
  }
}

/**
 * The server answered with success (2xx) but a body that is not JSON. Unlike a transport failure, the request
 * reached the server and was acted on: a refresh token sent with it may already be rotated out.
 */
export class UnreadableSuccessError extends CliError {
  constructor() {
    super('The Rakomi API returned a response the CLI could not understand.', EXIT.FAIL);
    this.name = 'UnreadableSuccessError';
  }
}
