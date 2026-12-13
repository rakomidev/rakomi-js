/** How long a refused sign-in waits for its issued tokens to be ended before the refusal is reported. */
export const REFUSED_SIGN_IN_REVOKE_WAIT_MS = 2000;

/** Resolves once `work` settles (fulfilled or rejected) or `ms` have passed, whichever is first. */
export function settledWithin(work: Promise<unknown>, ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    const done = (): void => {
      clearTimeout(timer);
      resolve();
    };
    work.then(done, done);
  });
}
