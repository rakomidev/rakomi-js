
import type { VerifyResult } from '../types.js';

/** What the code that sends the request needs to know about its callers. */
export interface RequestCallers {
  /** Aborts when every caller cancelled before anything was sent. Unset when the first caller gave no signal. */
  readonly signal: AbortSignal | undefined;
  /** `true` while a caller waits for the answer. */
  wanted(): boolean;
  /** Called right before each send. `false`: nobody waits, nothing may leave. */
  beforeSend(): boolean;
  /** The server refused the request sent last (4xx): that one issued nothing. An earlier one whose answer was lost may have. */
  refused(): void;
}

export class AwaitedRequest<T> implements RequestCallers {
  readonly signal: AbortSignal | undefined;
  /** The answer itself, whoever still waits for it. */
  readonly answer: Promise<VerifyResult<T>>;
  private readonly unwanted = new AbortController();
  private resolveAnswer!: (result: VerifyResult<T>) => void;
  private rejectAnswer!: (reason: unknown) => void;
  private waiting = 0;
  /** A request left and may have been carried out. */
  private sent = false;
  /** The same of a request before the last one. */
  private sentBefore = false;
  private everSent = false;
  private settled = false;

  /**
   * @param cancellable whether the first caller passed a signal.
   * @param abandoned takes a successful answer nobody waits for.
   */
  constructor(
    cancellable: boolean,
    private readonly abandoned: (data: T) => void,
  ) {
    this.signal = cancellable ? this.unwanted.signal : undefined;
    this.answer = new Promise((resolve, reject) => {
      this.resolveAnswer = resolve;
      this.rejectAnswer = reject;
    });
    this.answer.catch(() => undefined);
  }

  /** Sends the request. Call it once, after the first `wait`, so a signal aborted beforehand sends nothing. */
  start(run: (callers: RequestCallers) => Promise<VerifyResult<T>>): void {
    new Promise<VerifyResult<T>>((resolve) => resolve(run(this))).then(
      (result) => {
        this.settled = true;
        this.resolveAnswer(result);
        if (result.ok && this.waiting === 0) this.abandoned(result.data);
      },
      (reason: unknown) => {
        this.settled = true;
        this.rejectAnswer(reason);
      },
    ).catch(() => undefined);
  }

  /**
   * One caller's wait: the answer, or `cancelled` as soon as `signal` aborts (`sent`: whether a request that
   * was not refused had left, or may still leave for the callers that go on waiting). The only caller cancelling before the send gets the answer of the request it stopped.
   */
  wait(signal: AbortSignal | undefined, cancelled: (sent: boolean) => VerifyResult<T>): Promise<VerifyResult<T>> {
    this.waiting += 1;
    if (signal === undefined) return this.answer;
    return new Promise((resolve, reject) => {
      const onAbort = (): void => {
        if (this.settled) return;
        this.waiting -= 1;
        if (this.waiting === 0 && !this.sent) {
          this.unwanted.abort(signal.reason);
          if (!this.everSent) return;
        }
        resolve(cancelled(this.sent || this.waiting > 0));
      };
      this.answer.then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort));
      if (signal.aborted) onAbort();
      else signal.addEventListener('abort', onAbort, { once: true });
    });
  }

  /** `true` once every caller cancelled before the send: the request ends by itself and must not be joined. */
  stopped(): boolean {
    return this.unwanted.signal.aborted;
  }

  wanted(): boolean {
    return this.waiting > 0;
  }

  beforeSend(): boolean {
    if (this.waiting === 0) return false;
    this.sentBefore = this.sent;
    this.sent = true;
    this.everSent = true;
    return true;
  }

  refused(): void {
    this.sent = this.sentBefore;
  }
}
