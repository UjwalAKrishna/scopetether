export class QueueFullError extends Error {}

const MAX_QUEUE = 1000;

interface Waiting {
  start: (release: () => void) => void;
}

/** Spaces starts evenly (no bursts) and caps how many run at once. */
export class Limiter {
  readonly #intervalMs: number;
  readonly #maxConcurrent: number;
  readonly #queue: Waiting[] = [];
  #active = 0;
  #nextStart = 0;
  #timer: NodeJS.Timeout | undefined;

  constructor(requestsPerSecond: number, maxConcurrent: number) {
    this.#intervalMs = 1000 / requestsPerSecond;
    this.#maxConcurrent = maxConcurrent;
  }

  /** Resolves with a release function when it is this caller's turn. */
  acquire(signal: AbortSignal): Promise<() => void> {
    return new Promise((resolve, reject) => {
      if (signal.aborted) {
        reject(signal.reason);
        return;
      }
      if (this.#queue.length >= MAX_QUEUE) {
        reject(new QueueFullError(`${MAX_QUEUE} requests are already waiting`));
        return;
      }
      const onAbort = () => {
        this.#queue.splice(this.#queue.indexOf(waiting), 1);
        reject(signal.reason);
      };
      const waiting: Waiting = {
        start: (release) => {
          signal.removeEventListener("abort", onAbort);
          resolve(release);
        },
      };
      signal.addEventListener("abort", onAbort, { once: true });
      this.#queue.push(waiting);
      this.#pump();
    });
  }

  #pump(): void {
    if (this.#timer) return;
    while (this.#queue.length > 0 && this.#active < this.#maxConcurrent) {
      // performance.now() does not jump when the system clock is changed.
      const now = performance.now();
      if (now < this.#nextStart) {
        this.#timer = setTimeout(
          () => {
            this.#timer = undefined;
            this.#pump();
          },
          Math.ceil(this.#nextStart - now),
        );
        return;
      }
      this.#nextStart = now + this.#intervalMs;
      this.#active++;
      let released = false;
      this.#queue.shift()?.start(() => {
        if (released) return;
        released = true;
        this.#active--;
        this.#pump();
      });
    }
  }
}
