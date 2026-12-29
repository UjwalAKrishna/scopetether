import { mkdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const POLL_MS = 200;

/**
 * One file for all gateways of a user. While it exists nothing is forwarded, and it survives a
 * restart, so traffic only starts again on purpose.
 */
export class KillSwitch {
  readonly file: string;

  constructor(home: string) {
    this.file = join(home, "KILL");
  }

  /** Any error other than "no such file" counts as on. */
  isOn(): boolean {
    try {
      statSync(this.file);
      return true;
    } catch (error) {
      return (error as NodeJS.ErrnoException).code !== "ENOENT";
    }
  }

  turnOn(): void {
    mkdirSync(join(this.file, ".."), { recursive: true, mode: 0o700 });
    writeFileSync(this.file, `${new Date().toISOString()}\n`);
  }

  turnOff(): void {
    rmSync(this.file, { force: true });
  }

  /** Calls back on every change. Returns a function that stops watching. */
  watch(onChange: (on: boolean) => void): () => void {
    let last = this.isOn();
    const timer = setInterval(() => {
      const on = this.isOn();
      if (on !== last) {
        last = on;
        onChange(on);
      }
    }, POLL_MS);
    timer.unref();
    return () => clearInterval(timer);
  }
}
