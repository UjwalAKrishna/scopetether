import { closeSync, openSync, writeSync } from "node:fs";

export type HeaderPairs = [name: string, value: string][];

export interface CapturedBody {
  text: string;
  encoding: "utf8" | "base64";
  truncated: boolean;
}

export type RequestKind = "client" | "refresh" | "replay";

export interface FrameTotals {
  frames: number;
  /** Payload bytes, without frame headers. */
  bytes: number;
}

export type LogEvent =
  | {
      event: "start";
      version: string;
      engagement: string;
      scopeSha256: string;
      window: { from: string; to: string; daily?: string };
      identity: string | null;
    }
  | { event: "stop" }
  | { event: "kill-switch"; on: boolean }
  | {
      event: "identity";
      identity: string;
      state: "refreshed" | "refresh-failed" | "paused";
      detail?: string;
    }
  | {
      event: "request";
      id: string;
      kind: RequestKind;
      identity: string | null;
      method: string;
      url: string;
      headers: HeaderPairs;
      bodySize: number;
      body?: CapturedBody;
    }
  | {
      event: "response";
      id: string;
      status: number;
      statusText: string;
      headers: HeaderPairs;
      bodySize: number;
      body?: CapturedBody;
      durationMs: number;
      remoteAddress: string | null;
      loggedOut: boolean;
      redirect?: { location: string; inScope: boolean };
    }
  | {
      /** Follows the response 101 when the socket closes. */
      event: "websocket";
      id: string;
      /** "client", "target", or the reason the gateway closed it. */
      closedBy: string;
      sent: FrameTotals;
      received: FrameTotals;
      durationMs: number;
    }
  | {
      event: "refused";
      id: string;
      method: string;
      url: string;
      reason: string;
      detail: string;
    }
  | {
      event: "error";
      /** Set when a request was sent, or was about to be. */
      id?: string;
      detail: string;
    };

export type LogRecord = { ts: string; session: string } & LogEvent;

const REDACTED = "[redacted]";
const SHORTEST_SECRET = 4;
const SENSITIVE_HEADERS = [
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-access-token",
];

/** Removes credentials before anything is written or printed. */
export class Redactor {
  readonly #headers = new Set(SENSITIVE_HEADERS);
  #secrets: string[] = [];

  addHeader(name: string): void {
    this.#headers.add(name.toLowerCase());
  }

  /** Very short values are skipped, because masking them would garble the log. */
  addSecret(value: string): void {
    if (value.length < SHORTEST_SECRET || this.#secrets.includes(value)) return;
    this.#secrets.push(value);
    this.#secrets.sort((a, b) => b.length - a.length);
  }

  text(value: string): string {
    let result = value;
    for (const secret of this.#secrets) {
      result = result.replaceAll(secret, REDACTED);
      result = result.replaceAll(encodeURIComponent(secret), REDACTED);
    }
    return result;
  }

  headers(pairs: HeaderPairs): HeaderPairs {
    return pairs.map(([name, value]) => [name, this.#header(name, value)]);
  }

  #header(name: string, value: string): string {
    const key = name.toLowerCase();
    if (!this.#headers.has(key)) return this.text(value);
    if (key === "cookie") {
      return value.replace(/=[^;]*/g, `=${REDACTED}`);
    }
    if (key === "set-cookie") {
      return this.text(value.replace(/=[^;]*/, `=${REDACTED}`));
    }
    const scheme = /^(Basic|Bearer|Digest|Token) /i.exec(value);
    return `${scheme?.[0] ?? ""}${REDACTED}`;
  }
}

/** Opened for appending only. A failed write throws, so an unlogged request is never sent. */
export class SessionLog {
  readonly file: string;
  readonly redactor = new Redactor();
  readonly #fd: number;
  readonly #session: string;
  readonly #onRecord: ((record: LogRecord) => void) | undefined;

  constructor(
    file: string,
    session: string,
    onRecord?: (record: LogRecord) => void,
  ) {
    this.file = file;
    this.#session = session;
    this.#onRecord = onRecord;
    this.#fd = openSync(file, "a", 0o600);
  }

  write(event: LogEvent): void {
    const record: LogRecord = {
      ts: new Date().toISOString(),
      session: this.#session,
      ...this.#redact(event),
    };
    writeSync(this.#fd, `${JSON.stringify(record)}\n`);
    this.#onRecord?.(record);
  }

  close(): void {
    closeSync(this.#fd);
  }

  #redact(event: LogEvent): LogEvent {
    const copy: LogEvent = { ...event };
    if ("url" in copy) copy.url = this.redactor.text(copy.url);
    if ("detail" in copy && copy.detail !== undefined) {
      copy.detail = this.redactor.text(copy.detail);
    }
    if ("headers" in copy) copy.headers = this.redactor.headers(copy.headers);
    if ("body" in copy && copy.body?.encoding === "utf8") {
      copy.body = { ...copy.body, text: this.redactor.text(copy.body.text) };
    }
    if ("redirect" in copy && copy.redirect) {
      copy.redirect = {
        ...copy.redirect,
        location: this.redactor.text(copy.redirect.location),
      };
    }
    return copy;
  }
}
