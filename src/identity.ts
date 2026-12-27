import { validateHeaderName, validateHeaderValue } from "node:http";
import type { HeaderPairs, Redactor } from "./log.ts";
import { Refusal } from "./refusal.ts";
import {
  type BodyTemplate,
  ConfigError,
  hostMatches,
  type IdentityConfig,
  type LoggedOutConfig,
  type RefreshConfig,
} from "./scope.ts";
import type { Target } from "./target.ts";

/** Consecutive failures after which an identity stays paused, so that accounts are not locked out. */
const MAX_FAILURES = 3;

export interface RefreshRequest {
  method: string;
  target: Target;
  headers: HeaderPairs;
  body: Buffer;
}

export interface RefreshResponse {
  status: number;
  headers: HeaderPairs;
  body: string;
}

/** Sends the refresh request and hands the response to `use` before it is logged. */
export type SendRefresh = (
  request: RefreshRequest,
  use: (response: RefreshResponse) => void,
) => Promise<void>;

export interface Credentials {
  generation: number;
  headers: HeaderPairs;
  cookies: Map<string, string>;
}

type Report = (
  state: "refreshed" | "refresh-failed" | "paused",
  detail?: string,
) => void;

export function matchesLoggedOut(
  pattern: LoggedOutConfig,
  response: RefreshResponse,
): boolean {
  const location = headerValue(response.headers, "location");
  return (
    pattern.status.includes(response.status) ||
    (pattern.location !== undefined &&
      response.status >= 300 &&
      response.status < 400 &&
      (location?.includes(pattern.location) ?? false)) ||
    (pattern.body !== undefined && response.body.includes(pattern.body))
  );
}

function headerValue(headers: HeaderPairs, name: string): string | undefined {
  return headers.find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1];
}

function jsonValue(body: string, path: string): string | undefined {
  let value: unknown;
  try {
    value = JSON.parse(body);
  } catch {
    return undefined;
  }
  for (const key of path.split(".")) {
    if (typeof value !== "object" || value === null) return undefined;
    value = (value as Record<string, unknown>)[key];
  }
  return typeof value === "string" || typeof value === "number"
    ? String(value)
    : undefined;
}

/** The live state of one identity: its secrets, and whether its session can be trusted. */
export class IdentitySession {
  readonly name: string;
  readonly loggedOut: LoggedOutConfig | undefined;
  readonly #config: IdentityConfig;
  readonly #env: NodeJS.ProcessEnv;
  readonly #redactor: Redactor;
  readonly #send: SendRefresh;
  readonly #report: Report;
  readonly #cookies = new Map<string, string>();
  readonly #headers: HeaderPairs;
  readonly #captured = new Map<string, string>();
  readonly #refreshRequest: RefreshRequest | undefined;
  #generation = 0;
  #needsLogin: boolean;
  #failures = 0;
  #pausedBecause: string | undefined;
  #refreshing: Promise<void> | undefined;

  constructor(
    config: IdentityConfig,
    env: NodeJS.ProcessEnv,
    redactor: Redactor,
    send: SendRefresh,
    report: Report,
  ) {
    this.name = config.name;
    this.loggedOut = config.loggedOut;
    this.#config = config;
    this.#env = env;
    this.#redactor = redactor;
    this.#send = send;
    this.#report = report;

    this.#headers = Object.entries(config.headers).map(([name, value]) => {
      redactor.addHeader(name);
      return [name, this.#fromEnv(value)];
    });
    for (const [name, value] of Object.entries(config.cookies)) {
      this.#setCookie(name, this.#fromEnv(value));
    }
    const { refresh } = config;
    this.#refreshRequest = refresh && this.#buildRefresh(refresh);
    this.#needsLogin =
      refresh !== undefined &&
      (Object.keys(refresh.capture).length > 0 ||
        (this.#headers.length === 0 && this.#cookies.size === 0));
    if (!this.#needsLogin) this.#credentials(); // report bad values at start-up
  }

  appliesTo(host: string): boolean {
    return this.#config.hosts.some((pattern) => hostMatches(pattern, host));
  }

  /** Waits for a running refresh. Throws while the identity is paused. */
  async credentials(): Promise<Credentials> {
    this.#refusePaused();
    if (this.#refreshing || this.#needsLogin) await this.#refresh();
    this.#refusePaused();
    return this.#credentials();
  }

  /** Called when a response shows that credentials of this generation no longer work. */
  async renew(generation: number): Promise<void> {
    this.#refusePaused();
    if (generation < this.#generation) return; // another request has already renewed them
    if (!this.#refreshRequest) {
      this.#pause("the session has ended and no refresh request is configured");
      this.#refusePaused();
    }
    await this.#refresh();
  }

  /** Called when a replay with fresh credentials still looks logged out. */
  stillLoggedOut(): Refusal {
    this.#fail("the response still looks logged out after a refresh");
    return new Refusal(
      503,
      "logged-out",
      `${this.name} is still logged out after a refresh`,
    );
  }

  worked(): void {
    this.#failures = 0;
  }

  #refusePaused(): void {
    if (this.#pausedBecause !== undefined) {
      throw new Refusal(
        503,
        "identity-paused",
        `${this.name} is paused until the gateway restarts: ${this.#pausedBecause}`,
      );
    }
  }

  #pause(because: string): void {
    this.#pausedBecause = because;
    this.#report("paused", because);
  }

  #fail(because: string): void {
    this.#failures++;
    this.#report("refresh-failed", because);
    if (this.#failures >= MAX_FAILURES) {
      this.#pause(
        `${MAX_FAILURES} failures in a row, the last one: ${because}`,
      );
    }
  }

  #refresh(): Promise<void> {
    this.#refreshing ??= this.#runRefresh().finally(() => {
      this.#refreshing = undefined;
    });
    return this.#refreshing;
  }

  async #runRefresh(): Promise<void> {
    if (!this.#refreshRequest) return;
    let problem: string | undefined;
    try {
      await this.#send(this.#refreshRequest, (response) => {
        problem = this.#accept(response);
      });
    } catch (error) {
      // The kill switch and a closed window say nothing about the credentials.
      if (error instanceof Refusal) throw error;
      problem = (error as Error).message;
    }
    if (problem !== undefined) {
      this.#fail(problem);
      throw new Refusal(
        503,
        "refresh-failed",
        `could not refresh ${this.name}: ${problem}`,
      );
    }
    this.#needsLogin = false;
    this.#generation++;
    this.#report("refreshed");
  }

  /** Takes the new credentials from a refresh response, or says why it cannot. */
  #accept(response: RefreshResponse): string | undefined {
    const captured = new Map<string, string>();
    const capture = this.#config.refresh?.capture ?? {};
    for (const [name, source] of Object.entries(capture)) {
      const at = source.slice(source.indexOf(":") + 1);
      const value = source.startsWith("json:")
        ? jsonValue(response.body, at)
        : headerValue(response.headers, at);
      if (value) {
        this.#redactor.addSecret(value);
        captured.set(name, value);
      }
    }
    if (response.status >= 400) {
      return `the refresh request returned ${response.status}`;
    }
    if (this.loggedOut && matchesLoggedOut(this.loggedOut, response)) {
      return "the refresh response itself looks logged out";
    }
    for (const [name, source] of Object.entries(capture)) {
      if (!captured.has(name)) {
        return `the refresh response has no ${source} to use as {{${name}}}`;
      }
    }
    const cookies = response.headers
      .filter(([name]) => name.toLowerCase() === "set-cookie")
      .map(([, value]) => /^\s*([^=;\s]+)=([^;]*)/.exec(value))
      .filter((match) => match !== null);
    if (cookies.length === 0 && captured.size === 0) {
      return "the refresh response set no cookie and nothing is captured from it";
    }
    for (const [name, value] of captured) this.#captured.set(name, value);
    for (const [, name = "", value = ""] of cookies) {
      if (value === "") this.#cookies.delete(name);
      else this.#setCookie(name, value);
    }
    try {
      this.#credentials();
    } catch (error) {
      return (error as Error).message;
    }
    return undefined;
  }

  #setCookie(name: string, value: string): void {
    this.#redactor.addSecret(value);
    this.#cookies.set(name, value);
  }

  #credentials(): Credentials {
    const fill = (template: string) =>
      template.replace(
        /\{\{(\w+)\}\}/g,
        (_, name: string) => this.#captured.get(name) ?? "",
      );
    const headers: HeaderPairs = this.#headers.map(([name, value]) => [
      name,
      fill(value),
    ]);
    const cookies = new Map(
      [...this.#cookies].map(([name, value]) => [name, fill(value)]),
    );
    for (const [name, value] of headers) checkHeader(this.name, name, value);
    for (const [name, value] of cookies) {
      checkHeader(this.name, "Cookie", `${name}=${value}`);
    }
    return { generation: this.#generation, headers, cookies };
  }

  #buildRefresh(refresh: RefreshConfig): RefreshRequest {
    const headers: HeaderPairs = Object.entries(refresh.headers).map(
      ([name, value]) => {
        const filled = this.#fromEnv(value);
        checkHeader(this.name, name, filled);
        return [name, filled];
      },
    );
    for (const source of Object.values(refresh.capture)) {
      if (source.startsWith("header:")) {
        this.#redactor.addHeader(source.slice("header:".length));
      }
    }
    const { type, body } = this.#body(refresh.body);
    if (type && !headerValue(headers, "content-type")) {
      headers.push(["Content-Type", type]);
    }
    return {
      method: refresh.method,
      target: refresh.target,
      headers,
      body: Buffer.from(body),
    };
  }

  #body(template: BodyTemplate | undefined): { type?: string; body: string } {
    switch (template?.kind) {
      case undefined:
        return { body: "" };
      case "text":
        return { body: this.#fromEnv(template.value) };
      case "form": {
        const form = new URLSearchParams();
        for (const [name, value] of Object.entries(template.value)) {
          form.append(name, this.#fromEnv(value));
        }
        return {
          type: "application/x-www-form-urlencoded",
          body: form.toString(),
        };
      }
      case "json":
        return {
          type: "application/json",
          body: JSON.stringify(template.value, (_, value: unknown) =>
            typeof value === "string" ? this.#fromEnv(value) : value,
          ),
        };
    }
  }

  /** Replaces ${NAME} with an environment variable and remembers the value as a secret. */
  #fromEnv(template: string): string {
    return template.replace(/\$\{(\w+)\}/g, (_, name: string) => {
      const value = this.#env[name];
      if (!value) {
        throw new ConfigError(
          `identities.${this.#config.name}: environment variable ${name} is not set`,
        );
      }
      this.#redactor.addSecret(value);
      return value;
    });
  }
}

function checkHeader(identity: string, name: string, value: string): void {
  try {
    validateHeaderName(name);
    validateHeaderValue(name, value);
  } catch {
    // The value is a secret, so it is not part of the message.
    throw new ConfigError(
      `identities.${identity}: the value for "${name}" is not a valid header`,
    );
  }
}
