import { readFile } from "node:fs/promises";
import { isIP } from "node:net";
import {
  defaultPort,
  parseAuthority,
  parseTarget,
  pathVariants,
  type Scheme,
  type Target,
} from "./target.ts";

export class ConfigError extends Error {}

export interface TimeWindow {
  from: number;
  to: number;
}

interface Rule {
  host: string;
  /** undefined means any scheme. */
  schemes: Scheme[] | undefined;
  /** undefined means the default port of the scheme in an allow rule, any port in a deny rule. */
  ports: number[] | undefined;
  /** undefined means any method. Allow rules always list their methods. */
  methods: string[] | undefined;
  paths: RegExp[];
}

export interface AllowRule extends Rule {
  window: TimeWindow | undefined;
}

export interface RefreshConfig {
  method: string;
  url: string;
  target: Target;
  headers: Record<string, string>;
  body: BodyTemplate | undefined;
  /** Placeholder name to "json:<path>" or "header:<name>". */
  capture: Record<string, string>;
}

export type BodyTemplate =
  | { kind: "text"; value: string }
  | { kind: "form"; value: Record<string, string> }
  | { kind: "json"; value: unknown };

export interface LoggedOutConfig {
  status: number[];
  location: string | undefined;
  body: string | undefined;
}

export interface IdentityConfig {
  name: string;
  hosts: string[];
  headers: Record<string, string>;
  cookies: Record<string, string>;
  loggedOut: LoggedOutConfig | undefined;
  refresh: RefreshConfig | undefined;
}

export interface Config {
  engagement: string;
  window: TimeWindow;
  allow: AllowRule[];
  deny: Rule[];
  rate: { requestsPerSecond: number; maxConcurrent: number };
  allowInvalidCertificates: string[];
  identities: Map<string, IdentityConfig>;
}

export type DenyReason =
  | "outside-window"
  | "host-not-in-scope"
  | "port-not-in-scope"
  | "method-not-in-scope"
  | "path-not-in-scope"
  | "excluded";

export type Decision =
  { allowed: true } | { allowed: false; reason: DenyReason; detail: string };

/** Name a client can send to go without the gateway's default identity. */
export const ANONYMOUS = "anonymous";

const SAFE_METHODS = ["GET", "HEAD", "OPTIONS"];
const DEFAULT_RATE = { requestsPerSecond: 10, maxConcurrent: 10 };

type Fields = Record<string, unknown>;

function fail(at: string, message: string): never {
  throw new ConfigError(`${at}: ${message}`);
}

function object(value: unknown, at: string, keys?: string[]): Fields {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    fail(at, "expected an object");
  }
  const fields = value as Fields;
  if (keys) {
    for (const key of Object.keys(fields)) {
      if (!keys.includes(key)) {
        fail(at, `unknown key "${key}" (known: ${keys.join(", ")})`);
      }
    }
  }
  return fields;
}

function text(value: unknown, at: string): string {
  if (typeof value !== "string" || value.trim() === "") {
    fail(at, "expected a non-empty string");
  }
  return value;
}

function list<T>(
  value: unknown,
  at: string,
  item: (value: unknown, at: string) => T,
): T[] {
  if (!Array.isArray(value) || value.length === 0) {
    fail(at, "expected a non-empty list");
  }
  return value.map((entry, index) => item(entry, `${at}[${index}]`));
}

function optional<T>(
  value: unknown,
  at: string,
  parse: (value: unknown, at: string) => T,
): T | undefined {
  return value === undefined ? undefined : parse(value, at);
}

function strings(value: unknown, at: string): Record<string, string> {
  const fields = object(value, at);
  for (const [key, entry] of Object.entries(fields)) {
    if (typeof entry !== "string") fail(`${at}.${key}`, "expected a string");
  }
  return fields as Record<string, string>;
}

function numberIn(min: number, max: number, whole: boolean) {
  return (value: unknown, at: string): number => {
    if (
      typeof value !== "number" ||
      !(value >= min && value <= max) ||
      (whole && !Number.isInteger(value))
    ) {
      fail(
        at,
        `expected a ${whole ? "whole " : ""}number from ${min} to ${max}`,
      );
    }
    return value;
  };
}

function instant(value: unknown, at: string): number {
  const raw = text(value, at);
  // Without an offset the window would depend on the time zone of the machine.
  if (
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:\d\d)$/.test(raw)
  ) {
    fail(
      at,
      `"${raw}" must look like 2026-01-31T09:00:00Z, with Z or an offset`,
    );
  }
  const time = Date.parse(raw);
  if (Number.isNaN(time)) fail(at, `"${raw}" is not a valid date`);
  return time;
}

function timeWindow(value: unknown, at: string): TimeWindow {
  const fields = object(value, at, ["from", "to"]);
  const from = instant(fields.from, `${at}.from`);
  const to = instant(fields.to, `${at}.to`);
  if (to <= from) fail(at, '"to" must be later than "from"');
  return { from, to };
}

function hostPattern(value: unknown, at: string): string {
  const raw = text(value, at);
  const wildcard = raw.startsWith("*.");
  const name = wildcard ? raw.slice(2) : raw;
  if (name.includes("*")) {
    fail(at, `"${raw}": a wildcard is only allowed as a leading "*."`);
  }
  let host: string;
  try {
    const bare = isIP(name) === 6 ? `[${name}]` : name;
    const parsed = parseAuthority(bare, "http");
    if (parsed.port !== 80 || /:\d+$/.test(bare)) {
      fail(at, `"${raw}": put the port in "ports"`);
    }
    host = parsed.host;
  } catch (error) {
    if (error instanceof ConfigError) throw error;
    fail(at, `"${raw}" is not a valid host`);
  }
  if (wildcard && (isIP(host) !== 0 || !host.includes("."))) {
    fail(at, `"${raw}" is too broad; use *.<domain>.<suffix>`);
  }
  return wildcard ? `*.${host}` : host;
}

function method(value: unknown, at: string): string {
  const raw = text(value, at);
  if (!/^[A-Z][A-Z-]*$/.test(raw) || raw === "CONNECT") {
    fail(at, `"${raw}" is not a usable method; write it in upper case`);
  }
  return raw;
}

function scheme(value: unknown, at: string): Scheme {
  if (value !== "http" && value !== "https") {
    fail(at, 'expected "http" or "https"');
  }
  return value;
}

/** `*` matches within a segment, `**` across segments, and `/api/**` also matches `/api`. */
function pathPattern(ignoreCase: boolean) {
  return (value: unknown, at: string): RegExp => {
    const raw = text(value, at);
    if (!raw.startsWith("/")) fail(at, `"${raw}" must start with /`);
    if (/[?#]/.test(raw)) {
      fail(at, `"${raw}": only the path is matched, not a query or fragment`);
    }
    const source = raw
      .split(/(\/\*\*$|\*\*|\*)/)
      .map((part) => {
        if (part === "/**") return "(?:/.*)?";
        if (part === "**") return ".*";
        if (part === "*") return "[^/]*";
        return part.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&");
      })
      .join("");
    return new RegExp(`^${source}$`, ignoreCase ? "is" : "s");
  };
}

const port = numberIn(1, 65535, true);

function allowRule(value: unknown, at: string): AllowRule {
  const fields = object(value, at, [
    "host",
    "schemes",
    "ports",
    "methods",
    "paths",
    "window",
  ]);
  return {
    host: hostPattern(fields.host, `${at}.host`),
    schemes: optional(fields.schemes, `${at}.schemes`, (v, a) =>
      list(v, a, scheme),
    ),
    ports: optional(fields.ports, `${at}.ports`, (v, a) => list(v, a, port)),
    methods:
      optional(fields.methods, `${at}.methods`, (v, a) => list(v, a, method)) ??
      SAFE_METHODS,
    paths: list(fields.paths ?? ["/**"], `${at}.paths`, pathPattern(false)),
    window: optional(fields.window, `${at}.window`, timeWindow),
  };
}

function denyRule(value: unknown, at: string): Rule {
  const fields = object(value, at, [
    "host",
    "schemes",
    "ports",
    "methods",
    "paths",
  ]);
  return {
    host: hostPattern(fields.host, `${at}.host`),
    schemes: optional(fields.schemes, `${at}.schemes`, (v, a) =>
      list(v, a, scheme),
    ),
    ports: optional(fields.ports, `${at}.ports`, (v, a) => list(v, a, port)),
    methods: optional(fields.methods, `${at}.methods`, (v, a) =>
      list(v, a, method),
    ),
    // Many servers ignore case in paths, so an exclusion does too.
    paths: list(fields.paths ?? ["/**"], `${at}.paths`, pathPattern(true)),
  };
}

function loggedOut(value: unknown, at: string): LoggedOutConfig {
  const fields = object(value, at, ["status", "location", "body"]);
  const parsed = {
    status:
      optional(fields.status, `${at}.status`, (v, a) =>
        list(v, a, numberIn(100, 599, true)),
      ) ?? [],
    location: optional(fields.location, `${at}.location`, text),
    body: optional(fields.body, `${at}.body`, text),
  };
  if (Object.keys(fields).length === 0) {
    fail(at, "expected at least one of status, location, body");
  }
  return parsed;
}

function bodyTemplate(fields: Fields, at: string): BodyTemplate | undefined {
  const given = ["body", "form", "json"].filter((k) => fields[k] !== undefined);
  if (given.length > 1) fail(at, `use only one of ${given.join(", ")}`);
  if (fields.body !== undefined) {
    return { kind: "text", value: text(fields.body, `${at}.body`) };
  }
  if (fields.form !== undefined) {
    return { kind: "form", value: strings(fields.form, `${at}.form`) };
  }
  if (fields.json !== undefined) return { kind: "json", value: fields.json };
  return undefined;
}

function refresh(value: unknown, at: string): RefreshConfig {
  const fields = object(value, at, [
    "method",
    "url",
    "headers",
    "body",
    "form",
    "json",
    "capture",
  ]);
  const url = text(fields.url, `${at}.url`);
  let target: Target;
  try {
    target = parseTarget(url);
  } catch (error) {
    fail(`${at}.url`, (error as Error).message);
  }
  const capture = strings(fields.capture ?? {}, `${at}.capture`);
  for (const [name, source] of Object.entries(capture)) {
    if (!/^\w+$/.test(name)) {
      fail(`${at}.capture`, `"${name}" must be letters, digits or _`);
    }
    if (!/^(json|header):.+$/.test(source)) {
      fail(
        `${at}.capture.${name}`,
        'expected "json:<path>" or "header:<name>"',
      );
    }
  }
  return {
    method: method(fields.method ?? "POST", `${at}.method`),
    url,
    target,
    headers: strings(fields.headers ?? {}, `${at}.headers`),
    body: bodyTemplate(fields, at),
    capture,
  };
}

function identity(name: string, value: unknown, at: string): IdentityConfig {
  if (!/^[\w.-]+$/.test(name) || name === ANONYMOUS) {
    fail(at, `"${name}" is not a usable identity name`);
  }
  const fields = object(value, at, [
    "hosts",
    "headers",
    "cookies",
    "loggedOut",
    "refresh",
  ]);
  const parsed: IdentityConfig = {
    name,
    hosts: list(fields.hosts, `${at}.hosts`, hostPattern),
    headers: strings(fields.headers ?? {}, `${at}.headers`),
    cookies: strings(fields.cookies ?? {}, `${at}.cookies`),
    loggedOut: optional(fields.loggedOut, `${at}.loggedOut`, loggedOut),
    refresh: optional(fields.refresh, `${at}.refresh`, refresh),
  };
  if (
    Object.keys(parsed.headers).length === 0 &&
    Object.keys(parsed.cookies).length === 0 &&
    !parsed.refresh
  ) {
    fail(at, "expected headers, cookies or a refresh request");
  }
  const captured = Object.keys(parsed.refresh?.capture ?? {});
  for (const template of [
    ...Object.values(parsed.headers),
    ...Object.values(parsed.cookies),
  ]) {
    for (const [, used] of template.matchAll(/\{\{(\w+)\}\}/g)) {
      if (!captured.includes(used ?? "")) {
        fail(at, `{{${used}}} is not in refresh.capture`);
      }
    }
  }
  return parsed;
}

export function parseConfig(value: unknown): Config {
  const fields = object(value, "scope file", [
    "engagement",
    "window",
    "allow",
    "deny",
    "rate",
    "allowInvalidCertificates",
    "identities",
  ]);
  const rate = object(fields.rate ?? {}, "rate", [
    "requestsPerSecond",
    "maxConcurrent",
  ]);
  const config: Config = {
    engagement: text(fields.engagement, "engagement"),
    window: timeWindow(fields.window, "window"),
    allow: list(fields.allow, "allow", allowRule),
    deny:
      fields.deny === undefined ||
      (Array.isArray(fields.deny) && fields.deny.length === 0)
        ? []
        : list(fields.deny, "deny", denyRule),
    rate: {
      requestsPerSecond:
        optional(
          rate.requestsPerSecond,
          "rate.requestsPerSecond",
          numberIn(0.01, 1000, false),
        ) ?? DEFAULT_RATE.requestsPerSecond,
      maxConcurrent:
        optional(
          rate.maxConcurrent,
          "rate.maxConcurrent",
          numberIn(1, 100, true),
        ) ?? DEFAULT_RATE.maxConcurrent,
    },
    allowInvalidCertificates:
      optional(
        fields.allowInvalidCertificates,
        "allowInvalidCertificates",
        (v, a) => list(v, a, hostPattern),
      ) ?? [],
    identities: new Map(),
  };
  for (const [name, entry] of Object.entries(
    object(fields.identities ?? {}, "identities"),
  )) {
    const at = `identities.${name}`;
    const parsed = identity(name, entry, at);
    if (parsed.refresh) {
      const { method, target } = parsed.refresh;
      const decision = evaluate(config, method, target, undefined);
      if (!decision.allowed) {
        fail(
          `${at}.refresh`,
          `the request is not in scope: ${decision.detail}`,
        );
      }
    }
    config.identities.set(name, parsed);
  }
  return config;
}

export async function loadConfig(
  file: string,
): Promise<{ config: Config; source: string }> {
  let source: string;
  try {
    source = await readFile(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new ConfigError(
        `No scope file at ${file}. Create one with "scopetether init <host> --engagement <text>".`,
      );
    }
    throw error;
  }
  let value: unknown;
  try {
    value = JSON.parse(source.replace(/^\uFEFF/, ""));
  } catch (error) {
    throw new ConfigError(
      `${file} is not valid JSON: ${(error as Error).message}`,
    );
  }
  return { config: parseConfig(value), source };
}

export function hostMatches(pattern: string, host: string): boolean {
  return pattern.startsWith("*.")
    ? host.endsWith(pattern.slice(1)) && host.length > pattern.length - 1
    : pattern === host;
}

const within = (window: TimeWindow, now: number) =>
  now >= window.from && now < window.to;

const show = (window: TimeWindow) =>
  `${new Date(window.from).toISOString()} to ${new Date(window.to).toISOString()}`;

function deny(reason: DenyReason, detail: string): Decision {
  return { allowed: false, reason, detail };
}

type Endpoint = Pick<Target, "scheme" | "host" | "port">;

/** The allow rules that cover a host and port at this time, or the reason there are none. */
function candidates(
  config: Config,
  { scheme, host, port }: Endpoint,
  now: number | undefined,
): AllowRule[] | Decision {
  if (now !== undefined && !within(config.window, now)) {
    return deny(
      "outside-window",
      `the engagement window is ${show(config.window)}`,
    );
  }
  const byHost = config.allow.filter((rule) => hostMatches(rule.host, host));
  if (byHost.length === 0) {
    return deny("host-not-in-scope", `${host} is not in the scope file`);
  }
  const byPort = byHost.filter(
    (rule) =>
      (rule.schemes?.includes(scheme) ?? true) &&
      (rule.ports?.includes(port) ?? port === defaultPort(scheme)),
  );
  if (byPort.length === 0) {
    return deny(
      "port-not-in-scope",
      `${scheme} on port ${port} is not in scope for ${host}`,
    );
  }
  const open = byPort.filter(
    (rule) => now === undefined || !rule.window || within(rule.window, now),
  );
  if (open.length === 0) {
    return deny("outside-window", `no rule for ${host} is active right now`);
  }
  return open;
}

/** Whether anything at all is in scope on a host and port. Used before opening a tunnel. */
export function evaluateEndpoint(
  config: Config,
  endpoint: Endpoint,
  now: number | undefined,
): Decision {
  const rules = candidates(config, endpoint, now);
  return Array.isArray(rules) ? { allowed: true } : rules;
}

/** Decides one request. Without `now`, time windows are not checked. */
export function evaluate(
  config: Config,
  method: string,
  target: Target,
  now: number | undefined,
): Decision {
  const open = candidates(config, target, now);
  if (!Array.isArray(open)) return open;

  const rules = open.filter((rule) => rule.methods?.includes(method));
  if (rules.length === 0) {
    return deny(
      "method-not-in-scope",
      `${method} is not in scope for ${target.host}`,
    );
  }
  const variants = pathVariants(target.path);
  if (!variants) {
    return deny("path-not-in-scope", "the path is encoded too many times");
  }
  const { scheme, host, port } = target;
  const excluded = config.deny.some(
    (rule) =>
      hostMatches(rule.host, host) &&
      (rule.schemes?.includes(scheme) ?? true) &&
      (rule.ports?.includes(port) ?? true) &&
      (rule.methods?.includes(method) ?? true) &&
      variants.some((variant) =>
        rule.paths.some(
          (path) => path.test(variant) || path.test(variant.replace(/\/$/, "")),
        ),
      ),
  );
  if (excluded) {
    return deny("excluded", `${target.path} matches a deny rule`);
  }
  const outside = variants.find(
    (variant) =>
      !rules.some((rule) => rule.paths.some((path) => path.test(variant))),
  );
  if (outside !== undefined) {
    return deny(
      "path-not-in-scope",
      outside === target.path
        ? `${target.path} is not in scope for ${host}`
        : `${target.path} can be read as ${outside}, which is not in scope`,
    );
  }
  return { allowed: true };
}
