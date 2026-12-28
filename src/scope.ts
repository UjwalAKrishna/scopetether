import { readFile } from "node:fs/promises";
import { isIP } from "node:net";
import {
  isLoopback,
  isPublic,
  parseRange,
  rangeContains,
  startOf,
} from "./address.ts";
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
  daily: DailyWindow | undefined;
}

/** Hours that come back every day, by the clock on the wall of one time zone. */
export interface DailyWindow {
  /** Minutes after midnight. `to` is smaller than `from` when the window runs past midnight. */
  from: number;
  to: number;
  /** As written in the scope file, for messages. */
  label: string;
  clock: Intl.DateTimeFormat;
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
  | "address-not-in-scope"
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

function timeOfDay(value: unknown, at: string): number {
  const raw = text(value, at);
  const [, hours, minutes] = /^([01]\d|2[0-4]):([0-5]\d)$/.exec(raw) ?? [];
  const time = Number(hours) * 60 + Number(minutes);
  if (hours === undefined || time > 24 * 60) {
    fail(at, `"${raw}" must be a time from 00:00 to 24:00`);
  }
  return time;
}

function dailyWindow(value: unknown, at: string): DailyWindow {
  const fields = object(value, at, ["from", "to", "timeZone"]);
  const from = timeOfDay(fields.from, `${at}.from`);
  const to = timeOfDay(fields.to, `${at}.to`);
  if (from === to) fail(at, '"from" and "to" must differ');
  if (from === 24 * 60) fail(`${at}.from`, "write midnight as 00:00");
  // Without a time zone the hours would depend on the machine.
  const timeZone = text(fields.timeZone, `${at}.timeZone`);
  let clock: Intl.DateTimeFormat;
  try {
    clock = new Intl.DateTimeFormat("en-GB", {
      timeZone,
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    });
  } catch {
    fail(
      `${at}.timeZone`,
      `"${timeZone}" is not a time zone; use a name like Europe/Berlin or UTC`,
    );
  }
  return { from, to, label: `${fields.from}-${fields.to} ${timeZone}`, clock };
}

function timeWindow(value: unknown, at: string): TimeWindow {
  const fields = object(value, at, ["from", "to", "daily"]);
  const from = instant(fields.from, `${at}.from`);
  const to = instant(fields.to, `${at}.to`);
  if (to <= from) fail(at, '"to" must be later than "from"');
  const daily = optional(fields.daily, `${at}.daily`, dailyWindow);
  return { from, to, daily };
}

function addressRange(raw: string, at: string): string {
  const range = parseRange(raw);
  if (!range) fail(at, `"${raw}" is not a CIDR range such as 10.0.0.0/24`);
  const start = startOf(range);
  // Someone who writes 10.0.0.5/24 may have meant one host or all of them.
  if (start !== startOf({ ...range, prefix: range.bytes.length * 8 })) {
    fail(
      at,
      `"${raw}" is not the start of a range; did you mean ${start}/${range.prefix}?`,
    );
  }
  return `${start}/${range.prefix}`;
}

function hostPattern(value: unknown, at: string): string {
  const raw = text(value, at);
  if (raw.includes("/")) return addressRange(raw, at);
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

/** Larger blocks are not something one engagement covers, but a typo such as /2 for /24. */
function allowedHost(value: unknown, at: string): string {
  const pattern = hostPattern(value, at);
  const range = pattern.includes("/") ? parseRange(pattern) : undefined;
  if (range) {
    const shortest = range.bytes.length === 4 ? 8 : 32;
    if (range.prefix < shortest) {
      fail(at, `"${pattern}" is too broad; use /${shortest} or longer`);
    }
  }
  return pattern;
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
    host: allowedHost(fields.host, `${at}.host`),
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

/** Whether a rule names an address or a range instead of a host name. */
const isAddressPattern = (pattern: string) =>
  pattern.includes("/") || isIP(pattern) !== 0;

/** Ranges match requests to an address only. Where a name leads is for `evaluateAddress`. */
export function hostMatches(pattern: string, host: string): boolean {
  if (isAddressPattern(pattern)) return rangeContains(pattern, host);
  return pattern.startsWith("*.")
    ? host.endsWith(pattern.slice(1)) && host.length > pattern.length - 1
    : pattern === host;
}

function withinDaily({ from, to, clock }: DailyWindow, now: number): boolean {
  const [hours = 0, minutes = 0] = clock.format(now).split(":").map(Number);
  const time = hours * 60 + minutes;
  return from < to ? time >= from && time < to : time >= from || time < to;
}

export const withinWindow = (window: TimeWindow, now: number): boolean =>
  now >= window.from &&
  now < window.to &&
  (!window.daily || withinDaily(window.daily, now));

const show = ({ from, to, daily }: TimeWindow) =>
  `${new Date(from).toISOString()} to ${new Date(to).toISOString()}${daily ? `, daily ${daily.label}` : ""}`;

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
  if (now !== undefined && !withinWindow(config.window, now)) {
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
    (rule) =>
      now === undefined || !rule.window || withinWindow(rule.window, now),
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

function isExcluded(
  config: Config,
  method: string,
  { scheme, host, port }: Endpoint,
  variants: string[],
): boolean {
  return config.deny.some(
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
}

/**
 * Decides whether a request that `evaluate` allowed may go to an address its host name resolves to.
 * If the scope lists addresses, it has to be one of them. If it lists names only, it has to be a
 * public one, so that a name cannot be pointed at this machine or the local network.
 */
export function evaluateAddress(
  config: Config,
  method: string,
  target: Target,
  address: string,
  now: number,
): Decision {
  const { host } = target;
  if (isIP(host) !== 0) return { allowed: true };
  const leads = `${host} resolves to ${address}`;
  const variants = pathVariants(target.path) ?? [];
  if (isExcluded(config, method, { ...target, host: address }, variants)) {
    return deny("excluded", `${leads}, which matches a deny rule`);
  }
  const isLocalName = host === "localhost" || host.endsWith(".localhost");
  if (isLocalName && isLoopback(address)) return { allowed: true };
  const listed = config.allow.filter((rule) => isAddressPattern(rule.host));
  if (listed.length === 0) {
    return isPublic(address)
      ? { allowed: true }
      : deny(
          "address-not-in-scope",
          `${leads}, which is not a public address; list it under "allow" if it is in scope`,
        );
  }
  return listed.some(
    (rule) =>
      rangeContains(rule.host, address) &&
      (!rule.window || withinWindow(rule.window, now)),
  )
    ? { allowed: true }
    : deny(
        "address-not-in-scope",
        `${leads}, which is not one of the addresses in the scope file`,
      );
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
  if (isExcluded(config, method, target, variants)) {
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
        ? `${target.path} is not in scope for ${target.host}`
        : `${target.path} can be read as ${outside}, which is not in scope`,
    );
  }
  return { allowed: true };
}
