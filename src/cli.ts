#!/usr/bin/env node
import { randomBytes } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { text as readAll } from "node:stream/consumers";
import { parseArgs, styleText } from "node:util";
import { caPaths, ensureAuthority } from "./ca.ts";
import { Gateway } from "./gateway.ts";
import { parseLog, toHar } from "./har.ts";
import { KillSwitch } from "./killswitch.ts";
import { type LogRecord, SessionLog } from "./log.ts";
import { proxyEnvironment, runChild, TERMINAL_SIGNALS } from "./run.ts";
import { evaluate, loadConfig, parseConfig, withinWindow } from "./scope.ts";
import { parseAuthority, parseTarget } from "./target.ts";

const HELP = `Usage: scopetether <command> [flags]

A local proxy that holds any security testing tool to an authorised scope.
Only test systems you have written permission to test.

Commands:
  init <host|url|cidr>   Write a starter scope file, valid for 24 hours
  check [METHOD] <url>   Say whether a request is in scope ("-" reads lines from stdin)
  start                  Run the gateway until Ctrl-C
  run -- <cmd> [args]    Run one command behind a gateway
  kill                   Stop all traffic now, in every gateway of this user
  resume                 Turn the kill switch off
  export <log>           Print a HAR file made from a log ("-" reads stdin)
  ca                     Create or show the local CA

Flags:
  --engagement <text>    init: who authorised the test, or a reference (required)
  --scope <file>         check, start, run: scope file (default: scope.json);
                         init: the file to write
  --identity <name>      start, run: identity for requests that do not name one
  --port <n>             start, run: port on 127.0.0.1 (default: 18100 for start,
                         any free port for run)
  --log <file>           start, run: log file (default: scopetether.jsonl)
  --log-bodies           start, run: log the first 64 KiB of each body too
  --out <file>           export: write to a file instead of stdout
  --renew                ca: replace the CA
  --json                 check, ca: print JSON
  -h, --help             Show this help
  -v, --version          Show the version

Exit codes: 0 success, 1 out of scope (check), 2 usage or runtime error.
"run" exits with the code of the command it ran.
`;

const OPTIONS = {
  engagement: { type: "string" },
  scope: { type: "string" },
  identity: { type: "string" },
  port: { type: "string" },
  log: { type: "string" },
  "log-bodies": { type: "boolean" },
  out: { type: "string" },
  renew: { type: "boolean" },
  json: { type: "boolean" },
  help: { type: "boolean", short: "h" },
  version: { type: "boolean", short: "v" },
} as const;

type Flag = keyof typeof OPTIONS;

const GATEWAY_FLAGS: Flag[] = [
  "scope",
  "identity",
  "port",
  "log",
  "log-bodies",
];
const FLAGS: Record<string, Flag[]> = {
  init: ["engagement", "scope"],
  check: ["scope", "json"],
  start: GATEWAY_FLAGS,
  run: GATEWAY_FLAGS,
  kill: [],
  resume: [],
  export: ["out"],
  ca: ["renew", "json"],
};

class UsageError extends Error {}

function parseCommandLine(args: string[]) {
  // Everything after "--" belongs to the command that "run" starts.
  const split = args.indexOf("--");
  const own = split === -1 ? args : args.slice(0, split);
  const child = split === -1 ? [] : args.slice(split + 1);
  // A lone "-" means stdin.
  const { values, positionals } = parseArgs({
    args: own,
    allowPositionals: true,
    options: OPTIONS,
  });
  const [command, ...rest] = positionals;
  if (values.help || values.version || command === undefined) {
    return {
      command: values.version ? "version" : "help",
      rest,
      values,
      child,
    };
  }
  const allowed = FLAGS[command];
  if (!allowed) throw new UsageError(`Unknown command "${command}"`);
  for (const flag of Object.keys(values) as Flag[]) {
    if (!allowed.includes(flag)) {
      throw new UsageError(`--${flag} does not apply to "${command}"`);
    }
  }
  if (child.length > 0 && command !== "run") {
    throw new UsageError(`"${command}" takes nothing after --`);
  }
  return { command, rest, values, child };
}

type Values = ReturnType<typeof parseCommandLine>["values"];

function useColour(stream: NodeJS.WriteStream): boolean {
  if (process.env.NO_COLOR) return false;
  return process.env.FORCE_COLOR === "1" || stream.isTTY === true;
}

type Colour = "green" | "red" | "yellow" | "dim" | "bold";

const paint =
  (stream: NodeJS.WriteStream) =>
  (colour: Colour, value: string): string =>
    useColour(stream)
      ? styleText(colour, value, { validateStream: false })
      : value;

const out = paint(process.stdout);
const err = paint(process.stderr);

/** Keeps text from a target or a tool from sending control codes to the terminal. */
const printable = (value: string) =>
  // biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are the point
  value.replace(/[\u0000-\u001f\u007f-\u009f]/g, "?");

const say = (line: string) => process.stderr.write(`${line}\n`);

const home = () =>
  process.env.SCOPETETHER_HOME || join(homedir(), ".scopetether");

async function readVersion(): Promise<string> {
  const manifest = JSON.parse(
    await readFile(new URL("../package.json", import.meta.url), "utf8"),
  ) as { version: string };
  return manifest.version;
}

function one(rest: string[], what: string): string {
  if (rest.length !== 1 || !rest[0]) {
    throw new UsageError(`Expected ${what}`);
  }
  return rest[0];
}

function none(rest: string[]): void {
  if (rest.length > 0) throw new UsageError(`Unexpected "${rest.join(" ")}"`);
}

async function init(rest: string[], values: Values): Promise<number> {
  const site = one(rest, "one host or URL, for example: init app.example.com");
  if (!values.engagement?.trim()) {
    throw new UsageError(
      'init needs --engagement "<who authorised this test, or a reference>"',
    );
  }
  let rule: Record<string, unknown>;
  if (/^https?:\/\//i.test(site)) {
    const { scheme, host, port } = parseTarget(site);
    rule = { host, schemes: [scheme], ports: [port] };
  } else if (site.startsWith("*.") || site.includes("/")) {
    rule = { host: site };
  } else {
    const { host } = parseAuthority(site, "http");
    const port = /:(\d+)$/.exec(site)?.[1];
    rule = { host, ...(port && { ports: [Number(port)] }) };
  }
  const second = (time: number) =>
    new Date(time).toISOString().replace(/\.\d+Z$/, "Z");
  const now = Date.now();
  const scope = {
    engagement: values.engagement,
    window: { from: second(now), to: second(now + 86_400_000) },
    allow: [{ ...rule, methods: ["GET", "HEAD", "OPTIONS"], paths: ["/**"] }],
    deny: [],
    rate: { requestsPerSecond: 10, maxConcurrent: 10 },
  };
  parseConfig(scope);
  const file = values.scope ?? "scope.json";
  try {
    await writeFile(file, `${JSON.stringify(scope, null, 2)}\n`, {
      flag: "wx",
    });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      throw new Error(`${file} already exists; it was not changed`);
    }
    throw error;
  }
  process.stdout.write(
    `Wrote ${file}: GET, HEAD and OPTIONS on ${rule.host} until ${scope.window.to}.\nEdit it to match what you are authorised to test.\n`,
  );
  return 0;
}

async function check(rest: string[], values: Values): Promise<number> {
  const { config } = await loadConfig(values.scope ?? "scope.json");
  const lines =
    rest.length === 1 && rest[0] === "-"
      ? (await readAll(process.stdin)).split(/\r?\n/)
      : [rest.join(" ")];
  const results = lines
    .map((line) => line.trim())
    .filter((line) => line !== "")
    .map((line) => {
      const [, method = "GET", url = ""] =
        /^(?:([A-Za-z-]+)\s+)?(\S+)$/.exec(line) ?? [];
      if (url === "") {
        throw new UsageError(`Expected "[METHOD] <url>", got "${line}"`);
      }
      const decision = evaluate(
        config,
        method.toUpperCase(),
        parseTarget(url),
        Date.now(),
      );
      return { method: method.toUpperCase(), url, ...decision };
    });
  if (results.length === 0) throw new UsageError("Expected a URL to check");
  if (values.json) {
    process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
  } else {
    for (const result of results) {
      const verdict = result.allowed
        ? out("green", "in scope    ")
        : out("red", "out of scope");
      const why = result.allowed
        ? ""
        : `\n              ${out("dim", `${result.reason}: ${result.detail}`)}`;
      process.stdout.write(
        `${verdict}  ${printable(`${result.method} ${result.url}`)}${why}\n`,
      );
    }
  }
  return results.every((result) => result.allowed) ? 0 : 1;
}

interface Totals {
  sent: number;
  refused: number;
}

/** Prints what happens as it is logged, so the terminal never shows more than the log holds. */
function reporter(quiet: boolean, totals: Totals) {
  const requests = new Map<string, Extract<LogRecord, { event: "request" }>>();
  return (record: LogRecord): void => {
    switch (record.event) {
      case "request":
        totals.sent++;
        if (!quiet) requests.set(record.id, record);
        break;
      case "response": {
        const request = requests.get(record.id);
        requests.delete(record.id);
        if (!request) break;
        const notes = [
          ...(request.kind === "client" ? [] : [request.kind]),
          ...(request.identity ? [request.identity] : []),
          ...(record.loggedOut ? ["logged out"] : []),
          ...(record.redirect && !record.redirect.inScope
            ? ["redirects out of scope"]
            : []),
        ];
        const note = notes.length > 0 ? `  ${notes.join(", ")}` : "";
        say(
          `${err("green", String(record.status).padEnd(7))}  ${printable(`${request.method} ${request.url}`)}${err("dim", note)}`,
        );
        break;
      }
      case "websocket":
        if (!quiet) {
          say(
            `${err("dim", "socket ")}  closed by ${record.closedBy}: ${record.sent.frames} frames (${record.sent.bytes} bytes) sent, ${record.received.frames} (${record.received.bytes} bytes) received`,
          );
        }
        break;
      case "refused":
        totals.refused++;
        say(
          `${err("red", "refused")}  ${printable(`${record.method} ${record.url}`)}  ${err("dim", record.reason)}`,
        );
        break;
      case "error":
        if (record.id) requests.delete(record.id);
        say(`${err("yellow", "error  ")}  ${printable(record.detail)}`);
        break;
      case "identity": {
        const detail = record.detail ? `: ${printable(record.detail)}` : "";
        const colour = record.state === "refreshed" ? "green" : "yellow";
        say(
          `${err(colour, "session")}  ${record.identity} ${record.state}${detail}`,
        );
        break;
      }
      case "kill-switch":
        say(
          record.on
            ? `${err("red", "kill   ")}  switch on, all traffic stopped`
            : `${err("green", "resume ")}  switch off`,
        );
        break;
    }
  };
}

function portNumber(value: string): number {
  const port = Number(value);
  if (!/^\d+$/.test(value) || port > 65535) {
    throw new UsageError(`--port expects a number up to 65535, got "${value}"`);
  }
  return port;
}

async function openGateway(
  values: Values,
  defaultPort: number,
  quiet: boolean,
) {
  const scopeFile = values.scope ?? "scope.json";
  const { config, source } = await loadConfig(scopeFile);
  const now = Date.now();
  if (now >= config.window.to) {
    throw new Error(
      `The engagement window ended at ${new Date(config.window.to).toISOString()}`,
    );
  }
  const killSwitch = new KillSwitch(home());
  if (killSwitch.isOn()) {
    throw new Error(
      'The kill switch is on. Turn it off with "scopetether resume".',
    );
  }
  const port =
    values.port === undefined ? defaultPort : portNumber(values.port);
  const authority = await ensureAuthority(home());
  const totals: Totals = { sent: 0, refused: 0 };
  const log = new SessionLog(
    resolve(values.log ?? "scopetether.jsonl"),
    randomBytes(6).toString("hex"),
    reporter(quiet, totals),
  );
  const gateway = new Gateway({
    config,
    scopeSource: source,
    version: await readVersion(),
    authority,
    log,
    killSwitch,
    identity: values.identity,
    port,
    env: process.env,
    logBodies: values["log-bodies"] ?? false,
  });
  const listening = await gateway.listen();
  if (now < config.window.from) {
    say(
      `The engagement window opens at ${new Date(config.window.from).toISOString()}; requests are refused until then.`,
    );
  }
  const { daily } = config.window;
  if (daily) {
    const closed =
      now >= config.window.from && !withinWindow(config.window, now);
    say(
      `Requests are refused outside ${daily.label}${closed ? ", which is now" : ""}.`,
    );
  }
  return {
    port: listening,
    engagement: config.engagement,
    close: async () => {
      await gateway.close();
      log.close();
      say(
        `scopetether: ${totals.sent} sent, ${totals.refused} refused, log in ${values.log ?? "scopetether.jsonl"}`,
      );
    },
  };
}

async function start(rest: string[], values: Values): Promise<number> {
  none(rest);
  const gateway = await openGateway(values, 18100, false);
  say(`${err("bold", "scopetether")}  ${printable(gateway.engagement)}`);
  say(`proxy    http://127.0.0.1:${gateway.port}`);
  say(`CA       ${caPaths(home()).cert}`);
  await new Promise<void>((done) => {
    for (const signal of [...TERMINAL_SIGNALS, "SIGTERM" as const]) {
      process.once(signal, () => done());
    }
  });
  await gateway.close();
  return 0;
}

async function run(
  rest: string[],
  values: Values,
  child: string[],
): Promise<number> {
  none(rest);
  const [command, ...args] = child;
  if (command === undefined) {
    throw new UsageError("run needs a command: scopetether run -- <cmd>");
  }
  const gateway = await openGateway(values, 0, true);
  try {
    return await runChild(
      command,
      args,
      process.env,
      proxyEnvironment(gateway.port, caPaths(home()).cert),
    );
  } finally {
    await gateway.close();
  }
}

function kill(rest: string[]): number {
  none(rest);
  new KillSwitch(home()).turnOn();
  process.stdout.write(
    'Kill switch on. Nothing is forwarded until "scopetether resume".\n',
  );
  return 0;
}

function resume(rest: string[]): number {
  none(rest);
  new KillSwitch(home()).turnOff();
  process.stdout.write("Kill switch off.\n");
  return 0;
}

async function exportHar(rest: string[], values: Values): Promise<number> {
  const file = one(rest, "one log file, or - for stdin");
  const log =
    file === "-" ? await readAll(process.stdin) : await readFile(file, "utf8");
  const har = `${JSON.stringify(toHar(parseLog(log), await readVersion()), null, 2)}\n`;
  if (values.out === undefined) process.stdout.write(har);
  else await writeFile(values.out, har, { mode: 0o600 });
  return 0;
}

async function ca(rest: string[], values: Values): Promise<number> {
  none(rest);
  const { certificate, created } = await ensureAuthority(home(), values.renew);
  const path = caPaths(home()).cert;
  const info = {
    path,
    sha256: certificate.fingerprint256,
    expires: new Date(certificate.validTo).toISOString(),
    created,
  };
  process.stdout.write(
    values.json
      ? `${JSON.stringify(info, null, 2)}\n`
      : `${created ? "Created a new local CA" : "Local CA"}\npath     ${info.path}\nsha256   ${info.sha256}\nexpires  ${info.expires}\n`,
  );
  return 0;
}

async function main(): Promise<number> {
  const { command, rest, values, child } = parseCommandLine(
    process.argv.slice(2),
  );
  switch (command) {
    case "init":
      return init(rest, values);
    case "check":
      return check(rest, values);
    case "start":
      return start(rest, values);
    case "run":
      return run(rest, values, child);
    case "kill":
      return kill(rest);
    case "resume":
      return resume(rest);
    case "export":
      return exportHar(rest, values);
    case "ca":
      return ca(rest, values);
    case "version":
      process.stdout.write(`${await readVersion()}\n`);
      return 0;
    default:
      process.stdout.write(HELP);
      return 0;
  }
}

try {
  process.exitCode = await main();
} catch (error) {
  const { message, code } = error as NodeJS.ErrnoException;
  say(`scopetether: ${message}`);
  if (
    error instanceof UsageError ||
    code?.startsWith("ERR_PARSE_ARGS") === true
  ) {
    say('Run "scopetether --help" for usage.');
  }
  process.exitCode = 2;
}
