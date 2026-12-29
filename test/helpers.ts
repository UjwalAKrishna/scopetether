import { mkdtemp, readFile, rm } from "node:fs/promises";
import * as http from "node:http";
import * as https from "node:https";
import type { AddressInfo, LookupFunction } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TestContext } from "node:test";
import * as tls from "node:tls";
import { createAuthority, LeafIssuer, loadAuthority } from "../src/ca.ts";
import { Gateway } from "../src/gateway.ts";
import { parseLog } from "../src/har.ts";
import { KillSwitch } from "../src/killswitch.ts";
import { type LogRecord, SessionLog } from "../src/log.ts";
import { parseConfig } from "../src/scope.ts";

const { pem, keyPem } = createAuthority();
export const authority = loadAuthority(pem, keyPem);

export interface Seen {
  method: string;
  url: string;
  host: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

export type Handler = (
  request: Seen,
  response: http.ServerResponse,
) => void | Promise<void>;

export interface Site {
  port: number;
  seen: Seen[];
}

/** A local web server that remembers what reached it. */
export async function site(
  t: TestContext,
  handler: Handler,
  secureHost?: string,
): Promise<Site> {
  const seen: Seen[] = [];
  const listener: http.RequestListener = async (request, response) => {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk);
    const entry: Seen = {
      method: request.method ?? "",
      url: request.url ?? "",
      host: request.headers.host ?? "",
      headers: request.headers,
      body: Buffer.concat(chunks).toString(),
    };
    seen.push(entry);
    await handler(entry, response);
  };
  let server: http.Server | https.Server;
  if (secureHost === undefined) {
    server = http.createServer(listener);
  } else {
    const context = new LeafIssuer(authority).contextFor(secureHost);
    server = https.createServer(
      { SNICallback: (_, done) => done(null, context) },
      listener,
    );
  }
  await new Promise<void>((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve()),
  );
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  return { port: (server.address() as AddressInfo).port, seen };
}

/** Every name resolves to this machine, so tests can use several hosts. */
const lookup: LookupFunction = (_, __, callback) =>
  callback(null, [{ address: "127.0.0.1", family: 4 }]);

export interface Running {
  port: number;
  file: string;
  killSwitch: KillSwitch;
  records: () => Promise<LogRecord[]>;
}

export async function gateway(
  t: TestContext,
  scope: Record<string, unknown>,
  options: {
    identity?: string;
    logBodies?: boolean;
    env?: NodeJS.ProcessEnv;
    /** Brings its own addresses, so the scope file is used exactly as given. */
    lookup?: LookupFunction;
  } = {},
): Promise<Running> {
  const home = await mkdtemp(join(tmpdir(), "scopetether-"));
  const config = parseConfig({
    engagement: "TEST-1",
    window: {
      from: new Date(Date.now() - 60_000).toISOString(),
      to: new Date(Date.now() + 3_600_000).toISOString(),
    },
    rate: { requestsPerSecond: 1000 },
    ...scope,
    ...(!options.lookup && {
      allow: [
        ...(scope.allow as object[]),
        // Names may lead to this machine. The port is one that no test asks for.
        { host: "127.0.0.1", ports: [9] },
      ],
    }),
  });
  const file = join(home, "log.jsonl");
  const log = new SessionLog(file, "test");
  const killSwitch = new KillSwitch(home);
  const running = new Gateway({
    config,
    scopeSource: "{}",
    version: "0.0.0",
    authority,
    log,
    killSwitch,
    port: 0,
    env: {},
    lookup,
    ...options,
  });
  const port = await running.listen();
  t.after(async () => {
    await running.close();
    log.close();
    await rm(home, { recursive: true, force: true });
  });
  return {
    port,
    file,
    killSwitch,
    records: async () => parseLog(await readFile(file, "utf8")),
  };
}

export interface Reply {
  status: number;
  refused: string | undefined;
  headers: http.IncomingHttpHeaders;
  body: string;
}

export interface Ask {
  method?: string;
  headers?: http.OutgoingHttpHeaders;
  body?: string;
  signal?: AbortSignal;
}

function read(request: http.ClientRequest, body?: string): Promise<Reply> {
  return new Promise((resolve, reject) => {
    request.on("error", reject);
    request.on("response", async (response) => {
      try {
        const chunks: Buffer[] = [];
        for await (const chunk of response) chunks.push(chunk);
        const refused = response.headers["x-scopetether-refused"];
        resolve({
          status: response.statusCode ?? 0,
          refused: typeof refused === "string" ? refused : undefined,
          headers: response.headers,
          body: Buffer.concat(chunks).toString(),
        });
      } catch (error) {
        reject(error);
      }
    });
    request.end(body);
  });
}

/** Sends a request through the gateway the way a proxy-aware client does. */
export async function ask(
  { port }: Pick<Running, "port">,
  url: string,
  { method = "GET", headers = {}, body, signal }: Ask = {},
): Promise<Reply> {
  const [, scheme, authorityPart = "", path] =
    /^(https?):\/\/([^/]+)(.*)$/.exec(url) ?? [];
  const common = { method, ...(signal && { signal }) };
  if (scheme === "http") {
    return read(
      http.request({
        ...common,
        agent: false,
        host: "127.0.0.1",
        port,
        path: url,
        headers: { Host: authorityPart, ...headers },
      }),
      body,
    );
  }
  const authority = /:\d+$/.test(authorityPart)
    ? authorityPart
    : `${authorityPart}:443`;
  const connect = http.request({
    host: "127.0.0.1",
    port,
    method: "CONNECT",
    path: authority,
    agent: false,
  });
  const opened = await new Promise<Reply | tls.TLSSocket>((resolve, reject) => {
    connect.on("error", reject);
    connect.on("connect", (response, socket, head) => {
      if (response.statusCode !== 200) {
        socket.destroy();
        resolve({
          status: response.statusCode ?? 0,
          refused: String(response.headers["x-scopetether-refused"]),
          headers: response.headers,
          body: head.toString(),
        });
        return;
      }
      const servername = authority.replace(/:\d+$/, "");
      const secure = tls.connect({ socket, servername, ca: pem }, () =>
        resolve(secure),
      );
      secure.on("error", reject);
    });
    connect.end();
  });
  if ("status" in opened) return opened;
  return read(
    http.request({
      ...common,
      // Used only without an agent.
      createConnection: () => opened,
      path: path || "/",
      headers: { Host: authorityPart, ...headers },
    }),
    body,
  );
}
