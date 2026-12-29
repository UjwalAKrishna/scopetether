import { createHash, randomBytes } from "node:crypto";
import { type LookupAddress, lookup as systemLookup } from "node:dns";
import { once } from "node:events";
import * as http from "node:http";
import * as https from "node:https";
import {
  type AddressInfo,
  isIP,
  type LookupFunction,
  type Socket,
} from "node:net";
import type { Duplex } from "node:stream";
import { TLSSocket } from "node:tls";
import * as zlib from "node:zlib";
import { type CertificateAuthority, LeafIssuer } from "./ca.ts";
import { FrameCounter } from "./frames.ts";
import {
  type Credentials,
  IdentitySession,
  matchesLoggedOut,
  type RefreshRequest,
  type RefreshResponse,
} from "./identity.ts";
import type { KillSwitch } from "./killswitch.ts";
import { Limiter, QueueFullError } from "./limiter.ts";
import type {
  CapturedBody,
  HeaderPairs,
  RequestKind,
  SessionLog,
} from "./log.ts";
import { Refusal } from "./refusal.ts";
import {
  ANONYMOUS,
  type Config,
  ConfigError,
  type Decision,
  evaluate,
  evaluateAddress,
  evaluateEndpoint,
  hostMatches,
} from "./scope.ts";
import {
  authorityOf,
  parseAuthority,
  parseTarget,
  splitPath,
  type Target,
  TargetError,
  urlOf,
} from "./target.ts";

export const IDENTITY_HEADER = "x-scopetether-identity";

const HOST = "127.0.0.1";
const UPSTREAM_TIMEOUT_MS = 60_000;
const MAX_REQUEST_BODY = 10 * 1024 * 1024;
/** How much of a response is searched for the logged-out text. */
const PEEK_BYTES = 64 * 1024;
const MAX_REFRESH_BODY = 1024 * 1024;
const LOGGED_BODY_BYTES = 64 * 1024;
/** How often an open WebSocket is checked against the time window. */
const WINDOW_CHECK_MS = 1000;
/** How long the other side of a WebSocket may take to hang up after the first one did. */
const CLOSE_GRACE_MS = 2000;
/** From RFC 6455, section 1.3. */
const WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const TLS_HANDSHAKE_RECORD = 0x16;

/** Headers that belong to one connection, or that only the gateway may set. */
const NOT_FORWARDED = new Set([
  "connection",
  "content-length",
  "expect",
  "host",
  "http2-settings",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);
/** Alt-Svc would point a client at HTTP/3, which does not go through the proxy. */
const NOT_RETURNED = new Set(
  [...NOT_FORWARDED, "alt-svc"].filter((name) => name !== "content-length"),
);
/** Some frameworks act on these instead of the request line, so they are held to the scope too. */
const METHOD_OVERRIDES = [
  "x-http-method-override",
  "x-http-method",
  "x-method-override",
];
const PATH_OVERRIDES = ["x-original-url", "x-rewrite-url"];

export interface GatewayOptions {
  config: Config;
  scopeSource: string;
  version: string;
  authority: CertificateAuthority;
  log: SessionLog;
  killSwitch: KillSwitch;
  /** Identity used when a request does not name one. */
  identity?: string | undefined;
  port: number;
  env: NodeJS.ProcessEnv;
  /** Also write request and response bodies to the log. */
  logBodies?: boolean;
  /** Replaces DNS resolution in tests. */
  lookup?: LookupFunction;
}

type Endpoint = Pick<Target, "scheme" | "host" | "port">;

interface Tunnel {
  endpoint: Endpoint;
  used: boolean;
}

interface Outgoing {
  id: string;
  kind: RequestKind;
  identity: string | null;
  method: string;
  target: Target;
  headers: HeaderPairs;
  body: Buffer;
  /** Set for a WebSocket handshake. */
  upgrade: boolean;
  signal: AbortSignal;
}

/** The connection to the target after it agreed to switch protocols. */
interface Upgraded {
  socket: Socket;
  head: Buffer;
}

interface Opened {
  response: http.IncomingMessage;
  upgraded?: Upgraded;
}

type Connected = Outgoing & { addresses: LookupAddress[] };

interface Exchange {
  id: string;
  response: http.IncomingMessage;
  headers: HeaderPairs;
  upgraded: Upgraded | undefined;
  /** Frees the slot in the rate cap. */
  release: () => void;
  /** Logs the response and frees the slot, which an open WebSocket keeps. */
  finish: (result: {
    bodySize: number;
    body?: CapturedBody | undefined;
    loggedOut?: boolean;
  }) => void;
  fail: (error: unknown) => void;
}

class ClientGone extends Error {}

const isWebSocket = (message: http.IncomingMessage) =>
  /^websocket$/i.test(message.headers.upgrade ?? "");

function pairs(raw: string[]): HeaderPairs {
  const result: HeaderPairs = [];
  for (let i = 0; i + 1 < raw.length; i += 2) {
    result.push([raw[i] ?? "", raw[i + 1] ?? ""]);
  }
  return result;
}

/** Drops the given headers, those the Connection header names, and the gateway's own. */
function endToEnd(headers: HeaderPairs, dropped: Set<string>): HeaderPairs {
  const named = headers
    .filter(([name]) => name.toLowerCase() === "connection")
    .flatMap(([, value]) => value.split(","))
    .map((name) => name.trim().toLowerCase());
  return headers.filter(([name]) => {
    const key = name.toLowerCase();
    return (
      !dropped.has(key) &&
      !named.includes(key) &&
      !key.startsWith("x-scopetether-")
    );
  });
}

function withCredentials(
  headers: HeaderPairs,
  credentials: Credentials | undefined,
): HeaderPairs {
  if (!credentials) return headers;
  const replaced = new Set(
    credentials.headers.map(([name]) => name.toLowerCase()),
  );
  const cookies: string[] = [];
  const kept = headers.filter(([name, value]) => {
    const key = name.toLowerCase();
    if (key !== "cookie") return !replaced.has(key);
    for (const cookie of value.split(";")) {
      const cookieName = cookie.split("=", 1)[0]?.trim() ?? "";
      if (cookieName && !credentials.cookies.has(cookieName)) {
        cookies.push(cookie.trim());
      }
    }
    return false;
  });
  for (const [name, value] of credentials.cookies) {
    cookies.push(`${name}=${value}`);
  }
  if (cookies.length > 0) kept.push(["Cookie", cookies.join("; ")]);
  return [...kept, ...credentials.headers];
}

const isText = (type: string) =>
  /^text\/|json|xml|javascript|x-www-form-urlencoded/i.test(type);

function capture(chunks: Buffer[], size: number, type: string): CapturedBody {
  const body = Buffer.concat(chunks).subarray(0, LOGGED_BODY_BYTES);
  const encoding = isText(type) ? "utf8" : "base64";
  return {
    text: body.toString(encoding),
    encoding,
    truncated: size > body.length,
  };
}

/** Decompresses as much as is there; the input may be cut off. */
function decoded(body: Buffer, encoding: string | undefined): string {
  const sync = { finishFlush: zlib.constants.Z_SYNC_FLUSH };
  try {
    switch (encoding?.trim().toLowerCase()) {
      case "gzip":
      case "x-gzip":
        return zlib.gunzipSync(body, sync).toString();
      case "deflate":
        return zlib.inflateSync(body, sync).toString();
      case "br":
        return zlib
          .brotliDecompressSync(body, {
            finishFlush: zlib.constants.BROTLI_OPERATION_FLUSH,
          })
          .toString();
      case "zstd":
        return zlib
          .zstdDecompressSync(body, {
            finishFlush: zlib.constants.ZSTD_e_flush,
          })
          .toString();
    }
  } catch {
    // Not what it claims to be. Search the bytes as they are.
  }
  return body.toString();
}

export class Gateway {
  readonly #options: GatewayOptions;
  readonly #log: SessionLog;
  readonly #limiter: Limiter;
  readonly #leaves: LeafIssuer;
  readonly #identities = new Map<string, IdentitySession>();
  readonly #server: http.Server;
  /** Parses requests inside intercepted tunnels. It never listens. */
  readonly #tunnelled: http.Server;
  readonly #tunnels = new WeakMap<Duplex, Tunnel>();
  readonly #sockets = new Set<Duplex>();
  readonly #inFlight = new Set<AbortController>();
  readonly #session = randomBytes(4).toString("hex");
  #unwatch: (() => void) | undefined;
  #count = 0;
  #closing = false;

  constructor(options: GatewayOptions) {
    this.#options = options;
    this.#log = options.log;
    const { rate } = options.config;
    this.#limiter = new Limiter(rate.requestsPerSecond, rate.maxConcurrent);
    this.#leaves = new LeafIssuer(options.authority);
    for (const [name, config] of options.config.identities) {
      this.#identities.set(
        name,
        new IdentitySession(
          config,
          options.env,
          this.#log.redactor,
          (request, use) => this.#sendRefresh(name, request, use),
          (state, detail) =>
            this.#log.write({
              event: "identity",
              identity: name,
              state,
              ...(detail !== undefined && { detail }),
            }),
        ),
      );
    }
    if (options.identity !== undefined) this.#identity(options.identity);

    const listener: http.RequestListener = (request, response) => {
      void this.#handle(request, response);
    };
    this.#server = http.createServer(listener);
    this.#tunnelled = http.createServer(listener);
    this.#server.on("connect", (request, socket, head) =>
      this.#connect(request, socket, head),
    );
    for (const server of [this.#server, this.#tunnelled]) {
      server.on("upgrade", (request, socket, head) =>
        this.#upgrade(request, socket as Socket, head),
      );
    }
    this.#server.on("connection", (socket) => this.#track(socket));
  }

  async listen(): Promise<number> {
    const { config, killSwitch, scopeSource, version, identity } =
      this.#options;
    this.#server.listen(this.#options.port, HOST);
    await once(this.#server, "listening");
    this.#log.write({
      event: "start",
      version,
      engagement: config.engagement,
      scopeSha256: createHash("sha256").update(scopeSource).digest("hex"),
      window: {
        from: new Date(config.window.from).toISOString(),
        to: new Date(config.window.to).toISOString(),
        ...(config.window.daily && { daily: config.window.daily.label }),
      },
      identity: identity ?? null,
    });
    this.#unwatch = killSwitch.watch((on) => {
      this.#log.write({ event: "kill-switch", on });
      if (on) this.#abortAll(this.#killed());
    });
    return (this.#server.address() as AddressInfo).port;
  }

  async close(): Promise<void> {
    this.#closing = true;
    this.#unwatch?.();
    this.#abortAll(new Refusal(503, "stopping", "the gateway is stopping"));
    const closed = once(this.#server, "close");
    this.#server.close();
    for (const socket of this.#sockets) socket.destroy();
    await closed;
    // Aborted requests write their last record on the next ticks.
    while (this.#inFlight.size > 0) {
      await new Promise((resolve) => setImmediate(resolve));
    }
    this.#log.write({ event: "stop" });
  }

  #track(socket: Duplex): void {
    this.#sockets.add(socket);
    socket.on("close", () => this.#sockets.delete(socket));
  }

  #abortAll(reason: Refusal): void {
    for (const controller of this.#inFlight) controller.abort(reason);
  }

  #killed(): Refusal {
    return new Refusal(
      503,
      "kill-switch",
      'the kill switch is on; "scopetether resume" turns it off',
    );
  }

  #nextId(): string {
    this.#count++;
    return `${this.#session}-${this.#count}`;
  }

  #identity(name: string): IdentitySession {
    const identity = this.#identities.get(name);
    if (!identity) {
      throw new ConfigError(`There is no identity "${name}" in the scope file`);
    }
    return identity;
  }

  #refuseUnless(decision: Decision): void {
    if (!decision.allowed) {
      throw new Refusal(403, decision.reason, decision.detail);
    }
  }

  // Tunnels

  #connect(request: http.IncomingMessage, socket: Duplex, head: Buffer): void {
    const authority = request.url ?? "";
    let endpoint: Endpoint;
    // A client that hangs up is not an error worth reporting.
    socket.on("error", () => socket.destroy());
    try {
      if (!/:\d+$/.test(authority)) {
        throw new TargetError("CONNECT needs host:port");
      }
      endpoint = { scheme: "https", ...parseAuthority(authority, "https") };
      if (this.#options.killSwitch.isOn()) throw this.#killed();
      const { config } = this.#options;
      // What the client speaks inside is only known once the tunnel is open.
      const plain: Endpoint = { ...endpoint, scheme: "http" };
      const now = Date.now();
      if (!evaluateEndpoint(config, plain, now).allowed) {
        this.#refuseUnless(evaluateEndpoint(config, endpoint, now));
      }
    } catch (error) {
      const refusal = this.#asRefusal(error);
      this.#log.write({
        event: "refused",
        id: this.#nextId(),
        method: "CONNECT",
        url: authority,
        reason: refusal.reason,
        detail: refusal.message,
      });
      const { headers, body } = this.#answer(refusal);
      const lines = Object.entries(headers).map(([k, v]) => `${k}: ${v}\r\n`);
      socket.end(
        `HTTP/1.1 ${refusal.status} ${http.STATUS_CODES[refusal.status]}\r\n${lines.join("")}Connection: close\r\n\r\n${body}`,
      );
      return;
    }
    const tunnel: Tunnel = { endpoint, used: false };
    socket.on("close", () => {
      if (tunnel.used || this.#closing) return;
      this.#log.write({
        event: "error",
        detail: `a tunnel to ${authorityOf(endpoint)} closed without a request; does the client trust the scopetether CA?`,
      });
    });
    const start = (first: Buffer) => {
      socket.pause();
      socket.unshift(first);
      if (first[0] === TLS_HANDSHAKE_RECORD) {
        this.#intercept(socket, tunnel);
      } else {
        // WebSocket clients open a tunnel for ws:// as well.
        tunnel.endpoint = { ...endpoint, scheme: "http" };
        this.#tunnels.set(socket, tunnel);
        this.#tunnelled.emit("connection", socket);
        socket.resume();
      }
    };
    socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head.length > 0) start(head);
    else socket.once("data", start);
  }

  #intercept(socket: Duplex, tunnel: Tunnel): void {
    const secure = new TLSSocket(socket as Socket, {
      isServer: true,
      secureContext: this.#leaves.contextFor(tunnel.endpoint.host),
      ALPNProtocols: ["http/1.1"],
    });
    secure.on("error", () => secure.destroy());
    this.#tunnels.set(secure, tunnel);
    this.#track(secure);
    this.#tunnelled.emit("connection", secure);
  }

  // Requests

  /** Node hands over the bare connection of any request that asks to switch protocols. */
  #upgrade(request: http.IncomingMessage, socket: Socket, head: Buffer): void {
    socket.on("error", () => socket.destroy());
    const response = new http.ServerResponse(request);
    response.shouldKeepAlive = false;
    response.assignSocket(socket);
    response.on("finish", () => {
      response.detachSocket(socket);
      socket.end(() => socket.destroy());
    });
    void this.#handle(request, response, head);
  }

  /** `head` is set when the request asks to switch protocols. */
  async #handle(
    request: http.IncomingMessage,
    response: http.ServerResponse,
    head?: Buffer,
  ): Promise<void> {
    const id = this.#nextId();
    const method = request.method ?? "";
    const tunnel = this.#tunnels.get(request.socket);
    if (tunnel) tunnel.used = true;
    const endpoint = tunnel?.endpoint;
    const controller = new AbortController();
    this.#inFlight.add(controller);
    response.on("close", () => {
      if (!response.writableFinished) controller.abort(new ClientGone());
    });
    let url = endpoint
      ? `${endpoint.scheme}://${authorityOf(endpoint)}${request.url}`
      : (request.url ?? "");
    try {
      const target = this.#target(request, endpoint);
      url = urlOf(target);
      const { signal } = controller;
      await this.#forward(id, request, target, response, signal, head);
    } catch (error) {
      this.#refuse(id, method, url, error, response);
    } finally {
      this.#inFlight.delete(controller);
    }
  }

  #target(
    request: http.IncomingMessage,
    endpoint: Endpoint | undefined,
  ): Target {
    const target = endpoint
      ? { ...endpoint, ...splitPath(request.url ?? "") }
      : parseTarget(request.url ?? "");
    const hosts = pairs(request.rawHeaders).filter(
      ([name]) => name.toLowerCase() === "host",
    );
    // A different Host header would reach another site on the same server.
    const matches = hosts.every(([, value]) => {
      const host = parseAuthority(value, target.scheme);
      return host.host === target.host && host.port === target.port;
    });
    if (hosts.length > 1 || !matches) {
      throw new Refusal(
        403,
        "host-mismatch",
        "the Host header does not match the requested host",
      );
    }
    return target;
  }

  #checkRequest(request: http.IncomingMessage, target: Target): void {
    const { config, killSwitch } = this.#options;
    const method = request.method ?? "";
    if (killSwitch.isOn()) throw this.#killed();
    this.#refuseUnless(evaluate(config, method, target, Date.now()));
    for (const [name, value] of pairs(request.rawHeaders)) {
      const key = name.toLowerCase();
      if (METHOD_OVERRIDES.includes(key)) {
        const override = value.trim().toUpperCase();
        this.#refuseUnless(evaluate(config, override, target, Date.now()));
      }
      if (PATH_OVERRIDES.includes(key)) {
        const path = /^https?:/i.test(value)
          ? parseTarget(value)
          : splitPath(value);
        const { scheme, host, port } = target;
        this.#refuseUnless(
          evaluate(config, method, { scheme, host, port, ...path }, Date.now()),
        );
      }
    }
  }

  /** Whether to switch protocols. Offers other than WebSocket are ignored, as HTTP allows. */
  #wantsWebSocket(request: http.IncomingMessage): boolean {
    const { headers, method } = request;
    if (
      headers["transfer-encoding"] !== undefined ||
      Number(headers["content-length"] ?? 0) !== 0
    ) {
      throw new Refusal(
        501,
        "unsupported",
        "a request that asks to switch protocols cannot have a body",
      );
    }
    if (!isWebSocket(request)) return false;
    if (
      method !== "GET" ||
      headers["sec-websocket-version"] !== "13" ||
      !/^[A-Za-z0-9+/]{22}==$/.test(headers["sec-websocket-key"] ?? "")
    ) {
      throw new Refusal(
        400,
        "bad-request",
        "this is not a valid WebSocket handshake",
      );
    }
    return true;
  }

  /** The identity for a request, or undefined to send it as it is. */
  #identityFor(
    request: http.IncomingMessage,
    target: Target,
  ): IdentitySession | undefined {
    const named = request.headers[IDENTITY_HEADER];
    const name = typeof named === "string" ? named : this.#options.identity;
    if (name === undefined || name === ANONYMOUS) return undefined;
    const identity = this.#identities.get(name);
    if (!identity) {
      throw new Refusal(
        400,
        "unknown-identity",
        `there is no identity "${name}" in the scope file`,
      );
    }
    return identity.appliesTo(target.host) ? identity : undefined;
  }

  async #forward(
    id: string,
    request: http.IncomingMessage,
    target: Target,
    response: http.ServerResponse,
    signal: AbortSignal,
    head: Buffer | undefined,
  ): Promise<void> {
    this.#checkRequest(request, target);
    const upgrade = head !== undefined && this.#wantsWebSocket(request);
    const identity = this.#identityFor(request, target);
    const body =
      head === undefined ? await this.#requestBody(request) : Buffer.alloc(0);
    const headers = endToEnd(pairs(request.rawHeaders), NOT_FORWARDED);
    const framed =
      request.headers["content-length"] !== undefined ||
      request.headers["transfer-encoding"] !== undefined;

    for (const kind of ["client", "replay"] as const) {
      const credentials = await identity?.credentials();
      const exchange = await this.#send({
        id: kind === "client" ? id : `${id}-replay`,
        kind,
        identity: identity?.name ?? null,
        method: request.method ?? "",
        target,
        headers: [
          ...withCredentials(headers, credentials),
          ...(framed
            ? ([["Content-Length", String(body.length)]] as HeaderPairs)
            : []),
          ...(upgrade ? ([["Upgrade", "websocket"]] as HeaderPairs) : []),
        ],
        body,
        upgrade,
        signal,
      });
      if (exchange.upgraded) {
        if (credentials) identity?.worked();
        this.#acceptUpgrade(request, exchange, exchange.upgraded, response);
        await this.#relayFrames(
          exchange,
          { socket: request.socket, head: head ?? Buffer.alloc(0) },
          exchange.upgraded,
          target,
          signal,
        );
        return;
      }
      let peeked: { chunks: Buffer[]; loggedOut: boolean };
      try {
        peeked = await this.#peek(exchange, identity);
      } catch (error) {
        exchange.fail(error);
        throw signal.aborted ? signal.reason : error;
      }
      if (!identity || !credentials || !peeked.loggedOut) {
        if (credentials) identity?.worked();
        await this.#relay(exchange, peeked.chunks, response, signal);
        return;
      }
      // The slot must be free before a refresh, which needs one itself.
      exchange.response.destroy();
      const bodySize = peeked.chunks.reduce((sum, c) => sum + c.length, 0);
      exchange.finish({ bodySize, loggedOut: true });
      if (kind === "replay") throw identity.stillLoggedOut();
      await identity.renew(credentials.generation);
    }
  }

  async #requestBody(request: http.IncomingMessage): Promise<Buffer> {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of request as AsyncIterable<Buffer>) {
      size += chunk.length;
      if (size > MAX_REQUEST_BODY) {
        throw new Refusal(
          413,
          "body-too-large",
          `request bodies are limited to ${MAX_REQUEST_BODY} bytes`,
        );
      }
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  }

  /** Reads just enough of a response to tell whether the identity is logged out. */
  async #peek(
    { response, headers }: Exchange,
    identity: IdentitySession | undefined,
  ): Promise<{ chunks: Buffer[]; loggedOut: boolean }> {
    const pattern = identity?.loggedOut;
    if (!pattern) return { chunks: [], loggedOut: false };
    const chunks: Buffer[] = [];
    const type = response.headers["content-type"] ?? "";
    if (
      pattern.body !== undefined &&
      (type === "" || isText(type)) &&
      !type.startsWith("text/event-stream")
    ) {
      let size = 0;
      while (size < PEEK_BYTES) {
        const chunk = await readChunk(response);
        if (!chunk) break;
        chunks.push(chunk);
        size += chunk.length;
      }
    }
    const loggedOut = matchesLoggedOut(pattern, {
      status: response.statusCode ?? 0,
      headers,
      body: decoded(
        Buffer.concat(chunks),
        response.headers["content-encoding"],
      ),
    });
    return { chunks, loggedOut };
  }

  async #relay(
    exchange: Exchange,
    first: Buffer[],
    client: http.ServerResponse,
    signal: AbortSignal,
  ): Promise<void> {
    const { response, headers } = exchange;
    const kept: Buffer[] = [];
    let size = 0;
    try {
      client.sendDate = false;
      client.writeHead(
        response.statusCode ?? 502,
        response.statusMessage ?? "",
        endToEnd(headers, NOT_RETURNED).flat(),
      );
      const forward = async (chunk: Buffer) => {
        if (this.#options.logBodies && size < LOGGED_BODY_BYTES) {
          kept.push(chunk);
        }
        size += chunk.length;
        if (!client.write(chunk)) await once(client, "drain", { signal });
      };
      for (const chunk of first) await forward(chunk);
      for (;;) {
        const chunk = await readChunk(response);
        if (!chunk) break;
        await forward(chunk);
      }
      client.end();
    } catch (error) {
      exchange.fail(error);
      // The status line is gone already, so a cut connection is the only honest signal.
      client.destroy();
      return;
    }
    const type = response.headers["content-type"] ?? "";
    exchange.finish({
      bodySize: size,
      // Compressed bytes are not text, whatever the content type says.
      body: this.#options.logBodies
        ? capture(kept, size, response.headers["content-encoding"] ? "" : type)
        : undefined,
    });
  }

  /** Checks and logs the answer to a WebSocket handshake and passes it to the client. */
  #acceptUpgrade(
    request: http.IncomingMessage,
    exchange: Exchange,
    upgraded: Upgraded,
    response: http.ServerResponse,
  ): void {
    upgraded.socket.on("error", () => upgraded.socket.destroy());
    const expected = createHash("sha1")
      .update(`${request.headers["sec-websocket-key"]}${WEBSOCKET_GUID}`)
      .digest("base64");
    try {
      if (
        !isWebSocket(exchange.response) ||
        exchange.response.headers["sec-websocket-accept"] !== expected
      ) {
        throw new Error("the target did not complete the WebSocket handshake");
      }
      exchange.finish({ bodySize: 0 });
    } catch (error) {
      upgraded.socket.destroy();
      exchange.fail(error);
      throw error;
    }
    response.detachSocket(request.socket);
    const lines = [
      ...endToEnd(exchange.headers, NOT_RETURNED),
      ["Connection", "Upgrade"],
      ["Upgrade", "websocket"],
    ].map(([name, value]) => `${name}: ${value}\r\n`);
    request.socket.write(
      `HTTP/1.1 101 Switching Protocols\r\n${lines.join("")}\r\n`,
      "latin1",
    );
  }

  /** Passes frames both ways until one side, or the gateway, closes the socket. */
  async #relayFrames(
    exchange: Exchange,
    client: Upgraded,
    upstream: Upgraded,
    target: Target,
    signal: AbortSignal,
  ): Promise<void> {
    const { config } = this.#options;
    const begin = performance.now();
    const address = upstream.socket.remoteAddress ?? "";
    const sent = new FrameCounter(true);
    const received = new FrameCounter(false);
    let closedBy: string | undefined;
    let problem: string | undefined;
    let grace: NodeJS.Timeout | undefined;
    const cut = (reason: string) => {
      closedBy ??= reason;
      client.socket.destroy();
      upstream.socket.destroy();
    };
    const pass = (
      from: Upgraded,
      to: Socket,
      counter: FrameCounter,
      side: "client" | "target",
    ) =>
      new Promise<void>((resolve) => {
        const { socket, head } = from;
        const hangUp = () => {
          closedBy ??= side;
          to.end();
          grace ??= setTimeout(() => cut(side), CLOSE_GRACE_MS);
        };
        const onClose = () => {
          hangUp();
          resolve();
        };
        if (socket.destroyed) {
          onClose();
          return;
        }
        socket.on("data", (chunk: Buffer) => {
          problem = counter.push(chunk);
          if (problem !== undefined) {
            cut("protocol-error");
            return;
          }
          if (counter.closing) closedBy ??= side;
          if (!to.write(chunk)) {
            socket.pause();
            to.once("drain", () => socket.resume());
          }
        });
        socket.on("end", hangUp);
        socket.on("close", onClose);
        if (head.length > 0) socket.unshift(head);
        socket.resume();
      });
    const onAbort = () =>
      cut(signal.reason instanceof Refusal ? signal.reason.reason : "client");
    signal.addEventListener("abort", onAbort, { once: true });
    if (signal.aborted) onAbort();
    const watch = setInterval(() => {
      const now = Date.now();
      for (const decision of [
        evaluate(config, "GET", target, now),
        evaluateAddress(config, "GET", target, address, now),
      ]) {
        if (!decision.allowed) cut(decision.reason);
      }
    }, WINDOW_CHECK_MS);
    upstream.socket.setTimeout(0);
    await Promise.all([
      pass(client, upstream.socket, sent, "client"),
      pass(upstream, client.socket, received, "target"),
    ]);
    clearInterval(watch);
    clearTimeout(grace);
    signal.removeEventListener("abort", onAbort);
    exchange.release();
    if (problem !== undefined) this.#logError(exchange.id, new Error(problem));
    this.#log.write({
      event: "websocket",
      id: exchange.id,
      closedBy: closedBy ?? "target",
      sent: { frames: sent.frames, bytes: sent.bytes },
      received: { frames: received.frames, bytes: received.bytes },
      durationMs: Math.round(performance.now() - begin),
    });
  }

  async #sendRefresh(
    identity: string,
    request: RefreshRequest,
    use: (response: RefreshResponse) => void,
  ): Promise<void> {
    const controller = new AbortController();
    this.#inFlight.add(controller);
    try {
      const exchange = await this.#send({
        id: this.#nextId(),
        kind: "refresh",
        identity,
        ...request,
        headers: [
          ...request.headers,
          ["Content-Length", String(request.body.length)],
        ],
        upgrade: false,
        signal: controller.signal,
      });
      const { response, headers } = exchange;
      const chunks: Buffer[] = [];
      let size = 0;
      try {
        while (size < MAX_REFRESH_BODY) {
          const chunk = await readChunk(response);
          if (!chunk) break;
          chunks.push(chunk);
          size += chunk.length;
        }
        response.destroy();
        use({
          status: response.statusCode ?? 0,
          headers,
          body: decoded(
            Buffer.concat(chunks),
            response.headers["content-encoding"],
          ),
        });
      } catch (error) {
        exchange.fail(error);
        throw controller.signal.aborted ? controller.signal.reason : error;
      }
      // Logged after `use`, which registers the new secrets for redaction.
      exchange.finish({ bodySize: size });
    } finally {
      this.#inFlight.delete(controller);
    }
  }

  /** The only place that opens a connection to a target. */
  async #send(outgoing: Outgoing): Promise<Exchange> {
    const { id, kind, identity, method, target, body, signal } = outgoing;
    const { config, killSwitch, logBodies } = this.#options;
    const release = await this.#limiter.acquire(signal);
    let started = false;
    try {
      // Time has passed in the queue, so everything is checked again.
      this.#refuseUnless(evaluate(config, method, target, Date.now()));
      const addresses = await this.#resolve(method, target, signal);
      if (killSwitch.isOn()) throw this.#killed();
      const type =
        outgoing.headers.find(
          ([n]) => n.toLowerCase() === "content-type",
        )?.[1] ?? "";
      this.#log.write({
        event: "request",
        id,
        kind,
        identity,
        method,
        url: urlOf(target),
        headers: outgoing.headers,
        bodySize: body.length,
        ...(logBodies &&
          kind !== "refresh" &&
          body.length > 0 && { body: capture([body], body.length, type) }),
      });
      started = true;
      const begin = performance.now();
      const { response, upgraded } = await this.#open({
        ...outgoing,
        addresses,
      });
      const headers = pairs(response.rawHeaders);
      const remoteAddress =
        (upgraded?.socket ?? response.socket).remoteAddress ?? null;
      return {
        id,
        response,
        headers,
        upgraded,
        release,
        finish: ({ bodySize, body: logged, loggedOut = false }) => {
          if (!upgraded) release();
          this.#log.write({
            event: "response",
            id,
            status: response.statusCode ?? 0,
            statusText: response.statusMessage ?? "",
            headers,
            bodySize,
            ...(logged && { body: logged }),
            durationMs: Math.round(performance.now() - begin),
            remoteAddress,
            loggedOut,
            ...this.#redirect(target, response),
          });
        },
        fail: (error) => {
          release();
          response.destroy();
          this.#logError(id, signal.aborted ? signal.reason : error);
        },
      };
    } catch (error) {
      release();
      if (started) this.#logError(id, error);
      throw error;
    }
  }

  /** Resolves a host name once and keeps the addresses that are in scope. */
  async #resolve(
    method: string,
    target: Target,
    signal: AbortSignal,
  ): Promise<LookupAddress[]> {
    const { host } = target;
    const family = isIP(host);
    if (family !== 0) return [{ address: host, family }];
    signal.throwIfAborted();
    const { config, lookup = systemLookup as LookupFunction } = this.#options;
    const found = await new Promise<LookupAddress[]>((resolve, reject) => {
      const onAbort = () => reject(signal.reason);
      signal.addEventListener("abort", onAbort, { once: true });
      lookup(host, { all: true }, (error, answer) => {
        signal.removeEventListener("abort", onAbort);
        if (error) {
          reject(
            new Refusal(
              502,
              "name-not-resolved",
              `${host} could not be resolved: ${error.code ?? error.message}`,
            ),
          );
        } else {
          resolve(
            typeof answer === "string"
              ? [{ address: answer, family: isIP(answer) }]
              : answer,
          );
        }
      });
    });
    const now = Date.now();
    const decisions = found.map((entry) => ({
      entry,
      decision: evaluateAddress(config, method, target, entry.address, now),
    }));
    const allowed = decisions.filter(({ decision }) => decision.allowed);
    if (allowed.length === 0) {
      const [first] = decisions;
      if (first) this.#refuseUnless(first.decision);
      throw new Refusal(502, "name-not-resolved", `${host} has no address`);
    }
    return allowed.map(({ entry }) => entry);
  }

  #open(outgoing: Connected): Promise<Opened> {
    const { method, target, headers, body, upgrade, signal, addresses } =
      outgoing;
    const { config } = this.#options;
    const options: https.RequestOptions = {
      // A fresh agent: one connection per request, and no proxy settings from the environment.
      agent: false,
      host: target.host,
      port: target.port,
      method,
      path: target.pathAndQuery,
      headers: [
        ["Host", authorityOf(target)],
        ...headers,
        ["Connection", upgrade ? "Upgrade" : "close"],
      ].flat(),
      // The name is not looked up again, so it cannot lead anywhere but to a checked address.
      lookup: (_, { all }, callback) => {
        const [first] = addresses;
        if (all) callback(null, addresses);
        else callback(null, first?.address ?? "", first?.family);
      },
    };
    if (target.scheme === "https") {
      options.servername = isIP(target.host) === 0 ? target.host : "";
      options.rejectUnauthorized = !config.allowInvalidCertificates.some(
        (pattern) => hostMatches(pattern, target.host),
      );
    }
    return new Promise((resolve, reject) => {
      const request =
        target.scheme === "https"
          ? https.request(options)
          : http.request(options);
      const onAbort = () => request.destroy(signal.reason);
      signal.addEventListener("abort", onAbort, { once: true });
      request.on("close", () => signal.removeEventListener("abort", onAbort));
      request.setTimeout(UPSTREAM_TIMEOUT_MS, () =>
        request.destroy(
          new Refusal(504, "upstream-timeout", "the target did not answer"),
        ),
      );
      request.on("error", (error) =>
        reject(signal.aborted ? signal.reason : error),
      );
      request.on("response", (response) => resolve({ response }));
      if (upgrade) {
        request.on("upgrade", (response, socket, head) => {
          signal.removeEventListener("abort", onAbort);
          resolve({ response, upgraded: { socket: socket as Socket, head } });
        });
      }
      request.end(body);
      if (signal.aborted) onAbort();
    });
  }

  #redirect(target: Target, response: http.IncomingMessage) {
    const { location } = response.headers;
    const status = response.statusCode ?? 0;
    if (location === undefined || status < 300 || status > 399) return {};
    let inScope = false;
    try {
      const next = parseTarget(new URL(location, urlOf(target)).href);
      inScope = evaluate(this.#options.config, "GET", next, Date.now()).allowed;
    } catch {
      // Not an HTTP URL, so not in scope.
    }
    return { redirect: { location, inScope } };
  }

  // Answers from the gateway itself

  #logError(id: string, error: unknown): void {
    this.#log.write({
      event: "error",
      id,
      detail:
        error instanceof ClientGone
          ? "the client closed the connection"
          : error instanceof Error
            ? error.message || error.name
            : String(error),
    });
  }

  #asRefusal(error: unknown): Refusal {
    if (error instanceof Refusal) return error;
    if (error instanceof TargetError) {
      return new Refusal(400, "bad-request", error.message);
    }
    if (error instanceof QueueFullError) {
      return new Refusal(503, "queue-full", error.message);
    }
    const { message, code } = error as NodeJS.ErrnoException;
    return new Refusal(
      502,
      "upstream-error",
      message || code || "the request failed",
    );
  }

  #answer(refusal: Refusal) {
    const body = `scopetether: ${refusal.reason}\n${this.#log.redactor.text(refusal.message)}\n`;
    return {
      body,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Length": String(Buffer.byteLength(body)),
        "X-Scopetether-Refused": refusal.reason,
      },
    };
  }

  #refuse(
    id: string,
    method: string,
    url: string,
    error: unknown,
    response: http.ServerResponse,
  ): void {
    if (error instanceof ClientGone) return;
    const refusal = this.#asRefusal(error);
    try {
      // A request that failed at the target was sent, and is logged as an error already.
      if (!refusal.reason.startsWith("upstream-")) {
        this.#log.write({
          event: "refused",
          id,
          method,
          url,
          reason: refusal.reason,
          detail: refusal.message,
        });
      }
    } catch {
      // The log cannot be written. The request was not sent, and the client still gets an answer.
    }
    if (response.headersSent || response.destroyed) {
      response.destroy();
      return;
    }
    const { headers, body } = this.#answer(refusal);
    // An unread request body may follow, so the connection is not reused.
    response.writeHead(refusal.status, { ...headers, Connection: "close" });
    response.end(body);
  }
}

/** The next chunk, or undefined at the end. Unlike `for await`, it can be continued later. */
async function readChunk(
  stream: http.IncomingMessage,
): Promise<Buffer | undefined> {
  for (;;) {
    const chunk: Buffer | null = stream.read();
    if (chunk) return chunk;
    if (stream.errored) throw stream.errored;
    if (stream.readableEnded) return undefined;
    if (stream.destroyed) throw new Error("the target closed the connection");
    await new Promise<void>((resolve) => {
      const done = () => {
        for (const event of EVENTS) stream.off(event, done);
        resolve();
      };
      for (const event of EVENTS) stream.on(event, done);
    });
  }
}

const EVENTS = ["readable", "end", "error", "close"];
