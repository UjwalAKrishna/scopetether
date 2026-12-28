import { createHash } from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";
import { type AddressInfo, connect as connectTcp, type Socket } from "node:net";
import type { TestContext } from "node:test";
import * as tls from "node:tls";
import { LeafIssuer } from "../src/ca.ts";
import { authority, type Running } from "./helpers.ts";

/** One final frame. */
export function frame(
  payload: string,
  { opcode = 1, masked = true } = {},
): Buffer {
  const data = Buffer.from(payload, "latin1");
  const bit = masked ? 0x80 : 0;
  let header: Buffer;
  if (data.length < 126) {
    header = Buffer.from([0x80 | opcode, bit | data.length]);
  } else if (data.length < 65_536) {
    header = Buffer.from([0x80 | opcode, bit | 126, 0, 0]);
    header.writeUInt16BE(data.length, 2);
  } else {
    header = Buffer.alloc(10);
    header.set([0x80 | opcode, bit | 127]);
    header.writeBigUInt64BE(BigInt(data.length), 2);
  }
  if (!masked) return Buffer.concat([header, data]);
  const mask = Buffer.from([1, 2, 3, 4]);
  const hidden = data.map((byte, index) => byte ^ (mask[index % 4] ?? 0));
  return Buffer.concat([header, mask, hidden]);
}

export interface SocketSite {
  port: number;
  /** Handshakes that arrived. */
  seen: http.IncomingMessage[];
  sockets: Socket[];
}

/**
 * A server that accepts WebSockets, sends "ready" with the handshake and answers data with
 * "pong" and a close frame with another. `answer` may write another reply to the handshake and return true.
 */
export async function socketSite(
  t: TestContext,
  answer: (request: http.IncomingMessage, socket: Socket) => boolean = () =>
    false,
  secureHost?: string,
): Promise<SocketSite> {
  const seen: http.IncomingMessage[] = [];
  const sockets: Socket[] = [];
  const server = secureHost
    ? https.createServer({
        SNICallback: (_, done) =>
          done(null, new LeafIssuer(authority).contextFor(secureHost)),
      })
    : http.createServer();
  server.on("request", (request, response) => {
    seen.push(request);
    response.end("plain");
  });
  server.on("upgrade", (request, duplex) => {
    const socket = duplex as Socket;
    seen.push(request);
    sockets.push(socket);
    socket.on("error", () => {});
    socket.on("end", () => socket.end());
    if (answer(request, socket)) return;
    const accept = createHash("sha1")
      .update(
        `${request.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`,
      )
      .digest("base64");
    socket.write(
      Buffer.concat([
        Buffer.from(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        ),
        frame("ready", { masked: false }),
      ]),
    );
    socket.on("data", (chunk: Buffer) => {
      if (((chunk[0] ?? 0) & 0x0f) === 8) {
        socket.end(frame("\x03\xe8", { opcode: 8, masked: false }));
      } else {
        socket.write(frame("pong", { masked: false }));
      }
    });
  });
  await new Promise<void>((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve()),
  );
  t.after(() => {
    for (const socket of sockets) socket.destroy();
    server.closeAllConnections();
    server.close();
  });
  return { port: (server.address() as AddressInfo).port, seen, sockets };
}

export interface Client {
  socket: Socket;
  /** Everything received so far. */
  text: () => string;
  /** Resolves when the received data matches. */
  until: (pattern: RegExp) => Promise<void>;
  closed: Promise<void>;
}

function client(socket: Socket): Client {
  let received = "";
  let changed = () => {};
  socket.on("error", () => {});
  socket.on("data", (chunk: Buffer) => {
    received += chunk.toString("latin1");
    changed();
  });
  const closed = new Promise<void>((resolve) =>
    socket.on("close", () => {
      resolve();
      changed();
    }),
  );
  return {
    socket,
    closed,
    text: () => received,
    until: async (pattern) => {
      while (!pattern.test(received)) {
        if (socket.destroyed) throw new Error(`closed after: ${received}`);
        await new Promise<void>((resolve) => {
          changed = resolve;
        });
      }
    },
  };
}

const handshake = (
  path: string,
  host: string,
  headers: Record<string, string>,
) =>
  [
    `GET ${path} HTTP/1.1`,
    ...Object.entries({
      Host: host,
      Connection: "Upgrade",
      Upgrade: "websocket",
      "Sec-WebSocket-Version": "13",
      "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
      ...headers,
    }).map(([name, value]) => `${name}: ${value}`),
    "\r\n",
  ].join("\r\n");

/** Opens a WebSocket by sending the absolute URL to the proxy. */
export function openDirect(
  { port }: Running,
  url: string,
  headers: Record<string, string> = {},
): Client {
  const socket = connectTcp(port, "127.0.0.1");
  socket.write(handshake(url, new URL(url).host, headers));
  return client(socket);
}

/** Opens a WebSocket through CONNECT, as most clients do for ws:// and wss://. */
export async function openTunnel(
  { port }: Running,
  url: string,
  headers: Record<string, string> = {},
): Promise<Client> {
  const { protocol, host, hostname, pathname } = new URL(url);
  const socket = connectTcp(port, "127.0.0.1");
  socket.write(`CONNECT ${host} HTTP/1.1\r\nHost: ${host}\r\n\r\n`);
  await new Promise((resolve) => socket.once("data", resolve));
  const inner =
    protocol === "wss:"
      ? tls.connect({ socket, servername: hostname, ca: authority.pem })
      : socket;
  inner.write(handshake(pathname, host, headers));
  return client(inner);
}
