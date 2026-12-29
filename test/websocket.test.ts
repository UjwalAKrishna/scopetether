import assert from "node:assert/strict";
import { once } from "node:events";
import { type TestContext, test } from "node:test";
import { toHar } from "../src/har.ts";
import { ask, gateway, type Running, site } from "./helpers.ts";
import { frame, openDirect, openTunnel, socketSite } from "./websocket.ts";

const scopeFor = (port: number) => ({
  allow: [{ host: "app.test", ports: [port], paths: ["/ws/**"] }],
});

/** The log record that follows the end of a socket. */
async function summary(running: Running) {
  for (let i = 0; i < 100; i++) {
    const record = (await running.records()).find(
      (entry) => entry.event === "websocket",
    );
    if (record) return record;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error("no websocket record in the log");
}

test("carries a WebSocket to an in-scope path and logs what went by", async (t) => {
  const app = await socketSite(t);
  const proxy = await gateway(t, scopeFor(app.port));
  const url = `ws://app.test:${app.port}/ws/chat?room=1`;
  const client = openDirect(proxy, url, {
    Origin: "http://app.test",
    "Sec-WebSocket-Protocol": "chat",
  });
  await client.until(/ready$/);
  assert.match(client.text(), /^HTTP\/1\.1 101 Switching Protocols\r\n/);
  const [seen] = app.seen;
  assert.equal(seen?.url, "/ws/chat?room=1");
  assert.equal(seen?.headers.host, `app.test:${app.port}`);
  assert.equal(seen?.headers["sec-websocket-protocol"], "chat");
  client.socket.write(frame("private words"));
  await client.until(/pong$/);

  // The handshake is in the log while the socket is open.
  const open = (await proxy.records()).map((record) => record.event);
  assert.deepEqual(open, ["start", "request", "response"]);

  client.socket.write(frame("\x03\xe8", { opcode: 8 }));
  await client.closed;
  const record = await summary(proxy);
  assert.equal(record.closedBy, "client");
  assert.deepEqual(record.sent, { frames: 2, bytes: 15 });
  assert.equal(record.received.frames, 3);
  assert.equal(record.received.bytes, 11);

  const records = await proxy.records();
  assert.doesNotMatch(JSON.stringify(records), /private words|pong/);
  const response = records.find((entry) => entry.event === "response");
  assert.equal(response?.status, 101);
  assert.equal(response?.remoteAddress, "127.0.0.1");
  const [entry] = toHar(records, "1.0.0").log.entries;
  assert.match(entry?.comment ?? "", /websocket: 2 frames \(15 bytes\) sent/);
});

test("carries WebSockets through tunnels, plain and encrypted", async (t) => {
  const plain = await socketSite(t);
  const secure = await socketSite(t, undefined, "app.test");
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [plain.port, secure.port] }],
    allowInvalidCertificates: ["app.test"],
  });
  for (const url of [
    `ws://app.test:${plain.port}/`,
    `wss://app.test:${secure.port}/`,
  ]) {
    const client = await openTunnel(proxy, url);
    await client.until(/ready$/);
    client.socket.write(frame("ping"));
    await client.until(/pong$/);
    client.socket.destroy();
  }
  assert.equal(plain.seen.length + secure.seen.length, 2);
});

test("refuses WebSockets out of scope before anything is sent", async (t) => {
  const app = await socketSite(t);
  const proxy = await gateway(t, scopeFor(app.port));
  const at = `ws://app.test:${app.port}`;
  const cases: [string, Record<string, string>, RegExp][] = [
    [`${at}/admin`, {}, /^HTTP\/1\.1 403.*path-not-in-scope/s],
    [`${at}/ws/..%2fadmin`, {}, /^HTTP\/1\.1 403.*path-not-in-scope/s],
    [`ws://other.test:${app.port}/ws/`, {}, /403.*host-not-in-scope/s],
    [`${at}/ws/`, { Host: "other.test" }, /403.*host-mismatch/s],
    [`${at}/ws/`, { "X-Original-URL": "/admin" }, /403.*path-not-in-scope/s],
    [`${at}/ws/`, { "Sec-WebSocket-Version": "99" }, /400.*bad-request/s],
    [`${at}/ws/`, { "Sec-WebSocket-Key": "x" }, /400.*bad-request/s],
    [`${at}/ws/`, { "Content-Length": "5" }, /501.*unsupported/s],
  ];
  for (const [url, headers, expected] of cases) {
    const direct = openDirect(proxy, url, headers);
    await direct.closed;
    assert.match(direct.text(), expected, url);
  }
  const tunnel = await openTunnel(proxy, `${at}/admin`);
  await tunnel.closed;
  assert.match(tunnel.text(), /403.*path-not-in-scope/s);
  assert.equal(app.seen.length, 0);
});

test("a WebSocket scope needs GET", async (t) => {
  const app = await socketSite(t);
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [app.port], methods: ["POST"] }],
  });
  const client = openDirect(proxy, `ws://app.test:${app.port}/`);
  await client.closed;
  assert.match(client.text(), /method-not-in-scope/);
  assert.equal(app.seen.length, 0);
});

test("an offer of another protocol is an ordinary request", async (t) => {
  const app = await socketSite(t);
  const proxy = await gateway(t, scopeFor(app.port));
  const client = openDirect(proxy, `http://app.test:${app.port}/ws/`, {
    Upgrade: "h2c",
  });
  await client.closed;
  assert.match(client.text(), /^HTTP\/1\.1 200 .*plain/s);
  assert.equal(app.seen[0]?.headers.upgrade, undefined);
});

test("passes on an answer that does not switch protocols", async (t) => {
  const app = await socketSite(t, (_, socket) => {
    socket.end(
      "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno",
    );
    return true;
  });
  const proxy = await gateway(t, scopeFor(app.port));
  const client = openDirect(proxy, `ws://app.test:${app.port}/ws/`);
  await client.closed;
  assert.match(client.text(), /^HTTP\/1\.1 403 Forbidden\r\n.*\r\n\r\nno$/s);
});

test("does not open a socket on a handshake the target got wrong", async (t) => {
  const app = await socketSite(t, (_, socket) => {
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: wrong\r\n\r\n",
    );
    return true;
  });
  const proxy = await gateway(t, scopeFor(app.port));
  const client = openDirect(proxy, `ws://app.test:${app.port}/ws/`);
  await client.closed;
  assert.match(client.text(), /^HTTP\/1\.1 502 /);
  assert.deepEqual(
    (await proxy.records()).map((record) => record.event),
    ["start", "request", "error"],
  );
});

test("a socket cannot be used to send an unchecked request", async (t) => {
  const app = await socketSite(t);
  let arrived = "";
  const proxy = await gateway(t, scopeFor(app.port));
  const client = openDirect(proxy, `ws://app.test:${app.port}/ws/`);
  await client.until(/ready$/);
  app.sockets[0]?.on("data", (chunk) => {
    arrived += chunk;
  });
  client.socket.write("GET /admin HTTP/1.1\r\nHost: app.test\r\n\r\n");
  await client.closed;
  assert.equal((await summary(proxy)).closedBy, "protocol-error");
  assert.equal(arrived, "");
});

const identities = (port: number) => ({
  alice: {
    hosts: ["app.test"],
    headers: { Authorization: "Bearer {{token}}" },
    loggedOut: { status: [401] },
    refresh: {
      url: `http://app.test:${port}/ws/login`,
      method: "GET",
      capture: { token: "header:X-Token" },
    },
  },
});

test("adds the identity to the handshake and renews an ended session", async (t) => {
  let token = 0;
  const login = await site(t, (_, response) => {
    token++;
    response.setHeader("X-Token", `secret-${token}`);
    response.end();
  });
  const app = await socketSite(t, (request, socket) => {
    if (request.headers.authorization === "Bearer secret-2") return false;
    socket.end("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
    return true;
  });
  const proxy = await gateway(
    t,
    {
      allow: [
        { host: "app.test", ports: [app.port, login.port], paths: ["/ws/**"] },
      ],
      identities: identities(login.port),
    },
    { identity: "alice" },
  );
  const client = openDirect(proxy, `ws://app.test:${app.port}/ws/`, {
    Authorization: "Bearer from-the-tool",
    "X-Scopetether-Identity": "alice",
  });
  await client.until(/ready$/);
  const last = app.seen.at(-1)?.headers;
  assert.equal(last?.authorization, "Bearer secret-2");
  assert.equal(last?.["x-scopetether-identity"], undefined);
  assert.doesNotMatch(
    JSON.stringify(await proxy.records()),
    /secret-\d|from-the-tool/,
  );
  client.socket.destroy();
});

async function opened(t: TestContext, extra: Record<string, unknown> = {}) {
  const app = await socketSite(t);
  const proxy = await gateway(t, { ...scopeFor(app.port), ...extra });
  const client = openDirect(proxy, `ws://app.test:${app.port}/ws/`);
  await client.until(/ready$/);
  return { app, proxy, client, url: `http://app.test:${app.port}/ws/` };
}

test("an open socket takes a place in the rate cap", async (t) => {
  const { proxy, client, url } = await opened(t, {
    rate: { requestsPerSecond: 1000, maxConcurrent: 1 },
  });
  let answered = false;
  const waiting = ask(proxy, url).then((reply) => {
    answered = true;
    return reply;
  });
  await new Promise((resolve) => setTimeout(resolve, 150));
  assert.equal(answered, false);
  client.socket.destroy();
  assert.equal((await waiting).status, 200);
});

test("the kill switch closes open sockets", async (t) => {
  const { app, proxy, client } = await opened(t);
  const gone = once(app.sockets[0] ?? assert.fail(), "close");
  proxy.killSwitch.turnOn();
  await Promise.all([client.closed, gone]);
  assert.equal((await summary(proxy)).closedBy, "kill-switch");
});

test("a socket does not outlive the time window", async (t) => {
  const { proxy, client } = await opened(t, {
    window: {
      from: new Date(Date.now() - 60_000).toISOString(),
      to: new Date(Date.now() + 1500).toISOString(),
    },
  });
  await client.closed;
  assert.equal((await summary(proxy)).closedBy, "outside-window");
});

test("the target can close a socket", async (t) => {
  const { app, proxy, client } = await opened(t);
  app.sockets[0]?.end(frame("", { opcode: 8, masked: false }));
  await client.closed;
  const record = await summary(proxy);
  assert.equal(record.closedBy, "target");
  assert.deepEqual(record.received, { frames: 2, bytes: 5 });
});
