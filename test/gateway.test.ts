import assert from "node:assert/strict";
import { once } from "node:events";
import * as http from "node:http";
import { connect, type LookupFunction } from "node:net";
import { type TestContext, test } from "node:test";
import { gzipSync } from "node:zlib";
import { ask, gateway, site } from "./helpers.ts";

function text(response: http.ServerResponse, body: string, status = 200): void {
  response.writeHead(status, { "Content-Type": "text/plain" }).end(body);
}

const reasons = async (running: Awaited<ReturnType<typeof gateway>>) =>
  (await running.records())
    .filter((record) => record.event === "refused")
    .map((record) => record.reason);

test("forwards an in-scope request unchanged", async (t) => {
  const app = await site(t, (_, response) => {
    response.writeHead(201, "Made", [
      ["Content-Type", "text/plain"],
      ["Set-Cookie", "a=1"],
      ["Set-Cookie", "b=2"],
      ["Alt-Svc", 'h3=":443"'],
    ]);
    response.end("hello");
  });
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [app.port], methods: ["POST"] }],
  });
  const reply = await ask(proxy, `http://app.test:${app.port}/a/./b//c?q=%20`, {
    method: "POST",
    headers: { "X-Custom": "1", "Proxy-Connection": "keep-alive" },
    body: "payload",
  });
  assert.equal(reply.status, 201);
  assert.equal(reply.body, "hello");
  assert.deepEqual(reply.headers["set-cookie"], ["a=1", "b=2"]);
  assert.equal(reply.headers["alt-svc"], undefined);

  const [seen] = app.seen;
  assert.equal(seen?.url, "/a/./b//c?q=%20");
  assert.equal(seen?.host, `app.test:${app.port}`);
  assert.equal(seen?.body, "payload");
  assert.equal(seen?.headers["x-custom"], "1");
  assert.equal(seen?.headers["proxy-connection"], undefined);
});

test("refuses off-scope requests without contacting the host", async (t) => {
  const app = await site(t, (_, response) => text(response, "ok"));
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [app.port], paths: ["/api/**"] }],
  });
  const at = `http://app.test:${app.port}`;
  const cases: [string, http.OutgoingHttpHeaders, string][] = [
    [`http://other.test:${app.port}/api/`, {}, "host-not-in-scope"],
    [`${at}/admin`, {}, "path-not-in-scope"],
    [`${at}/api/..%2fadmin`, {}, "path-not-in-scope"],
    [`${at}/api/`, { Host: "other.test" }, "host-mismatch"],
    [
      `${at}/api/`,
      { "X-HTTP-Method-Override": "DELETE" },
      "method-not-in-scope",
    ],
    [`${at}/api/`, { "X-Original-URL": "/admin" }, "path-not-in-scope"],
    [`${at}/api/`, { "X-Scopetether-Identity": "eve" }, "unknown-identity"],
  ];
  for (const [url, headers, reason] of cases) {
    const reply = await ask(proxy, url, { headers });
    assert.equal(reply.refused, reason, url);
  }
  const post = await ask(proxy, `${at}/api/`, { method: "POST", body: "x" });
  assert.equal(post.refused, "method-not-in-scope");
  assert.equal(app.seen.length, 0);
  assert.deepEqual(await reasons(proxy), [
    ...cases.map(([, , reason]) => reason),
    "method-not-in-scope",
  ]);
});

test("a request sent to the gateway itself is refused", async (t) => {
  const proxy = await gateway(t, { allow: [{ host: "app.test" }] });
  const request = http.get({ host: "127.0.0.1", port: proxy.port, path: "/" });
  const [response] = (await once(request, "response")) as [
    http.IncomingMessage,
  ];
  response.resume();
  assert.equal(response.statusCode, 400);
});

test("refuses everything outside the time window", async (t) => {
  const app = await site(t, (_, response) => text(response, "ok"));
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [app.port] }],
    window: { from: "2020-01-01T00:00:00Z", to: "2020-01-02T00:00:00Z" },
  });
  const reply = await ask(proxy, `http://app.test:${app.port}/`);
  assert.equal(reply.refused, "outside-window");
  assert.equal(app.seen.length, 0);
});

test("a redirect out of scope is reported, and following it is refused", async (t) => {
  const outside = await site(t, (_, response) => text(response, "outside"));
  const app = await site(t, (request, response) => {
    const to =
      request.url === "/in" ? "/next" : `http://evil.test:${outside.port}/x`;
    response.writeHead(302, { Location: to }).end();
  });
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [app.port] }],
  });
  const at = `http://app.test:${app.port}`;
  await ask(proxy, `${at}/in`);
  const first = await ask(proxy, `${at}/out`, {
    headers: { Authorization: "Bearer tool-secret" },
  });
  const followed = await ask(proxy, String(first.headers.location), {
    headers: { Authorization: "Bearer tool-secret" },
  });
  assert.equal(followed.refused, "host-not-in-scope");
  assert.equal(outside.seen.length, 0);
  const redirects = (await proxy.records())
    .filter((record) => record.event === "response")
    .map((record) => record.redirect?.inScope);
  assert.deepEqual(redirects, [true, false]);
});

test("intercepts HTTPS and applies path rules inside the tunnel", async (t) => {
  const app = await site(t, (_, response) => text(response, "tls"), "app.test");
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [app.port], paths: ["/ok"] }],
    allowInvalidCertificates: ["app.test"],
  });
  const at = `https://app.test:${app.port}`;
  assert.equal((await ask(proxy, `${at}/ok`)).body, "tls");
  assert.equal((await ask(proxy, `${at}/no`)).refused, "path-not-in-scope");
  const other = await ask(proxy, `${at}/ok`, { headers: { Host: "b.test" } });
  assert.equal(other.refused, "host-mismatch");
  const elsewhere = await ask(proxy, "https://b.test/ok");
  assert.equal(elsewhere.status, 403);
  assert.equal(elsewhere.refused, "host-not-in-scope");
  assert.deepEqual(
    app.seen.map((entry) => entry.url),
    ["/ok"],
  );
});

test("does not accept an invalid certificate unless told to", async (t) => {
  const app = await site(t, (_, response) => text(response, "tls"), "app.test");
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [app.port] }],
  });
  const reply = await ask(proxy, `https://app.test:${app.port}/`);
  assert.equal(reply.status, 502);
  assert.equal(reply.refused, "upstream-error");
  assert.equal(app.seen.length, 0);
});

test("reports a client that does not speak TLS in a tunnel", async (t) => {
  const proxy = await gateway(t, { allow: [{ host: "app.test" }] });
  const socket = connect(proxy.port, "127.0.0.1");
  socket.on("error", () => {});
  socket.write("CONNECT app.test:443 HTTP/1.1\r\nHost: app.test:443\r\n\r\n");
  await once(socket, "data");
  socket.write("GET / HTTP/1.1\r\nHost: app.test\r\n\r\n");
  socket.resume();
  await once(socket, "close");
  const errors = (await proxy.records()).filter((r) => r.event === "error");
  assert.match(errors[0]?.detail ?? "", /app\.test closed without a request/);
});

test("refuses WebSocket upgrades", async (t) => {
  const proxy = await gateway(t, { allow: [{ host: "app.test" }] });
  const reply = await ask(proxy, "http://app.test/ws", {
    headers: { Connection: "Upgrade", Upgrade: "websocket" },
  });
  assert.equal(reply.status, 501);
});

test("streams large bodies in both directions", async (t) => {
  const large = "x".repeat(3_000_000);
  const app = await site(t, (request, response) =>
    text(response, request.body),
  );
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [app.port], methods: ["PUT"] }],
  });
  const reply = await ask(proxy, `http://app.test:${app.port}/`, {
    method: "PUT",
    body: large,
  });
  assert.ok(reply.body === large);
  const tooLarge = await ask(proxy, `http://app.test:${app.port}/`, {
    method: "PUT",
    headers: { "Content-Length": 11_000_000 },
    body: "y".repeat(11_000_000),
  }).catch((error: NodeJS.ErrnoException) => error);
  // The gateway answers before the upload is complete, so the client may see a reset instead.
  if (!(tooLarge instanceof Error)) assert.equal(tooLarge.status, 413);
  assert.equal(app.seen.length, 1);
});

test("holds traffic to the rate cap", async (t) => {
  const app = await site(t, (_, response) => text(response, "ok"));
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [app.port] }],
    rate: { requestsPerSecond: 20 },
  });
  const begin = performance.now();
  await Promise.all(
    Array.from({ length: 5 }, () => ask(proxy, `http://app.test:${app.port}/`)),
  );
  assert.ok(performance.now() - begin >= 195);
});

// Addresses

/** Stands in for the resolver: gives the listed answers in turn, then repeats the last one. */
function resolver(...answers: string[][]) {
  const asked: string[] = [];
  const lookup: LookupFunction = (host, _, callback) => {
    const answer = answers[Math.min(asked.length, answers.length - 1)] ?? [];
    asked.push(host);
    callback(
      null,
      answer.map((address) => ({
        address,
        family: address.includes(":") ? 6 : 4,
      })),
    );
  };
  return { asked, lookup };
}

test("refuses a name in scope that leads to an address out of scope", async (t) => {
  const app = await site(t, (_, response) => text(response, "ok"));
  const { lookup } = resolver(["127.0.0.1"]);
  const url = `http://app.test:${app.port}/`;
  const allow = [{ host: "app.test", ports: [app.port] }];
  const namesOnly = await gateway(t, { allow }, { lookup });
  const reply = await ask(namesOnly, url);
  assert.equal(reply.status, 403);
  assert.equal(reply.refused, "address-not-in-scope");
  assert.match(reply.body, /app\.test resolves to 127\.0\.0\.1/);

  const elsewhere = await gateway(
    t,
    { allow: [...allow, { host: "127.0.1.0/24" }] },
    { lookup },
  );
  assert.equal((await ask(elsewhere, url)).refused, "address-not-in-scope");
  assert.equal(app.seen.length, 0);
  // Refused before the request is logged as sent.
  assert.deepEqual(
    (await elsewhere.records()).map((record) => record.event),
    ["start", "refused"],
  );

  const listed = await gateway(
    t,
    { allow: [...allow, { host: "127.0.0.0/24" }] },
    { lookup },
  );
  assert.equal((await ask(listed, url)).status, 200);
});

test("refuses a name out of scope that leads to an address in scope", async (t) => {
  const app = await site(t, (_, response) => text(response, "ok"));
  const { asked, lookup } = resolver(["127.0.0.1"]);
  const proxy = await gateway(
    t,
    { allow: [{ host: "127.0.0.0/24", ports: [app.port] }] },
    { lookup },
  );
  const byName = await ask(proxy, `http://other.test:${app.port}/`);
  assert.equal(byName.refused, "host-not-in-scope");
  assert.deepEqual(asked, []);
  assert.equal((await ask(proxy, `http://127.0.0.1:${app.port}/`)).status, 200);
  assert.equal(app.seen.length, 1);
});

test("a name that is rebound between requests or lookups does not get through", async (t) => {
  const app = await site(t, (_, response) => text(response, "ok"));
  const scope = {
    allow: [
      { host: "app.test", ports: [app.port] },
      { host: "127.0.0.1", ports: [app.port] },
    ],
  };
  const url = `http://app.test:${app.port}/`;
  const { asked, lookup } = resolver(["127.0.0.1"], ["127.0.0.2"]);
  const proxy = await gateway(t, scope, { lookup });
  // Checked and connected with one lookup; a second one would have led elsewhere.
  assert.equal((await ask(proxy, url)).status, 200);
  assert.deepEqual(asked, ["app.test"]);
  assert.equal((await ask(proxy, url)).refused, "address-not-in-scope");
  assert.equal(app.seen.length, 1);

  // With several answers, only the ones in scope are tried.
  const mixed = resolver(["10.255.255.1", "::1", "127.0.0.1"]);
  const second = await gateway(t, scope, { lookup: mixed.lookup });
  assert.equal((await ask(second, url)).status, 200);
  const response = (await second.records()).find((r) => r.event === "response");
  assert.equal(response?.remoteAddress, "127.0.0.1");
});

test("a deny rule with a range applies to where a name leads", async (t) => {
  const app = await site(t, (_, response) => text(response, "ok"));
  const { lookup } = resolver(["127.0.0.1"]);
  const proxy = await gateway(
    t,
    {
      allow: [{ host: "localhost", ports: [app.port] }],
      deny: [{ host: "127.0.0.0/8", paths: ["/private/**"] }],
    },
    { lookup },
  );
  const at = `http://localhost:${app.port}`;
  assert.equal((await ask(proxy, `${at}/`)).status, 200);
  assert.equal((await ask(proxy, `${at}/private/x`)).refused, "excluded");
  assert.equal(app.seen.length, 1);
});

test("says when a name does not resolve", async (t) => {
  const lookup: LookupFunction = (_, __, callback) =>
    callback(Object.assign(new Error("no"), { code: "ENOTFOUND" }), []);
  const proxy = await gateway(t, { allow: [{ host: "app.test" }] }, { lookup });
  const reply = await ask(proxy, "http://app.test/");
  assert.equal(reply.status, 502);
  assert.equal(reply.refused, "name-not-resolved");
  assert.match(reply.body, /ENOTFOUND/);
  assert.deepEqual(await reasons(proxy), ["name-not-resolved"]);
});

// Kill switch

test("the kill switch aborts requests in flight and refuses new ones", async (t) => {
  let arrived = () => {};
  const waiting = new Promise<void>((resolve) => {
    arrived = resolve;
  });
  const app = await site(t, (request, response) => {
    if (request.url === "/slow") arrived();
    else text(response, "ok");
  });
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [app.port] }],
  });
  const at = `http://app.test:${app.port}`;
  const slow = ask(proxy, `${at}/slow`);
  await waiting;
  proxy.killSwitch.turnOn();
  assert.equal((await ask(proxy, `${at}/`)).refused, "kill-switch");
  assert.equal((await ask(proxy, "https://app.test/")).refused, "kill-switch");
  assert.equal((await slow).refused, "kill-switch");
  assert.equal(app.seen.length, 1);

  proxy.killSwitch.turnOff();
  assert.equal((await ask(proxy, `${at}/`)).status, 200);
});

// Identities

/** Sessions s1, s2, ... from POST /login. Only the latest one is valid. */
function loginSite(t: TestContext, valid = () => true) {
  let session = 0;
  return site(t, (request, response) => {
    if (request.url === "/login" && request.method === "POST") {
      session++;
      response
        .writeHead(302, {
          "Set-Cookie": `sid=session-${session}; HttpOnly; Path=/`,
          Location: "/home",
        })
        .end();
    } else if (request.url === "/expire") {
      session++;
      text(response, "expired");
    } else if (
      valid() &&
      request.headers.cookie?.includes(`sid=session-${session}`)
    ) {
      text(response, `private ${request.body}`);
    } else {
      response.writeHead(302, { Location: "/login?next=/" }).end();
    }
  });
}

function loginScope(port: number) {
  return {
    allow: [
      { host: "app.test", ports: [port], methods: ["GET", "POST"] },
      { host: "cdn.test", ports: [port] },
    ],
    identities: {
      alice: {
        hosts: ["app.test"],
        loggedOut: { status: [401], location: "/login" },
        refresh: {
          url: `http://app.test:${port}/login`,
          // biome-ignore lint/suspicious/noTemplateCurlyInString: scope file syntax
          form: { user: "alice", password: "${ALICE_PASSWORD}" },
        },
      },
    },
  };
}
const env = { ALICE_PASSWORD: "correct horse" };

test("logs in first, renews an expired session and replays the request", async (t) => {
  const app = await loginSite(t);
  const proxy = await gateway(t, loginScope(app.port), {
    identity: "alice",
    env,
  });
  const at = `http://app.test:${app.port}`;
  assert.equal((await ask(proxy, `${at}/a`)).body, "private ");
  assert.equal(app.seen[0]?.body, "user=alice&password=correct+horse");
  assert.equal((await ask(proxy, `${at}/expire`)).body, "expired");

  const again = await ask(proxy, `${at}/b`, { method: "POST", body: "data" });
  assert.equal(again.body, "private data");
  assert.deepEqual(
    app.seen.map((entry) => `${entry.method} ${entry.url}`),
    [
      "POST /login",
      "GET /a",
      "GET /expire",
      "POST /b",
      "POST /login",
      "POST /b",
    ],
  );
  const kinds = (await proxy.records())
    .filter((record) => record.event === "request")
    .map((record) => record.kind);
  assert.deepEqual(kinds, [
    "refresh",
    "client",
    "client",
    "client",
    "refresh",
    "replay",
  ]);
});

test("concurrent requests share one refresh", async (t) => {
  const app = await loginSite(t);
  const proxy = await gateway(t, loginScope(app.port), {
    identity: "alice",
    env,
  });
  const replies = await Promise.all(
    Array.from({ length: 8 }, (_, i) =>
      ask(proxy, `http://app.test:${app.port}/${i}`),
    ),
  );
  assert.ok(replies.every((reply) => reply.body === "private "));
  assert.equal(app.seen.filter((entry) => entry.url === "/login").length, 1);
});

test("refreshes with a concurrency cap of one", async (t) => {
  const app = await loginSite(t);
  const proxy = await gateway(
    t,
    {
      ...loginScope(app.port),
      rate: { requestsPerSecond: 1000, maxConcurrent: 1 },
    },
    { identity: "alice", env },
  );
  const at = `http://app.test:${app.port}`;
  await ask(proxy, `${at}/expire`);
  assert.equal((await ask(proxy, `${at}/a`)).body, "private ");
});

test("credentials go to the identity's own hosts only", async (t) => {
  const app = await loginSite(t);
  const proxy = await gateway(t, loginScope(app.port), {
    identity: "alice",
    env,
  });
  await ask(proxy, `http://app.test:${app.port}/a`);
  await ask(proxy, `http://cdn.test:${app.port}/a`);
  await ask(proxy, `http://app.test:${app.port}/anon`, {
    headers: { "X-Scopetether-Identity": "anonymous" },
  });
  assert.deepEqual(
    app.seen.map((entry) => [
      entry.url,
      entry.headers.cookie,
      entry.headers["x-scopetether-identity"],
    ]),
    [
      ["/login", undefined, undefined],
      ["/a", "sid=session-1", undefined],
      ["/a", undefined, undefined],
      ["/anon", undefined, undefined],
    ],
  );
});

test("pauses an identity after repeated failures instead of going on", async (t) => {
  const app = await loginSite(t, () => false);
  const proxy = await gateway(t, loginScope(app.port), {
    identity: "alice",
    env,
  });
  const refused: (string | undefined)[] = [];
  for (let i = 0; i < 5; i++) {
    refused.push((await ask(proxy, `http://app.test:${app.port}/a`)).refused);
  }
  assert.deepEqual(refused, [
    "logged-out",
    "logged-out",
    "logged-out",
    "identity-paused",
    "identity-paused",
  ]);
  const logins = app.seen.filter((entry) => entry.url === "/login").length;
  assert.equal(logins, 4); // the first login, then one refresh per failed request
});

test("pauses at once when there is no way to refresh", async (t) => {
  const app = await site(t, (_, response) => {
    response
      .writeHead(200, {
        "Content-Type": "text/html",
        "Content-Encoding": "gzip",
      })
      .end(gzipSync("<h1>Please sign in</h1>"));
  });
  const proxy = await gateway(
    t,
    {
      allow: [{ host: "app.test", ports: [app.port] }],
      identities: {
        bob: {
          hosts: ["app.test"],
          headers: { "X-Token": "stale-token" },
          loggedOut: { body: "Please sign in" },
        },
      },
    },
    { identity: "bob" },
  );
  for (let i = 0; i < 2; i++) {
    const reply = await ask(proxy, `http://app.test:${app.port}/`);
    assert.equal(reply.refused, "identity-paused");
  }
  assert.equal(app.seen.length, 1);
});

test("captures a token, and merges cookies and headers with those of the tool", async (t) => {
  const app = await site(t, (request, response) => {
    if (request.url === "/token") {
      response
        .writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ data: { token: "issued-token" } }));
    } else {
      text(response, "ok");
    }
  });
  const proxy = await gateway(
    t,
    {
      allow: [
        { host: "app.test", ports: [app.port], methods: ["GET", "POST"] },
      ],
      identities: {
        api: {
          hosts: ["app.test"],
          headers: { Authorization: "Bearer {{token}}" },
          cookies: { tenant: "blue" },
          refresh: {
            url: `http://app.test:${app.port}/token`,
            json: { client: "scan", nested: ["a"] },
            capture: { token: "json:data.token" },
          },
        },
      },
    },
    { identity: "api" },
  );
  await ask(proxy, `http://app.test:${app.port}/x`, {
    headers: { Authorization: "Bearer mine", Cookie: "theme=dark; tenant=red" },
  });
  assert.deepEqual(JSON.parse(app.seen[0]?.body ?? ""), {
    client: "scan",
    nested: ["a"],
  });
  assert.equal(app.seen[1]?.headers.authorization, "Bearer issued-token");
  assert.equal(app.seen[1]?.headers.cookie, "theme=dark; tenant=blue");
});

test("a failing refresh refuses the request and says why", async (t) => {
  const app = await site(t, (_, response) => text(response, "no", 500));
  const proxy = await gateway(t, loginScope(app.port), {
    identity: "alice",
    env,
  });
  const reply = await ask(proxy, `http://app.test:${app.port}/a`);
  assert.equal(reply.refused, "refresh-failed");
  assert.match(reply.body, /returned 500/);
  assert.ok(app.seen.every((entry) => entry.url === "/login"));
});

test("names a missing environment variable at start-up", async (t) => {
  await assert.rejects(
    gateway(t, loginScope(1), { env: {} }),
    /ALICE_PASSWORD is not set/,
  );
});

// Log

test("logs every step and no secret", async (t) => {
  const app = await loginSite(t);
  const proxy = await gateway(t, loginScope(app.port), {
    identity: "alice",
    env,
    logBodies: true,
  });
  await ask(proxy, `http://app.test:${app.port}/a?key=correct%20horse`, {
    method: "POST",
    headers: {
      Authorization: "Bearer tool-secret",
      Cookie: "mine=tool-cookie",
      "Content-Type": "text/plain",
    },
    body: "note correct horse",
  });
  const records = await proxy.records();
  const raw = JSON.stringify(records);
  for (const secret of [
    "correct horse",
    "correct%20horse",
    "session-1",
    "tool-secret",
    "tool-cookie",
  ]) {
    assert.ok(!raw.includes(secret), `${secret} is in the log`);
  }
  assert.deepEqual(
    records.map((record) => record.event),
    ["start", "request", "response", "identity", "request", "response"],
  );
  const sent = records.findLast((record) => record.event === "request");
  assert.deepEqual(
    sent?.headers.find(([name]) => name === "Authorization"),
    ["Authorization", "Bearer [redacted]"],
  );
  assert.equal(sent?.body?.text, "note [redacted]");
  const reply = records.findLast((record) => record.event === "response");
  assert.equal(reply?.body?.text, "private note [redacted]");
  assert.equal(reply?.remoteAddress, "127.0.0.1");
});

test("logs a target that cannot be reached", async (t) => {
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [1] }],
  });
  const reply = await ask(proxy, "http://app.test:1/");
  assert.equal(reply.status, 502);
  const events = (await proxy.records()).map((record) => record.event);
  assert.deepEqual(events, ["start", "request", "error"]);
});

test("a client that hangs up stops the request to the target", async (t) => {
  let closed = () => {};
  const stopped = new Promise<void>((resolve) => {
    closed = resolve;
  });
  const controller = new AbortController();
  const app = await site(t, (_, response) => {
    response.on("close", closed);
    controller.abort();
  });
  const proxy = await gateway(t, {
    allow: [{ host: "app.test", ports: [app.port] }],
  });
  await assert.rejects(
    ask(proxy, `http://app.test:${app.port}/`, { signal: controller.signal }),
  );
  await stopped;
});
