import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ConfigError,
  evaluate,
  evaluateEndpoint,
  hostMatches,
  parseConfig,
} from "../src/scope.ts";
import { parseTarget } from "../src/target.ts";

const base = {
  engagement: "TEST-1",
  window: { from: "2026-01-01T00:00:00Z", to: "2026-02-01T00:00:00Z" },
};
const inside = Date.parse("2026-01-15T00:00:00Z");

function decide(
  scope: Record<string, unknown>,
  method: string,
  url: string,
  now = inside,
): string {
  const decision = evaluate(
    parseConfig({ ...base, ...scope }),
    method,
    parseTarget(url),
    now,
  );
  return decision.allowed ? "allowed" : decision.reason;
}

const api = {
  allow: [
    {
      host: "app.example.com",
      schemes: ["https"],
      methods: ["GET", "POST"],
      paths: ["/api/**", "/static/*.js"],
    },
  ],
  deny: [{ host: "*.example.com", paths: ["/api/payments/**"] }],
};

test("denies everything that is not listed", () => {
  const cases: [string, string, string][] = [
    ["GET", "https://app.example.com/api/users", "allowed"],
    ["GET", "https://app.example.com/api", "allowed"],
    ["POST", "https://APP.example.com./api/", "allowed"],
    ["GET", "https://app.example.com:443/static/a.js", "allowed"],
    ["GET", "https://app.example.com/static/a/b.js", "path-not-in-scope"],
    ["GET", "https://app.example.com/", "path-not-in-scope"],
    ["GET", "https://app.example.com/apis", "path-not-in-scope"],
    ["GET", "https://app.example.com/API/users", "path-not-in-scope"],
    ["DELETE", "https://app.example.com/api/users", "method-not-in-scope"],
    ["GET", "http://app.example.com/api/users", "port-not-in-scope"],
    ["GET", "https://app.example.com:8443/api/users", "port-not-in-scope"],
    ["GET", "https://example.com/api/users", "host-not-in-scope"],
    ["GET", "https://app.example.com.evil.test/api/", "host-not-in-scope"],
  ];
  for (const [method, url, expected] of cases) {
    assert.equal(decide(api, method, url), expected, `${method} ${url}`);
  }
});

test("a disguised path cannot leave the allowed paths", () => {
  for (const path of [
    "/api/../admin",
    "/api/%2e%2e/admin",
    "/api/..%2fadmin",
    "/api/%252e%252e/admin",
    "/api/..\\admin",
    "/api/..;/admin",
  ]) {
    assert.equal(
      decide(api, "GET", `https://app.example.com${path}`),
      "path-not-in-scope",
      path,
    );
  }
});

test("a disguised path cannot reach an excluded one", () => {
  for (const path of [
    "/api/payments",
    "/api/payments/1",
    "/api/Payments/1",
    "/api/users/../payments/1",
    "/api/%70ayments/1",
    "/api//payments/1",
    "/api/./payments;v=1/1",
  ]) {
    assert.equal(
      decide(api, "GET", `https://app.example.com${path}`),
      "excluded",
      path,
    );
  }
});

test("methods default to the safe ones", () => {
  const scope = { allow: [{ host: "a.test" }] };
  assert.equal(decide(scope, "GET", "http://a.test/x"), "allowed");
  assert.equal(decide(scope, "GET", "https://a.test/x"), "allowed");
  assert.equal(decide(scope, "POST", "http://a.test/x"), "method-not-in-scope");
});

test("applies the engagement window and the window of a rule", () => {
  const scope = {
    allow: [
      { host: "a.test" },
      {
        host: "b.test",
        window: { from: "2026-01-20T00:00:00Z", to: "2026-01-21T00:00:00Z" },
      },
    ],
  };
  const at = (url: string, time: string) =>
    decide(scope, "GET", url, Date.parse(time));
  assert.equal(at("http://a.test/", "2025-12-31T23:59:59Z"), "outside-window");
  assert.equal(at("http://a.test/", "2026-01-01T00:00:00Z"), "allowed");
  assert.equal(at("http://a.test/", "2026-02-01T00:00:00Z"), "outside-window");
  assert.equal(at("http://b.test/", "2026-01-15T00:00:00Z"), "outside-window");
  assert.equal(at("http://b.test/", "2026-01-20T12:00:00Z"), "allowed");
});

test("matches wildcards on subdomains only", () => {
  assert.ok(hostMatches("*.example.com", "a.example.com"));
  assert.ok(hostMatches("*.example.com", "a.b.example.com"));
  assert.ok(!hostMatches("*.example.com", "example.com"));
  assert.ok(!hostMatches("*.example.com", "badexample.com"));
});

test("checks a tunnel by host and port", () => {
  const config = parseConfig({ ...base, ...api });
  const at = (host: string, port: number) =>
    evaluateEndpoint(config, { scheme: "https", host, port }, inside).allowed;
  assert.ok(at("app.example.com", 443));
  assert.ok(!at("app.example.com", 22));
  assert.ok(!at("other.test", 443));
});

test("rejects a scope file that is wrong instead of guessing", () => {
  const allow = [{ host: "a.test", methods: ["GET", "POST"] }];
  const refresh = { url: "http://a.test/login", form: { u: "x" } };
  const cases: [Record<string, unknown>, RegExp][] = [
    [{}, /allow: expected a non-empty list/],
    [{ allow, engagement: "" }, /engagement/],
    [{ allow, windows: {} }, /unknown key "windows"/],
    [{ allow: [{ host: "a.test", method: ["GET"] }] }, /unknown key "method"/],
    [{ allow: [{ host: "a.test", methods: ["get"] }] }, /upper case/],
    [{ allow: [{ host: "a.test", methods: ["CONNECT"] }] }, /not a usable/],
    [{ allow: [{ host: "*" }] }, /leading/],
    [{ allow: [{ host: "*.com" }] }, /too broad/],
    [{ allow: [{ host: "a.test:80" }] }, /put the port in "ports"/],
    [{ allow: [{ host: "a.test", paths: ["api"] }] }, /must start with/],
    [{ allow: [{ host: "a.test", paths: ["/a?b"] }] }, /only the path/],
    [{ allow: [{ host: "a.test", ports: [0] }] }, /whole number/],
    [{ allow, window: { from: "2026-01-01", to: "2026-02-01" } }, /offset/],
    [
      {
        allow,
        window: { from: "2026-02-01T00:00:00Z", to: "2026-01-01T00:00:00Z" },
      },
      /later/,
    ],
    [{ allow, rate: { requestsPerSecond: 0 } }, /number from/],
    [{ allow, identities: { a: { hosts: ["a.test"] } } }, /expected headers/],
    [
      {
        allow,
        identities: { a: { hosts: ["a.test"], headers: { A: "{{t}}" } } },
      },
      /not in refresh.capture/,
    ],
    [
      {
        allow,
        identities: {
          a: { hosts: ["a.test"], refresh: { ...refresh, body: "x" } },
        },
      },
      /only one of body, form/,
    ],
    [
      {
        allow,
        identities: {
          a: { hosts: ["a.test"], refresh: { url: "http://b.test/login" } },
        },
      },
      /refresh: the request is not in scope/,
    ],
    [
      { allow, identities: { anonymous: { hosts: ["a.test"], refresh } } },
      /not a usable identity name/,
    ],
  ];
  for (const [change, expected] of cases) {
    assert.throws(
      () => parseConfig({ ...base, ...change }),
      (error: Error) =>
        error instanceof ConfigError && expected.test(error.message),
      `${JSON.stringify(change)} should fail with ${expected}`,
    );
  }
});
