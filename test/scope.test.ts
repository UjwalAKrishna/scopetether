import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ConfigError,
  evaluate,
  evaluateAddress,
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

const daily = (change: Record<string, unknown> = {}) => ({
  ...base.window,
  daily: { from: "09:00", to: "17:30", timeZone: "Europe/Berlin", ...change },
});

test("applies the daily hours in their own time zone", () => {
  const at = (window: object, time: string) =>
    decide(
      { allow: [{ host: "a.test" }], window },
      "GET",
      "http://a.test/",
      Date.parse(time),
    );
  // Berlin is one hour ahead of UTC in January.
  assert.equal(at(daily(), "2026-01-15T07:59:59Z"), "outside-window");
  assert.equal(at(daily(), "2026-01-15T08:00:00Z"), "allowed");
  assert.equal(at(daily(), "2026-01-15T16:29:59Z"), "allowed");
  assert.equal(at(daily(), "2026-01-15T16:30:00Z"), "outside-window");
  // and two hours ahead in July.
  const year = {
    ...daily(),
    from: "2026-01-01T00:00:00Z",
    to: "2027-01-01T00:00:00Z",
  };
  assert.equal(at(year, "2026-07-15T07:00:00Z"), "allowed");
  assert.equal(at(year, "2026-07-15T06:59:00Z"), "outside-window");

  const night = daily({ from: "22:00", to: "06:00", timeZone: "Asia/Kolkata" });
  assert.equal(at(night, "2026-01-15T16:29:00Z"), "outside-window");
  assert.equal(at(night, "2026-01-15T16:30:00Z"), "allowed");
  assert.equal(at(night, "2026-01-16T00:29:00Z"), "allowed");
  assert.equal(at(night, "2026-01-16T00:30:00Z"), "outside-window");

  const evening = daily({ from: "18:00", to: "24:00", timeZone: "UTC" });
  assert.equal(at(evening, "2026-01-15T23:59:59Z"), "allowed");
  assert.equal(at(evening, "2026-01-16T00:00:00Z"), "outside-window");
  // The outer dates still apply.
  assert.equal(at(evening, "2026-02-01T20:00:00Z"), "outside-window");
});

test("a rule can have daily hours of its own", () => {
  const scope = {
    allow: [
      { host: "a.test" },
      { host: "b.test", window: daily({ timeZone: "UTC" }) },
    ],
  };
  const night = Date.parse("2026-01-15T03:00:00Z");
  assert.equal(decide(scope, "GET", "http://a.test/", night), "allowed");
  assert.equal(decide(scope, "GET", "http://b.test/", night), "outside-window");
});

test("matches CIDR ranges on addresses only", () => {
  const scope = {
    allow: [{ host: "10.0.8.0/22" }, { host: "2001:db8:1::/48" }],
    deny: [{ host: "10.0.9.0/24" }],
  };
  const cases: [string, string][] = [
    ["http://10.0.8.0/", "allowed"],
    ["http://10.0.11.255/", "allowed"],
    ["http://10.0.12.0/", "host-not-in-scope"],
    ["http://10.0.7.255/", "host-not-in-scope"],
    ["http://10.0.9.7/", "excluded"],
    // The same address in other spellings.
    ["http://0x0a.0.9.7/", "excluded"],
    ["http://[::ffff:10.0.9.7]/", "excluded"],
    ["http://[64:ff9b::10.0.9.7]/", "excluded"],
    ["http://[::ffff:10.0.8.7]/", "allowed"],
    ["http://[2001:db8:1:2::3]/", "allowed"],
    ["http://[2001:db8:2::3]/", "host-not-in-scope"],
    ["http://10.0.8.1.example.com/", "host-not-in-scope"],
  ];
  for (const [url, expected] of cases) {
    assert.equal(decide(scope, "GET", url), expected, url);
  }
});

test("decides where a name in scope may lead", () => {
  const at = (scope: object, address: string, url = "http://a.test/x") => {
    const decision = evaluateAddress(
      parseConfig({ ...base, ...scope }),
      "GET",
      parseTarget(url),
      address,
      inside,
    );
    return decision.allowed ? "allowed" : decision.reason;
  };
  const names = {
    allow: [{ host: "a.test" }, { host: "localhost" }],
    deny: [{ host: "203.0.113.0/24", paths: ["/x"] }],
  };
  assert.equal(at(names, "198.51.100.7"), "allowed");
  assert.equal(at(names, "2606:4700::1"), "allowed");
  assert.equal(at(names, "203.0.113.9"), "excluded");
  assert.equal(at(names, "::ffff:203.0.113.9"), "excluded");
  assert.equal(at(names, "203.0.113.9", "http://a.test/y"), "allowed");
  for (const address of [
    "127.0.0.1",
    "10.1.2.3",
    "172.31.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "::1",
    "::",
    "::ffff:127.0.0.1",
    "64:ff9b::10.1.2.3",
    "fe80::1%eth0",
    "fd00::1",
    "2002:7f00:1::",
  ]) {
    assert.equal(at(names, address), "address-not-in-scope", address);
  }
  assert.equal(at(names, "127.0.0.1", "http://localhost/"), "allowed");
  assert.equal(
    at(names, "10.0.0.1", "http://localhost/"),
    "address-not-in-scope",
  );

  const listed = {
    allow: [
      { host: "a.test" },
      { host: "10.0.0.0/24" },
      {
        host: "10.0.1.0/24",
        window: { from: "2026-01-20T00:00:00Z", to: "2026-01-21T00:00:00Z" },
      },
    ],
  };
  assert.equal(at(listed, "10.0.0.9"), "allowed");
  assert.equal(at(listed, "10.0.1.9"), "address-not-in-scope");
  assert.equal(at(listed, "198.51.100.7"), "address-not-in-scope");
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
    [{ allow: [{ host: "10.0.0.5/24" }] }, /did you mean 10\.0\.0\.0\/24\?/],
    [{ allow: [{ host: "10.0.0.0/33" }] }, /not a CIDR range/],
    [{ allow: [{ host: "a.test/24" }] }, /not a CIDR range/],
    [{ allow: [{ host: "0.0.0.0/0" }] }, /too broad/],
    [{ allow: [{ host: "2001:db8::/16" }] }, /start of a range/],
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
    [{ allow, window: daily({ timeZone: undefined }) }, /timeZone: expected/],
    [{ allow, window: daily({ timeZone: "Mars/Base" }) }, /not a time zone/],
    [{ allow, window: daily({ from: "9:00" }) }, /00:00 to 24:00/],
    [{ allow, window: daily({ to: "24:30" }) }, /00:00 to 24:00/],
    [{ allow, window: daily({ to: "09:00" }) }, /must differ/],
    [{ allow, window: daily({ days: [1] }) }, /unknown key "days"/],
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
