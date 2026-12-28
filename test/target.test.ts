import assert from "node:assert/strict";
import { test } from "node:test";
import {
  parseAuthority,
  parseTarget,
  pathVariants,
  TargetError,
  urlOf,
} from "../src/target.ts";

test("keeps the path exactly as sent", () => {
  const target = parseTarget("HTTPS://App.Example.com/a/../b//%2e%2e/c?x=1&y");
  assert.deepEqual(target, {
    scheme: "https",
    host: "app.example.com",
    port: 443,
    path: "/a/../b//%2e%2e/c",
    pathAndQuery: "/a/../b//%2e%2e/c?x=1&y",
  });
  assert.equal(urlOf(target), "https://app.example.com/a/../b//%2e%2e/c?x=1&y");
});

test("adds the missing slash before a bare query", () => {
  assert.equal(parseTarget("http://a.test?x=1").pathAndQuery, "/?x=1");
  assert.equal(parseTarget("http://a.test").path, "/");
});

test("reads a WebSocket URL as the HTTP request that opens it", () => {
  assert.equal(urlOf(parseTarget("ws://a.test/s")), "http://a.test/s");
  assert.equal(urlOf(parseTarget("wss://a.test/s")), "https://a.test/s");
});

test("normalises unusual spellings of a host", () => {
  assert.equal(parseAuthority("0x7f.1:8080", "http").host, "127.0.0.1");
  assert.equal(parseAuthority("example.com.", "http").host, "example.com");
  assert.equal(
    parseAuthority("b\u00fccher.example", "http").host,
    "xn--bcher-kva.example",
  );
  assert.deepEqual(parseAuthority("[0:0::1]:8443", "https"), {
    host: "::1",
    port: 8443,
  });
});

test("rejects targets that could be read in two ways", () => {
  for (const url of [
    "ftp://a.test/",
    "/relative",
    "http://",
    "http://user@a.test/",
    "http://a.test\\@b.test/",
    "http://a.test/ok#/../other",
    "http://a.test:99999/",
  ]) {
    assert.throws(() => parseTarget(url), TargetError, url);
  }
});

test("lists every plausible reading of a path", () => {
  const reads = (path: string, as: string) =>
    assert.ok(pathVariants(path)?.includes(as), `${path} as ${as}`);
  reads("/api/../admin", "/admin");
  reads("/api/%2e%2e/admin", "/admin");
  reads("/api/%252e%252e%252fadmin", "/admin");
  reads("/api/..%5cadmin", "/admin");
  reads("/api/..;x=1/admin", "/admin");
  reads("/api//../admin", "/admin");
  reads("/api//../admin", "/api/admin");
  reads("//admin", "/admin");
  assert.deepEqual(pathVariants("/plain/path"), ["/plain/path"]);
});

test("gives up on endless encoding", () => {
  assert.equal(pathVariants(`/%${"25".repeat(10)}41`), undefined);
});
