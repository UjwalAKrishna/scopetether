import assert from "node:assert/strict";
import { test } from "node:test";
import { LogFormatError, parseLog, toHar } from "../src/har.ts";
import { ask, gateway, site } from "./helpers.ts";

test("exports sent requests as HAR 1.2", async (t) => {
  const app = await site(t, (_, response) => {
    response
      .writeHead(200, { "Content-Type": "image/png" })
      .end(Buffer.from([0x89, 0x50, 0xff]));
  });
  const proxy = await gateway(
    t,
    { allow: [{ host: "app.test", ports: [app.port], methods: ["POST"] }] },
    { logBodies: true },
  );
  const url = `http://app.test:${app.port}/a?x=1&y=two%20words`;
  await ask(proxy, url, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: "a=1; b=2" },
    body: "{}",
  });
  await ask(proxy, "http://off.test/");
  const { log } = toHar(await proxy.records(), "1.0.0");
  assert.equal(log.version, "1.2");
  assert.equal(log.entries.length, 1);
  const [entry] = log.entries;
  assert.equal(entry?.request.url, url);
  assert.deepEqual(entry?.request.queryString, [
    { name: "x", value: "1" },
    { name: "y", value: "two words" },
  ]);
  assert.deepEqual(entry?.request.cookies, [
    { name: "a", value: "[redacted]" },
    { name: "b", value: "[redacted]" },
  ]);
  assert.equal(entry?.request.postData?.text, "{}");
  assert.equal(entry?.response.status, 200);
  assert.deepEqual(entry?.response.content, {
    size: 3,
    mimeType: "image/png",
    text: "iVD/",
    encoding: "base64",
    comment: "base64",
  });
  assert.equal(entry?.serverIPAddress, "127.0.0.1");
});

test("keeps a request that got no response", async (t) => {
  const proxy = await gateway(t, { allow: [{ host: "app.test", ports: [1] }] });
  await ask(proxy, "http://app.test:1/");
  const [entry] = toHar(await proxy.records(), "1.0.0").log.entries;
  assert.equal(entry?.response.status, 0);
  assert.match(entry?.comment ?? "", /^client, identity none, error: /);
});

test("tolerates a cut-off last line only", () => {
  const line = '{"event":"stop"}';
  assert.equal(parseLog(`${line}\n{"event":"req`).length, 1);
  assert.throws(() => parseLog(`{"ev\n${line}\n`), LogFormatError);
  assert.throws(() => parseLog("[]\n"), LogFormatError);
});
