import assert from "node:assert/strict";
import { test } from "node:test";
import { FrameCounter } from "../src/frames.ts";
import { frame } from "./websocket.ts";

test("counts frames and payload bytes however the data is cut", () => {
  const data = Buffer.concat([
    frame("hello"),
    frame("x".repeat(300)),
    frame("y".repeat(70_000)),
    frame("", { opcode: 9 }),
  ]);
  for (const size of [1, 7, 1000, data.length]) {
    const counter = new FrameCounter(true);
    for (let at = 0; at < data.length; at += size) {
      assert.equal(counter.push(data.subarray(at, at + size)), undefined);
    }
    assert.equal(counter.frames, 4);
    assert.equal(counter.bytes, 70_305);
    assert.equal(counter.closing, false);
  }
});

test("notices a close frame", () => {
  const counter = new FrameCounter(false);
  counter.push(frame("\x03\xe8", { opcode: 8, masked: false }));
  assert.equal(counter.closing, true);
});

test("accepts nothing but masked, defined frames from the client", () => {
  const request = Buffer.from("GET /admin HTTP/1.1\r\n\r\n");
  assert.match(new FrameCounter(true).push(request) ?? "", /other than/);
  const bare = frame("hello", { masked: false });
  assert.match(new FrameCounter(true).push(bare) ?? "", /without a mask/);
  assert.equal(new FrameCounter(false).push(bare), undefined);
});
