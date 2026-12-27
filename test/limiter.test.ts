import assert from "node:assert/strict";
import { test } from "node:test";
import { Limiter, QueueFullError } from "../src/limiter.ts";

const never = new AbortController().signal;

test("spaces requests evenly, without an opening burst", async () => {
  const limiter = new Limiter(20, 10);
  const starts: number[] = [];
  const begin = performance.now();
  await Promise.all(
    Array.from({ length: 5 }, async () => {
      const release = await limiter.acquire(never);
      starts.push(performance.now());
      release();
    }),
  );
  starts.forEach((start, i) => {
    assert.ok(start - begin >= i * 50, `start ${i} at ${start - begin} ms`);
  });
});

test("caps how many run at once", async () => {
  const limiter = new Limiter(1000, 2);
  let active = 0;
  let most = 0;
  await Promise.all(
    Array.from({ length: 6 }, async () => {
      const release = await limiter.acquire(never);
      active++;
      most = Math.max(most, active);
      await new Promise((resolve) => setTimeout(resolve, 10));
      active--;
      release();
      release(); // releasing twice must not free a second slot
    }),
  );
  assert.equal(most, 2);
});

test("an aborted request leaves the queue", async () => {
  const limiter = new Limiter(1000, 1);
  const release = await limiter.acquire(never);
  const controller = new AbortController();
  const waiting = limiter.acquire(controller.signal);
  const next = limiter.acquire(never);
  controller.abort(new Error("gone"));
  await assert.rejects(waiting, /gone/);
  release();
  (await next)();
});

test("refuses instead of queueing without end", async () => {
  const limiter = new Limiter(1000, 1);
  const controller = new AbortController();
  await limiter.acquire(never);
  const waiting = Array.from({ length: 1000 }, () =>
    limiter.acquire(controller.signal).catch(() => "aborted"),
  );
  await assert.rejects(limiter.acquire(never), QueueFullError);
  controller.abort(new Error("gone"));
  assert.ok((await Promise.all(waiting)).every((r) => r === "aborted"));
});
