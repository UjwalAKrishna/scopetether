import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseLog } from "../src/har.ts";
import { ask, site } from "./helpers.ts";

const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const dir = await mkdtemp(join(tmpdir(), "scopetether-cli-"));
after(() => rm(dir, { recursive: true, force: true, maxRetries: 5 }));

function launch(args: string[]): ChildProcess {
  return spawnHere(process.execPath, [CLI, ...args]);
}

function spawnHere(command: string, args: string[]): ChildProcess {
  return spawn(command, args, {
    cwd: dir,
    env: {
      ...process.env,
      SCOPETETHER_HOME: join(dir, "home"),
      NO_COLOR: "1",
      // The gateway must ignore these for itself and replace them for its child.
      NO_PROXY: "localhost,127.0.0.1",
      HTTP_PROXY: "http://127.0.0.1:1",
      NODE_USE_ENV_PROXY: "1",
    },
  });
}

async function cli(args: string[], input = "") {
  const child = launch(args);
  let stdout = "";
  let stderr = "";
  child.stdout?.on("data", (chunk) => {
    stdout += chunk;
  });
  child.stderr?.on("data", (chunk) => {
    stderr += chunk;
  });
  child.stdin?.end(input);
  const [code] = await once(child, "close");
  return { code, stdout, stderr };
}

test("prints help and the version", async () => {
  assert.match((await cli([])).stdout, /^Usage: scopetether/);
  assert.match((await cli(["run", "--help"])).stdout, /^Usage: scopetether/);
  assert.match((await cli(["--version"])).stdout, /^\d+\.\d+\.\d+\n$/);
});

test("explains usage errors with exit code 2", async () => {
  const cases: [string[], RegExp][] = [
    [["scan"], /Unknown command "scan"/],
    [["start", "--nope"], /--nope/],
    [["check", "--port", "1", "http://a.test"], /--port does not apply/],
    [["init", "a.test"], /--engagement/],
    [["run", "--scope", "none.json", "--", "x"], /No scope file/],
    [["export", "missing.jsonl"], /ENOENT/],
  ];
  for (const [args, expected] of cases) {
    const result = await cli(args);
    assert.equal(result.code, 2, args.join(" "));
    assert.match(result.stderr, expected);
  }
});

test("init writes a scope file that check accepts, once", async () => {
  const args = ["init", "https://app.example.com:8443/x", "--scope", "i.json"];
  const first = await cli([...args, "--engagement", "TEST-1"]);
  assert.equal(first.code, 0, first.stderr);
  const scope = JSON.parse(await readFile(join(dir, "i.json"), "utf8"));
  assert.deepEqual(scope.allow[0], {
    host: "app.example.com",
    schemes: ["https"],
    ports: [8443],
    methods: ["GET", "HEAD", "OPTIONS"],
    paths: ["/**"],
  });
  const second = await cli([...args, "--engagement", "TEST-1"]);
  assert.equal(second.code, 2);
  assert.match(second.stderr, /already exists/);

  const good = "https://app.example.com:8443/";
  const check = (...rest: string[]) =>
    cli(["check", "--scope", "i.json", ...rest]);
  assert.equal((await check(good)).code, 0);
  assert.equal((await check("POST", good)).code, 1);
  const piped = await cli(
    ["check", "--scope", "i.json", "--json", "-"],
    `${good}\ndelete ${good}\n\n`,
  );
  assert.equal(piped.code, 1);
  assert.deepEqual(
    JSON.parse(piped.stdout).map((r: { allowed: boolean; reason?: string }) => [
      r.allowed,
      r.reason,
    ]),
    [
      [true, undefined],
      [false, "method-not-in-scope"],
    ],
  );
});

test("init accepts a range, and start names the daily hours", async () => {
  const made = await cli([
    ...["init", "10.0.8.0/22", "--scope", "range.json"],
    ...["--engagement", "TEST-1"],
  ]);
  assert.equal(made.code, 0, made.stderr);
  const check = (url: string) => cli(["check", "--scope", "range.json", url]);
  assert.equal((await check("http://10.0.9.1/")).code, 0);
  assert.equal((await check("http://10.0.12.1/")).code, 1);

  const file = join(dir, "range.json");
  const scope = JSON.parse(await readFile(file, "utf8"));
  const daily = { from: "00:00", to: "24:00", timeZone: "UTC" };
  scope.window.daily = daily;
  await writeFile(file, JSON.stringify(scope));
  const args = ["run", "--scope", "range.json", "--", process.execPath, "-v"];
  const ran = await cli(args);
  assert.equal(ran.code, 0, ran.stderr);
  assert.match(ran.stderr, /refused outside 00:00-24:00 UTC\.\n/);
});

async function writeScope(port: number) {
  await writeFile(
    join(dir, "scope.json"),
    JSON.stringify({
      engagement: "TEST-1",
      window: {
        from: new Date(Date.now() - 1000).toISOString(),
        to: new Date(Date.now() + 3_600_000).toISOString(),
      },
      allow: [{ host: "localhost", ports: [port] }],
    }),
  );
}

// localhost is in scope and 127.0.0.1 is not, although both are this machine.
test("run puts a real client behind the gateway and passes on its exit code", async (t) => {
  const app = await site(t, (_, response) => {
    response.end("ok");
  });
  await writeScope(app.port);
  const script = `
    const get = async (host) => {
      const http = require("node:http");
      const proxy = new URL(process.env.HTTP_PROXY);
      const url = "http://" + host + ":${app.port}/";
      return new Promise((done) => http.get({ host: proxy.hostname, port: proxy.port, path: url, agent: false,
        headers: { Host: host + ":${app.port}" } }, (r) => { r.resume(); done(r.statusCode); }));
    };
    (async () => {
      console.log(await get("localhost"), await get("127.0.0.1"), JSON.stringify(process.env.NO_PROXY));
      process.exitCode = 7;
    })();`;
  const result = await cli([
    "run",
    "--log",
    "run.jsonl",
    "--",
    process.execPath,
    "-e",
    script,
  ]);
  assert.equal(result.code, 7, result.stderr);
  assert.equal(result.stdout, '200 403 ""\n');
  assert.match(result.stderr, /1 sent, 1 refused, log in run\.jsonl/);
  assert.equal(app.seen.length, 1);

  const har = await cli(["export", "run.jsonl"]);
  assert.equal(JSON.parse(har.stdout).log.entries.length, 1);
});

test("run reports a command that does not exist", async () => {
  await writeScope(1);
  const result = await cli(["run", "--", "no-such-command-here"]);
  assert.equal(result.code, 2);
  assert.match(result.stderr, /Could not start "no-such-command-here"/);
});

test("kill stops a running gateway, and none starts until resume", async (t) => {
  await writeScope(1);
  const child = launch(["start", "--port", "0", "--log", "start.jsonl"]);
  t.after(() => child.kill());
  let stderr = "";
  child.stderr?.on("data", (chunk) => {
    stderr += chunk;
  });
  const printed = async (pattern: RegExp) => {
    const deadline = Date.now() + 15_000;
    while (!pattern.test(stderr)) {
      assert.ok(Date.now() < deadline, `no ${pattern} in: ${stderr}`);
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
  };
  await printed(/proxy {4}http:\/\/127\.0\.0\.1:\d+\n/);
  assert.equal((await cli(["kill"])).code, 0);
  await printed(/switch on/);
  const refused = await cli(["start"]);
  assert.equal(refused.code, 2);
  assert.match(refused.stderr, /kill switch is on/i);
  assert.equal((await cli(["resume"])).code, 0);
  await printed(/switch off/);
  const events = parseLog(await readFile(join(dir, "start.jsonl"), "utf8"));
  assert.deepEqual(
    events.map((record) => record.event),
    ["start", "kill-switch", "kill-switch"],
  );
  // Windows cannot deliver Ctrl-C to a single process.
  if (process.platform !== "win32") {
    child.kill("SIGINT");
    assert.deepEqual(await once(child, "exit"), [0, null]);
    assert.match(stderr, /0 sent, 0 refused/);
  }
});

for (const [index, event] of ["ctrl-c", "break", "close"].entries()) {
  test(`stops cleanly on Windows: ${event}`, {
    skip: process.platform !== "win32" && "only for Windows consoles",
  }, async (t) => {
    let arrived = () => {};
    const waiting = new Promise<void>((resolve) => {
      arrived = resolve;
    });
    const app = await site(t, () => arrived());
    await writeScope(app.port);
    const port = 18120 + index;
    const file = `${event}.jsonl`;
    const child = spawnHere("powershell", [
      ...["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"],
      fileURLToPath(new URL("console-event.ps1", import.meta.url)),
      ...["-Program", process.execPath, "-Event", event],
      ...["-Arguments", `"${CLI}" start --port ${port} --log ${file}`],
    ]);
    const exited = once(child, "exit");
    const events = async () =>
      parseLog(await readFile(join(dir, file), "utf8").catch(() => "")).map(
        (record) => record.event,
      );
    const deadline = Date.now() + 20_000;
    while ((await events()).length === 0) {
      assert.ok(Date.now() < deadline, "the gateway did not start");
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    // One request is still waiting for the target when the gateway stops.
    const slow = ask({ port }, `http://localhost:${app.port}/`).catch(() => {});
    await waiting;
    child.stdin?.write("\n");
    assert.deepEqual(await exited, [0, null]);
    await slow;
    assert.equal((await events()).at(-1), "stop");
  });
}

test("ca reports the same CA every time", async () => {
  const first = JSON.parse((await cli(["ca", "--json"])).stdout);
  const second = JSON.parse((await cli(["ca", "--json"])).stdout);
  assert.equal(second.sha256, first.sha256);
  assert.equal(second.created, false);
  const renewed = JSON.parse((await cli(["ca", "--renew", "--json"])).stdout);
  assert.notEqual(renewed.sha256, first.sha256);
});
