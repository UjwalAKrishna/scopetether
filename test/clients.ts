// Runs real HTTP clients through the built command, over HTTPS, against a local server.
//   npm run build && node test/clients.ts curl wget python3 node
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { LeafIssuer } from "../src/ca.ts";
import { authority } from "./helpers.ts";

const COMMANDS: Record<string, (url: string) => string[]> = {
  curl: (url) => ["curl", "-sS", "--fail", url],
  // Built with GnuTLS, wget has no environment variable for a CA file.
  wget: (url) => [
    "sh",
    "-c",
    `wget -q -O - --ca-certificate="$SCOPETETHER_CA" ${url}`,
  ],
  python3: (url) => [
    "python3",
    "-c",
    `import urllib.request as u; print(u.urlopen("${url}").read().decode())`,
  ],
  node: (url) => [
    "node",
    "-e",
    `fetch("${url}").then(async (r) => { console.log(await r.text()); process.exitCode = r.ok ? 0 : 1; })`,
  ],
};

const names = process.argv.slice(2);
assert.ok(names.length > 0, `name at least one of ${Object.keys(COMMANDS)}`);

const reached: string[] = [];
const context = new LeafIssuer(authority).contextFor("localhost");
const server = createServer(
  { SNICallback: (_, done) => done(null, context) },
  (request, response) => {
    reached.push(request.url ?? "");
    response.end("reached the target");
  },
);
server.listen(0, "127.0.0.1");
await once(server, "listening");
const { port } = server.address() as AddressInfo;

const dir = await mkdtemp(join(tmpdir(), "scopetether-clients-"));
await writeFile(
  join(dir, "scope.json"),
  JSON.stringify({
    engagement: "Client check",
    window: {
      from: new Date(Date.now() - 1000).toISOString(),
      to: new Date(Date.now() + 600_000).toISOString(),
    },
    allow: [{ host: "localhost", ports: [port], paths: ["/open"] }],
    allowInvalidCertificates: ["localhost"],
  }),
);

async function through(command: string[]) {
  const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
  const child = spawn(process.execPath, [cli, "run", "--", ...command], {
    cwd: dir,
    env: { ...process.env, SCOPETETHER_HOME: join(dir, "home") },
    stdio: ["ignore", "pipe", "inherit"],
  });
  let output = "";
  child.stdout.on("data", (chunk) => {
    output += chunk;
  });
  const [code] = await once(child, "close");
  return { code, output };
}

try {
  for (const name of names) {
    const command = COMMANDS[name];
    assert.ok(command, `unknown client ${name}`);
    const allowed = await through(command(`https://localhost:${port}/open`));
    assert.equal(allowed.code, 0, `${name} failed on an allowed URL`);
    assert.match(allowed.output, /reached the target/);
    const refused = await through(command(`https://localhost:${port}/private`));
    assert.notEqual(refused.code, 0, `${name} passed on a refused URL`);
    console.log(`${name}: allowed URL reached, other URL refused`);
  }
  assert.deepEqual(
    reached,
    names.map(() => "/open"),
  );
} finally {
  server.close();
  await rm(dir, { recursive: true, force: true });
}
