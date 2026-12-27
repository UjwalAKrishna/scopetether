// Runs the built CLI and curl against examples/target.mjs and writes website/demo-data.json.
// All terminal output in the demo comes from these runs.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { copyFile, mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runCommand, writeDemoData } from './capture-helpers.mjs';

const fromRepo = (file) => fileURLToPath(new URL(`../../${file}`, import.meta.url));
const SITE = 'http://localhost:18110';

const dir = await mkdtemp(path.join(os.tmpdir(), 'scopetether-demo-'));
await copyFile(fromRepo('examples/scope.json'), path.join(dir, 'scope.json'));
const target = spawn(process.execPath, [fromRepo('examples/target.mjs')], { stdio: ['ignore', 'pipe', 'inherit'] });

/** Runs `npx scopetether <args>` and returns the two demo steps for it. */
async function scopetether(line, args, expectedCode) {
  const result = await runCommand(process.execPath, [fromRepo('dist/cli.js'), ...args], {
    cwd: dir,
    env: { SCOPETETHER_HOME: path.join(dir, 'home'), ALICE_PASSWORD: 'demo-only' },
  });
  if (result.code !== expectedCode) {
    throw new Error(`Expected exit code ${expectedCode} from "${line}", got ${result.code}\n${result.output}`);
  }
  return [
    { type: 'command', text: `npx scopetether ${line}` },
    { type: 'output', text: result.output.replaceAll('\r', '') },
  ];
}

const command = (text) => ({ type: 'command', text });
const pause = (ms) => ({ type: 'pause', ms });

try {
  await once(target.stdout, 'data');
  const account = `${SITE}/account`;
  const allowed = await scopetether(`check ${account}/orders`, ['check', `${account}/orders`], 0);
  const method = await scopetether(`check DELETE ${account}/orders`, ['check', 'DELETE', `${account}/orders`], 1);
  const hidden = await scopetether(`check ${account}/%2e%2e/admin`, ['check', `${account}/%2e%2e/admin`], 1);
  const session = await scopetether(
    `run --identity alice -- curl -s "${account}/order-[1-6]"`,
    ['run', '--identity', 'alice', '--', 'curl', '-s', `${account}/order-[1-6]`],
    0,
  );
  const redirect = await scopetether(
    `run -- curl -sL ${SITE}/partner`,
    ['run', '--', 'curl', '-sL', `${SITE}/partner`],
    0,
  );
  const kill = await scopetether('kill', ['kill'], 0);
  const blocked = await scopetether(
    `run -- curl -s ${account}/orders`,
    ['run', '--', 'curl', '-s', `${account}/orders`],
    2,
  );
  const resume = await scopetether('resume', ['resume'], 0);

  await writeDemoData(fromRepo('website/demo-data.json'), {
    product: 'scopetether',
    tagline: 'Keep any security testing tool inside the authorised scope.',
    install: 'npm install -g scopetether',
    url: 'https://scopetether.pages.dev',
    accent: '#5aa9ff',
    og: { command: redirect[0].text, text: redirect[1].text },
    scenes: [
      {
        title: 'Check the scope',
        caption: 'Everything not in the scope file is refused, including paths in disguise.',
        hold: 4800,
        steps: [...allowed, pause(700), ...method, pause(700), ...hidden],
      },
      {
        title: 'Hold the session',
        caption: 'This site logs you out after four pages. The gateway logs in again and replays the request.',
        hold: 5500,
        steps: [command('export ALICE_PASSWORD=demo-only'), ...session],
      },
      {
        title: 'Stop a redirect',
        caption: 'curl follows a redirect to another host. The gateway answers it, and nothing is sent there.',
        hold: 4800,
        steps: redirect,
      },
      {
        title: 'Kill switch',
        caption: 'One command stops all traffic, and it stays stopped until you resume.',
        hold: 4000,
        steps: [...kill, pause(600), ...blocked, pause(600), ...resume],
      },
    ],
  });
} finally {
  target.kill();
  await once(target, 'exit');
  await rm(dir, { recursive: true, force: true, maxRetries: 5 });
}
