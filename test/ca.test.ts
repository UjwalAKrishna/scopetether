import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { mkdtemp, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import {
  caPaths,
  createAuthority,
  ensureAuthority,
  LeafIssuer,
  loadAuthority,
} from "../src/ca.ts";

const home = await mkdtemp(join(tmpdir(), "scopetether-ca-"));
after(() => rm(home, { recursive: true, force: true }));

test("issues certificates that chain to the CA", () => {
  const { pem, keyPem } = createAuthority();
  const authority = loadAuthority(pem, keyPem);
  const ca = authority.certificate;
  assert.ok(ca.ca);
  assert.ok(ca.verify(ca.publicKey));

  const issuer = new LeafIssuer(authority);
  const leaf = new X509Certificate(issuer.certificateFor("app.example.com"));
  assert.ok(!leaf.ca);
  assert.ok(leaf.checkIssued(ca));
  assert.ok(leaf.verify(ca.publicKey));
  assert.equal(leaf.checkHost("app.example.com"), "app.example.com");
  assert.equal(leaf.checkHost("other.example.com"), undefined);
  assert.ok(Date.parse(leaf.validFrom) < Date.now());
  assert.ok(Date.parse(leaf.validTo) > Date.now());
});

test("covers IP addresses and long names", () => {
  const { pem, keyPem } = createAuthority();
  const issuer = new LeafIssuer(loadAuthority(pem, keyPem));
  for (const ip of ["127.0.0.1", "::1", "2001:db8::a:0:1", "::ffff:7f00:1"]) {
    const leaf = new X509Certificate(issuer.certificateFor(ip));
    assert.equal(leaf.checkIP(ip), ip, `${ip}: ${leaf.subjectAltName}`);
  }
  const long = `${"a".repeat(60)}.${"b".repeat(60)}.example.com`;
  const leaf = new X509Certificate(issuer.certificateFor(long));
  assert.equal(leaf.checkHost(long), long);
});

test("creates one CA per machine and keeps it", async () => {
  const first = await ensureAuthority(home);
  assert.ok(first.created);
  assert.deepEqual((await readdir(home)).sort(), ["ca.key", "ca.pem"]);
  if (process.platform !== "win32") {
    assert.equal((await stat(caPaths(home).key)).mode & 0o777, 0o600);
  }
  const second = await ensureAuthority(home);
  assert.ok(!second.created);
  assert.equal(
    second.certificate.fingerprint256,
    first.certificate.fingerprint256,
  );
  const renewed = await ensureAuthority(home, true);
  assert.notEqual(
    renewed.certificate.fingerprint256,
    first.certificate.fingerprint256,
  );
});

test("does not silently replace half a CA or a mismatched one", async () => {
  await writeFile(caPaths(home).key, createAuthority().keyPem);
  await assert.rejects(ensureAuthority(home), /do not belong together/);
  await rm(caPaths(home).key);
  await assert.rejects(ensureAuthority(home), /Only one of/);
});
