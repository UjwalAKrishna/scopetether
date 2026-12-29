import {
  createHash,
  createPrivateKey,
  generateKeyPairSync,
  type KeyObject,
  randomBytes,
  sign,
  X509Certificate,
} from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { isIP } from "node:net";
import { join } from "node:path";
import { createSecureContext, type SecureContext } from "node:tls";
import * as asn1 from "./der.ts";

const DAY = 86_400_000;
const CA_DAYS = 365;
const LEAF_DAYS = 30;
const MAX_CACHED_LEAVES = 1000;
const ECDSA_SHA256 = asn1.sequence(asn1.oid("1.2.840.10045.4.3.2"));

export interface CertificateAuthority {
  certificate: X509Certificate;
  pem: string;
  key: KeyObject;
}

const newKey = () => generateKeyPairSync("ec", { namedCurve: "P-256" });

const commonName = (value: string) =>
  asn1.sequence(
    asn1.set(asn1.sequence(asn1.oid("2.5.4.3"), asn1.utf8String(value))),
  );

function extension(id: string, critical: boolean, value: Buffer): Buffer {
  return asn1.sequence(
    asn1.oid(id),
    ...(critical ? [asn1.boolean(true)] : []),
    asn1.octetString(value),
  );
}

const keyId = (publicKey: KeyObject) =>
  createHash("sha1")
    .update(publicKey.export({ type: "spki", format: "der" }))
    .digest();

const authorityKeyId = (issuer: KeyObject) =>
  extension("2.5.29.35", false, asn1.sequence(asn1.der(0x80, keyId(issuer))));

const subjectKeyId = (subject: KeyObject) =>
  extension("2.5.29.14", false, asn1.octetString(keyId(subject)));

function issue(options: {
  issuer: string;
  subject: string;
  publicKey: KeyObject;
  signingKey: KeyObject;
  days: number;
  extensions: Buffer[];
}): string {
  // An hour of slack for clocks that disagree a little.
  const notBefore = new Date(Date.now() - 3_600_000);
  const notAfter = new Date(Date.now() + options.days * DAY);
  const serial = randomBytes(16);
  serial[0] = (serial[0] ?? 0) | 0x40; // never zero, and always the same length
  const body = asn1.sequence(
    asn1.der(0xa0, asn1.integer(Buffer.from([2]))), // version 3
    asn1.integer(serial),
    ECDSA_SHA256,
    commonName(options.issuer),
    asn1.sequence(asn1.time(notBefore), asn1.time(notAfter)),
    commonName(options.subject),
    options.publicKey.export({ type: "spki", format: "der" }),
    asn1.der(0xa3, asn1.sequence(...options.extensions)),
  );
  const certificate = asn1.sequence(
    body,
    ECDSA_SHA256,
    asn1.bitString(sign("sha256", body, options.signingKey)),
  );
  return new X509Certificate(certificate).toString();
}

export function createAuthority(): { pem: string; keyPem: string } {
  const { privateKey, publicKey } = newKey();
  const name = `scopetether local CA ${randomBytes(4).toString("hex")}`;
  const pem = issue({
    issuer: name,
    subject: name,
    publicKey,
    signingKey: privateKey,
    days: CA_DAYS,
    extensions: [
      // CA, and no intermediate may be issued under it.
      extension(
        "2.5.29.19",
        true,
        asn1.sequence(asn1.boolean(true), asn1.integer(Buffer.from([0]))),
      ),
      // keyCertSign and cRLSign
      extension("2.5.29.15", true, asn1.bitString(Buffer.from([0x06]), 1)),
      subjectKeyId(publicKey),
      authorityKeyId(publicKey),
    ],
  });
  return {
    pem,
    keyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

export function loadAuthority(
  pem: string,
  keyPem: string,
): CertificateAuthority {
  const certificate = new X509Certificate(pem);
  const key = createPrivateKey(keyPem);
  if (!certificate.checkPrivateKey(key)) {
    throw new Error("The CA certificate and its key do not belong together");
  }
  return { certificate, pem, key };
}

export const caPaths = (home: string) => ({
  cert: join(home, "ca.pem"),
  key: join(home, "ca.key"),
});

async function readIfPresent(file: string): Promise<string | undefined> {
  try {
    return await readFile(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
}

/** Loads this machine's CA, creating it on first use. */
export async function ensureAuthority(
  home: string,
  renew = false,
): Promise<CertificateAuthority & { created: boolean }> {
  const paths = caPaths(home);
  if (!renew) {
    const pem = await readIfPresent(paths.cert);
    const keyPem = await readIfPresent(paths.key);
    if (pem !== undefined && keyPem !== undefined) {
      const authority = loadAuthority(pem, keyPem);
      if (Date.parse(authority.certificate.validTo) <= Date.now()) {
        throw new Error(
          'The local CA has expired. Replace it with "scopetether ca --renew".',
        );
      }
      return { ...authority, created: false };
    }
    if (pem !== undefined || keyPem !== undefined) {
      throw new Error(
        `Only one of ca.pem and ca.key is in ${home}. Replace both with "scopetether ca --renew".`,
      );
    }
  }
  await mkdir(home, { recursive: true, mode: 0o700 });
  const { pem, keyPem } = createAuthority();
  // Written aside first, so that a crash never leaves half a file.
  for (const [file, content, mode] of [
    [paths.key, keyPem, 0o600],
    [paths.cert, pem, 0o644],
  ] as const) {
    const draft = `${file}.${process.pid}.tmp`;
    await writeFile(draft, content, { mode });
    await rename(draft, file);
  }
  return { ...loadAuthority(pem, keyPem), created: true };
}

function ipBytes(host: string): Buffer {
  if (isIP(host) === 4) return Buffer.from(host.split(".").map(Number));
  // Hosts come from the URL parser, which writes IPv6 as hex groups only.
  const [head = "", tail] = host.split("::");
  const groups = (part: string) => (part === "" ? [] : part.split(":"));
  const left = groups(head);
  const right = tail === undefined ? [] : groups(tail);
  const zeros = Array<string>(8 - left.length - right.length).fill("0");
  return Buffer.from(
    [...left, ...zeros, ...right]
      .map((group) => group.padStart(4, "0"))
      .join(""),
    "hex",
  );
}

/** Issues certificates for intercepted hosts. The leaf key lives in memory only. */
export class LeafIssuer {
  readonly #authority: CertificateAuthority;
  readonly #keys = newKey();
  readonly #contexts = new Map<string, SecureContext>();

  constructor(authority: CertificateAuthority) {
    this.#authority = authority;
  }

  certificateFor(host: string): string {
    const { certificate, key } = this.#authority;
    const name =
      isIP(host) === 0
        ? asn1.der(0x82, Buffer.from(host))
        : asn1.der(0x87, ipBytes(host));
    return issue({
      issuer: certificate.subject.replace(/^CN=/, ""),
      // A common name is limited to 64 characters; clients use the SAN.
      subject: host.length <= 64 ? host : "scopetether",
      publicKey: this.#keys.publicKey,
      signingKey: key,
      days: LEAF_DAYS,
      extensions: [
        extension("2.5.29.19", true, asn1.sequence()),
        // digitalSignature
        extension("2.5.29.15", true, asn1.bitString(Buffer.from([0x80]), 7)),
        // serverAuth
        extension(
          "2.5.29.37",
          false,
          asn1.sequence(asn1.oid("1.3.6.1.5.5.7.3.1")),
        ),
        extension("2.5.29.17", false, asn1.sequence(name)),
        subjectKeyId(this.#keys.publicKey),
        authorityKeyId(certificate.publicKey),
      ],
    });
  }

  contextFor(host: string): SecureContext {
    let context = this.#contexts.get(host);
    if (!context) {
      if (this.#contexts.size >= MAX_CACHED_LEAVES) this.#contexts.clear();
      context = createSecureContext({
        cert: this.certificateFor(host),
        key: this.#keys.privateKey.export({ type: "pkcs8", format: "pem" }),
      });
      this.#contexts.set(host, context);
    }
    return context;
  }
}
