import { isIP } from "node:net";

export type Scheme = "http" | "https";

export interface Target {
  scheme: Scheme;
  /** Lower case, no brackets, no trailing dot. */
  host: string;
  port: number;
  /** Path as the client sent it, without the query. */
  path: string;
  /** Path and query as the client sent them. This is what goes on the wire. */
  pathAndQuery: string;
}

export class TargetError extends Error {}

export function defaultPort(scheme: Scheme): number {
  return scheme === "https" ? 443 : 80;
}

export function bracketed(host: string): string {
  return isIP(host) === 6 ? `[${host}]` : host;
}

export function authorityOf(
  target: Pick<Target, "scheme" | "host" | "port">,
): string {
  const host = bracketed(target.host);
  return target.port === defaultPort(target.scheme)
    ? host
    : `${host}:${target.port}`;
}

export function urlOf(target: Target): string {
  return `${target.scheme}://${authorityOf(target)}${target.pathAndQuery}`;
}

/** Parses `host[:port]`. Uses the URL parser so that odd IPv4 spellings and IDNs are normalised. */
export function parseAuthority(
  authority: string,
  scheme: Scheme,
): { host: string; port: number } {
  if (authority === "" || /[@/\\?#\s]/.test(authority)) {
    throw new TargetError(`"${authority}" is not a valid host`);
  }
  let url: URL;
  try {
    url = new URL(`${scheme}://${authority}/`);
  } catch {
    throw new TargetError(`"${authority}" is not a valid host`);
  }
  const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (host === "") {
    throw new TargetError(`"${authority}" is not a valid host`);
  }
  const port = url.port === "" ? defaultPort(scheme) : Number(url.port);
  return { host, port };
}

export function splitPath(
  pathAndQuery: string,
): Pick<Target, "path" | "pathAndQuery"> {
  if (!pathAndQuery.startsWith("/")) {
    throw new TargetError("The request path must start with /");
  }
  // Servers disagree on what follows a raw "#", so the path would be ambiguous.
  if (pathAndQuery.includes("#")) {
    throw new TargetError("The request path must not contain a raw #");
  }
  const query = pathAndQuery.indexOf("?");
  return {
    path: query === -1 ? pathAndQuery : pathAndQuery.slice(0, query),
    pathAndQuery,
  };
}

/** Parses an absolute URL without normalising its path. ws:// and wss:// name the handshake request. */
export function parseTarget(url: string): Target {
  const match = /^(https?|wss?):\/\/([^/?#]*)(.*)$/is.exec(url);
  if (!match) {
    throw new TargetError(
      "Expected an absolute http://, https://, ws:// or wss:// URL",
    );
  }
  const scheme: Scheme = /^(https|wss)$/i.test(match[1] ?? "")
    ? "https"
    : "http";
  const rest = match[3] ?? "";
  return {
    scheme,
    ...parseAuthority(match[2] ?? "", scheme),
    ...splitPath(rest.startsWith("/") ? rest : `/${rest}`),
  };
}

const MAX_DECODE_ROUNDS = 5;

function decodeOnce(path: string): string {
  return path.replace(/%([0-9a-f]{2})/gi, (_, hex: string) =>
    String.fromCharCode(Number.parseInt(hex, 16)),
  );
}

function resolveDots(path: string): string {
  const out: string[] = [];
  const segments = path.split("/").slice(1);
  segments.forEach((segment, index) => {
    const last = index === segments.length - 1;
    if (segment === "..") {
      out.pop();
      if (last) out.push("");
    } else if (segment === ".") {
      if (last) out.push("");
    } else {
      out.push(segment);
    }
  });
  return `/${out.join("/")}`;
}

const mergeSlashes = (path: string) => path.replace(/\/{2,}/g, "/");

/**
 * Every reading of a path that a server could plausibly settle on: as sent, percent-decoded
 * (repeatedly), with dot segments resolved, slashes merged and path parameters removed.
 * Returns undefined if the path is still encoded after several rounds of decoding.
 */
export function pathVariants(path: string): string[] | undefined {
  const decoded = [path];
  for (let current = path; ; ) {
    const next = decodeOnce(current);
    if (next === current) break;
    if (decoded.length > MAX_DECODE_ROUNDS) return undefined;
    decoded.push(next);
    current = next;
  }
  const variants = new Set(decoded);
  for (const form of decoded) {
    const slashed = form.replaceAll("\\", "/");
    for (const plain of [slashed, slashed.replace(/;[^/]*/g, "")]) {
      variants.add(mergeSlashes(resolveDots(plain)));
      variants.add(resolveDots(mergeSlashes(plain)));
    }
  }
  return [...variants];
}
