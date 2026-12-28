import { isIP } from "node:net";

/** An IP address or CIDR range: 4 or 16 bytes and the number of leading bits that count. */
export interface Range {
  bytes: number[];
  prefix: number;
}

/** IPv4-mapped (::ffff:0:0/96) and NAT64 (64:ff9b::/96) addresses reach an IPv4 address. */
const EMBEDDED_IPV4 = [
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff],
  [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0],
];

/** The bytes of an address. IPv6 forms that carry an IPv4 address give the IPv4 bytes. */
function bytesOf(address: string): number[] | undefined {
  const plain = address.replace(/%.*$/, "");
  const family = isIP(plain);
  if (family === 4) return plain.split(".").map(Number);
  if (family !== 6) return undefined;
  // The URL parser turns every spelling into groups of hexadecimal digits.
  const [head = "", tail] = new URL(`http://[${plain}]/`).hostname
    .slice(1, -1)
    .split("::");
  const groups = (part: string) =>
    part === ""
      ? []
      : part.split(":").map((group) => Number.parseInt(group, 16));
  const before = groups(head);
  const after = groups(tail ?? "");
  const words = [
    ...before,
    ...new Array<number>(8 - before.length - after.length).fill(0),
    ...after,
  ];
  const bytes = words.flatMap((word) => [word >> 8, word & 0xff]);
  const embedded = EMBEDDED_IPV4.some((prefix) =>
    prefix.every((byte, index) => bytes[index] === byte),
  );
  return embedded ? bytes.slice(12) : bytes;
}

const isInside = ({ bytes, prefix }: Range, address: number[]) =>
  bytes.length === address.length &&
  bytes.every((byte, index) => {
    const bits = Math.min(8, Math.max(0, prefix - index * 8));
    const mask = (0xff << (8 - bits)) & 0xff;
    return (byte & mask) === ((address[index] ?? 0) & mask);
  });

/** Reads an address or `<address>/<bits>`. Returns undefined for anything else. */
export function parseRange(value: string): Range | undefined {
  const [address = "", bits, ...rest] = value.split("/");
  const bytes = bytesOf(address);
  if (!bytes || rest.length > 0) return undefined;
  const longest = bytes.length * 8;
  if (bits === undefined) return { bytes, prefix: longest };
  // The bits of an IPv4 address written as IPv6 would be counted from another start.
  if (!/^\d{1,3}$/.test(bits) || (longest === 32 && isIP(address) === 6)) {
    return undefined;
  }
  const prefix = Number(bits);
  return prefix <= longest ? { bytes, prefix } : undefined;
}

/** The first address of a range, which is how a range must be written. */
export function startOf({ bytes, prefix }: Range): string {
  const start = bytes.map((byte, index) => {
    const bits = Math.min(8, Math.max(0, prefix - index * 8));
    return byte & (0xff << (8 - bits)) & 0xff;
  });
  if (start.length === 4) return start.join(".");
  const words = [];
  for (let i = 0; i < 16; i += 2) {
    words.push((((start[i] ?? 0) << 8) | (start[i + 1] ?? 0)).toString(16));
  }
  return new URL(`http://[${words.join(":")}]/`).hostname.slice(1, -1);
}

/** Whether an address lies in a range. Host names never do. */
export function rangeContains(range: string, address: string): boolean {
  const parsed = parseRange(range);
  const bytes = bytesOf(address);
  return parsed !== undefined && bytes !== undefined && isInside(parsed, bytes);
}

const LOOPBACK = ["127.0.0.0/8", "::1"];
const NOT_PUBLIC = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "224.0.0.0/3",
  "2002::/16",
];

export const isLoopback = (address: string) =>
  LOOPBACK.some((range) => rangeContains(range, address));

/** Whether an address is on the public internet, not on this machine or a private network. */
export function isPublic(address: string): boolean {
  const bytes = bytesOf(address);
  if (!bytes) return false;
  return (
    (bytes.length === 4 || rangeContains("2000::/3", address)) &&
    !NOT_PUBLIC.some((range) => rangeContains(range, address))
  );
}
