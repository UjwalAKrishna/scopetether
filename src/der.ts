// The small part of DER (ITU-T X.690) needed to write an X.509 certificate.

export function der(tag: number, ...content: Uint8Array[]): Buffer {
  const body = Buffer.concat(content);
  if (body.length < 0x80) {
    return Buffer.concat([Buffer.from([tag, body.length]), body]);
  }
  const length: number[] = [];
  for (let rest = body.length; rest > 0; rest = Math.floor(rest / 256)) {
    length.unshift(rest % 256);
  }
  return Buffer.concat([
    Buffer.from([tag, 0x80 | length.length, ...length]),
    body,
  ]);
}

export const sequence = (...items: Uint8Array[]) => der(0x30, ...items);
export const set = (...items: Uint8Array[]) => der(0x31, ...items);
export const octetString = (...content: Uint8Array[]) => der(0x04, ...content);
export const utf8String = (value: string) => der(0x0c, Buffer.from(value));
export const boolean = (value: boolean) =>
  der(0x01, Buffer.from([value ? 0xff : 0]));

/** An unsigned integer given as big-endian bytes. */
export function integer(bytes: Uint8Array): Buffer {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  const trimmed = bytes.subarray(start);
  const negative = ((trimmed[0] ?? 0) & 0x80) !== 0;
  return der(0x02, Buffer.from(negative ? [0] : []), trimmed);
}

export function bitString(bytes: Uint8Array, unusedBits = 0): Buffer {
  return der(0x03, Buffer.from([unusedBits]), bytes);
}

export function oid(dotted: string): Buffer {
  const [first = 0, second = 0, ...rest] = dotted.split(".").map(Number);
  const bytes = [first * 40 + second];
  for (const arc of rest) {
    const group = [arc & 0x7f];
    for (let high = arc >>> 7; high > 0; high >>>= 7) {
      group.unshift((high & 0x7f) | 0x80);
    }
    bytes.push(...group);
  }
  return der(0x06, Buffer.from(bytes));
}

/** RFC 5280: UTCTime until 2049, GeneralizedTime after that. */
export function time(date: Date): Buffer {
  const digits = date.toISOString().replace(/[-:T]|\.\d+/g, "");
  return date.getUTCFullYear() < 2050
    ? der(0x17, Buffer.from(digits.slice(2)))
    : der(0x18, Buffer.from(digits));
}
