import type { CapturedBody, HeaderPairs, LogRecord } from "./log.ts";

type RequestRecord = Extract<LogRecord, { event: "request" }>;
type ResponseRecord = Extract<LogRecord, { event: "response" }>;
type SocketRecord = Extract<LogRecord, { event: "websocket" }>;
type ErrorRecord = Extract<LogRecord, { event: "error" }>;

export class LogFormatError extends Error {}

/** Reads a log. A cut-off last line, left by a crash, is ignored. */
export function parseLog(text: string): LogRecord[] {
  const lines = text.split("\n");
  const records: LogRecord[] = [];
  lines.forEach((line, index) => {
    if (line.trim() === "") return;
    let value: unknown;
    try {
      value = JSON.parse(line);
    } catch {
      if (index === lines.length - 1) return;
      throw new LogFormatError(`Line ${index + 1} of the log is not JSON`);
    }
    if (typeof value !== "object" || value === null || !("event" in value)) {
      throw new LogFormatError(
        `Line ${index + 1} is not a scopetether log record`,
      );
    }
    records.push(value as LogRecord);
  });
  return records;
}

const nameValue = (pairs: HeaderPairs) =>
  pairs.map(([name, value]) => ({ name, value }));

const header = (pairs: HeaderPairs, name: string) =>
  pairs.find(([key]) => key.toLowerCase() === name)?.[1];

function cookies(pairs: HeaderPairs, name: "cookie" | "set-cookie") {
  return pairs
    .filter(([key]) => key.toLowerCase() === name)
    .flatMap(([, value]) =>
      name === "cookie" ? value.split(";") : [value.split(";")[0] ?? ""],
    )
    .map((cookie) => {
      const at = cookie.indexOf("=");
      return {
        name: cookie.slice(0, at).trim(),
        value: cookie.slice(at + 1).trim(),
      };
    });
}

function harRequest(record: RequestRecord) {
  const { headers, body } = record;
  return {
    method: record.method,
    url: record.url,
    httpVersion: "HTTP/1.1",
    cookies: cookies(headers, "cookie"),
    headers: nameValue(headers),
    queryString: queryString(record.url),
    headersSize: -1,
    bodySize: record.bodySize,
    ...(body && {
      postData: {
        mimeType: header(headers, "content-type") ?? "",
        text: body.text,
        ...comment(body),
      },
    }),
  };
}

function queryString(url: string) {
  const at = url.indexOf("?");
  if (at === -1) return [];
  return [...new URLSearchParams(url.slice(at + 1))].map(([name, value]) => ({
    name,
    value,
  }));
}

function comment(body: CapturedBody) {
  const notes = [
    ...(body.encoding === "base64" ? ["base64"] : []),
    ...(body.truncated ? ["truncated by scopetether"] : []),
  ];
  return notes.length > 0 ? { comment: notes.join(", ") } : {};
}

function harResponse(record: ResponseRecord | undefined) {
  const headers = record?.headers ?? [];
  const body = record?.body;
  return {
    status: record?.status ?? 0,
    statusText: record?.statusText ?? "",
    httpVersion: "HTTP/1.1",
    cookies: cookies(headers, "set-cookie"),
    headers: nameValue(headers),
    content: {
      size: record?.bodySize ?? 0,
      mimeType: header(headers, "content-type") ?? "",
      ...(body && {
        text: body.text,
        ...(body.encoding === "base64" && { encoding: "base64" }),
        ...comment(body),
      }),
    },
    redirectURL: header(headers, "location") ?? "",
    headersSize: -1,
    bodySize: record?.bodySize ?? -1,
  };
}

/** HAR 1.2 with every request that was sent. Refused requests stay in the log only. */
export function toHar(records: LogRecord[], version: string) {
  const responses = new Map<string, ResponseRecord>();
  const errors = new Map<string, ErrorRecord>();
  const sockets = new Map<string, SocketRecord>();
  for (const record of records) {
    if (record.event === "response") responses.set(record.id, record);
    if (record.event === "websocket") sockets.set(record.id, record);
    if (record.event === "error" && record.id) errors.set(record.id, record);
  }
  const entries = records
    .filter((record) => record.event === "request")
    .map((record) => {
      const response = responses.get(record.id);
      const error = errors.get(record.id);
      const socket = sockets.get(record.id);
      const time = response?.durationMs ?? 0;
      return {
        startedDateTime: record.ts,
        time,
        request: harRequest(record),
        response: harResponse(response),
        cache: {},
        timings: { send: 0, wait: time, receive: 0 },
        ...(response?.remoteAddress && {
          serverIPAddress: response.remoteAddress,
        }),
        comment: [
          record.kind,
          `identity ${record.identity ?? "none"}`,
          ...(socket
            ? [
                `websocket: ${socket.sent.frames} frames (${socket.sent.bytes} bytes) sent, ${socket.received.frames} (${socket.received.bytes} bytes) received, closed by ${socket.closedBy}`,
              ]
            : []),
          ...(error ? [`error: ${error.detail}`] : []),
        ].join(", "),
      };
    });
  return {
    log: {
      version: "1.2",
      creator: { name: "scopetether", version },
      entries,
    },
  };
}
