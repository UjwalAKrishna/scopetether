/** Opcodes that RFC 6455 defines: continuation, text, binary, close, ping, pong. */
const OPCODES = [0, 1, 2, 8, 9, 10];
const CLOSE = 8;

/**
 * Counts the frames of one direction of a WebSocket as the bytes go by. It keeps no contents.
 * From the client only valid frames are accepted, so that a socket cannot be used to send
 * something else, such as an HTTP request that was never checked against the scope.
 */
export class FrameCounter {
  frames = 0;
  /** Payload bytes, without frame headers. */
  bytes = 0;
  /** Set once this side has sent a close frame. */
  closing = false;
  readonly #fromClient: boolean;
  #header: number[] = [];
  #payloadLeft = 0;

  constructor(fromClient: boolean) {
    this.#fromClient = fromClient;
  }

  /** Returns what is wrong with the data, if anything. */
  push(chunk: Buffer): string | undefined {
    let at = 0;
    while (at < chunk.length) {
      if (this.#payloadLeft > 0) {
        const taken = Math.min(this.#payloadLeft, chunk.length - at);
        this.#payloadLeft -= taken;
        this.bytes += taken;
        at += taken;
        continue;
      }
      this.#header.push(chunk[at] ?? 0);
      at++;
      const [first = 0, second] = this.#header;
      if (this.#fromClient && !OPCODES.includes(first & 0x0f)) {
        return "the client sent something other than WebSocket frames";
      }
      if (second === undefined) continue;
      const masked = (second & 0x80) !== 0;
      if (this.#fromClient && !masked) {
        return "the client sent a frame without a mask";
      }
      const short = second & 0x7f;
      const extended = short === 126 ? 2 : short === 127 ? 8 : 0;
      if (this.#header.length < 2 + extended + (masked ? 4 : 0)) continue;
      this.#payloadLeft =
        extended === 0
          ? short
          : this.#header
              .slice(2, 2 + extended)
              .reduce((length, byte) => length * 256 + byte, 0);
      this.#header = [];
      this.frames++;
      if ((first & 0x0f) === CLOSE) this.closing = true;
    }
    return undefined;
  }
}
