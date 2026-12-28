# scopetether 1.0 specification

## Problem

Security testing tools and AI pentest agents hold their scope in a prompt, a flag or nowhere. They follow
redirects to hosts nobody authorised, carry credentials along, and keep scanning after the session has expired.
scopetether is a local forward proxy that enforces the scope and holds the session, whatever tool sits behind it.

Authorised testing only. The scope file must name the engagement and a time window.

## First version

1. HTTP and HTTPS forward proxy on `127.0.0.1` only.
2. Scope file (JSON): host name, address or CIDR range, scheme, port, method, path, time window with optional
   daily hours in an explicit time zone. Deny by default. `deny` rules win.
   A path must be in scope as sent and in its decoded and dot-resolved forms. Unknown keys are errors.
   A name is resolved once per request, and only a checked address is connected to: one listed under `allow` if
   the file lists any, otherwise a public one. A name out of scope is refused even if its address is in scope.
3. Every request is checked, so a followed redirect is checked again. An off-scope request is answered by the
   gateway and never sent, so neither tool-supplied nor injected credentials leave the scope.
4. Named identities: headers and cookies injected per request, only for the identity's own hosts. A logged-out
   pattern (status, `Location`, body text) triggers a refresh request and one replay. Traffic for the identity
   waits during a refresh and is refused, not sent anonymously, when the refresh fails.
5. Rate cap: requests per second and concurrency, including refreshes and replays.
6. Kill switch: `scopetether kill` stops every gateway of this user and aborts requests in flight, until
   `scopetether resume`.
7. Append-only JSONL log, written before a request is sent and after it ends; secrets redacted. HAR 1.2 export.
8. `scopetether run -- <cmd>` starts a gateway and sets proxy variables and CA path for the command.
9. WebSocket: the upgrade request passes every check of points 2 to 5, and holds a concurrency slot until the
   socket closes. The kill switch and the end of the time window close it. The log has the handshake, then frame
   counts and payload bytes per direction, never contents.
10. A local CA generated per machine. It is never installed in a trust store.

## Command line

| Command | Purpose |
| :-- | :-- |
| `init <host\|url\|cidr> --engagement <text>` | Write a starter `scope.json` valid for 24 hours |
| `check [METHOD] <url>` | Say whether a request is in scope; reads lines from stdin with `-`; `--json` |
| `start` | Run the gateway in the foreground |
| `run -- <cmd>` | Run one command behind a gateway |
| `kill`, `resume` | Kill switch |
| `export <log>` | HAR from a log (`-` for stdin) to stdout or `--out` |
| `ca` | Create or show the CA; `--renew`; `--json` |

Exit codes: 0 success, 1 `check` found a request out of scope, 2 usage, configuration or runtime error.
`run` exits with the command's own code.

## Dependencies

No runtime dependencies. Node can sign but not issue X.509 certificates, so a small DER encoder is part of the
source. Development: TypeScript, Biome, `@types/node`.

## Test plan

- Unit: scope matching, address ranges, daily hours, path normalisation, configuration errors, certificates, rate cap, HAR.
- Integration, over real sockets with local servers: refusals, redirects, HTTPS interception, identities,
  refresh and replay, pause, kill switch, log contents. A resolver stub covers names that lead out of scope and
  answers that change between requests.
- WebSocket: refusals, identity on the handshake, tunnels for `ws` and `wss`, rate cap, kill switch, log record.
- Command line: every command, exit codes, `run` with a real child process.
- Windows: Ctrl-C, Ctrl-Break and closing the window, sent to a gateway in a console of its own.
- CI on Linux, macOS and Windows, plus curl, wget, Python and Node clients through `run` on Linux.

## Left out

Scanning, fuzzing, request editing, anti-detection, CAPTCHA handling, checking WebSocket messages, HTTP/2 and HTTP/3, chaining to
another proxy, listening on a non-loopback address, transparent interception, installing the CA.
