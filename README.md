<img src="assets/logo.svg" alt="" width="260">

# scopetether

A local proxy that keeps any security testing tool inside the authorised scope, holds its session, and logs every request.

[![CI](https://img.shields.io/github/actions/workflow/status/UjwalAKrishna/scopetether/ci.yml?branch=main&label=CI)](https://github.com/UjwalAKrishna/scopetether/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/scopetether)](https://www.npmjs.com/package/scopetether)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

```sh
npm install -g scopetether
```

[![scopetether refusing out-of-scope requests, renewing a session and stopping a redirect](assets/demo.gif)](assets/demo.mp4)

> **Authorised use only.** Test only systems you own or have written permission to test. scopetether enforces the scope you write down; it cannot tell whether that scope was granted. You are responsible for having permission and for following the law and the rules of the engagement.

> **It is a proxy, not a sandbox.** A tool that opens its own network connections, ignores the proxy settings, or uses UDP, raw sockets or its own DNS lookups goes around scopetether completely. If you need a guarantee, also block direct outbound traffic from the machine or container the tool runs in.

## Quick start

Needs Node.js 22 or later.

```sh
npx scopetether init app.example.com --engagement "ACME web test, ref 2026-014"
npx scopetether run -- curl https://app.example.com/
npx scopetether run -- curl https://www.example.org/   # refused, never sent
```

`init` writes a `scope.json` that allows `GET`, `HEAD` and `OPTIONS` on that one host for 24 hours. Edit it to match what you are authorised to test. On Windows, see [the note on curl](#https-and-the-local-ca).

To try everything on a target on your own machine, clone this repository, then:

```sh
npm ci && npm run build
node examples/target.mjs          # in a second terminal
export ALICE_PASSWORD=demo-only
node dist/cli.js run --scope examples/scope.json --identity alice -- curl -s "http://localhost:18110/account/order-[1-6]"
```

The example site ends a session after four pages. The gateway notices, logs in again and replays the request, so all six pages arrive.

## Usage

| Command | What it does |
| :-- | :-- |
| `init <host\|url\|cidr> --engagement <text>` | Write a starter scope file, valid for 24 hours |
| `check [METHOD] <url>` | Say whether a request is in scope. `-` reads one request per line from stdin |
| `start` | Run the gateway on `127.0.0.1:18100` until Ctrl-C |
| `run -- <cmd> [args]` | Start a gateway on a free port, run one command behind it, exit with its code |
| `kill` | Stop all traffic now, in every gateway of this user |
| `resume` | Turn the kill switch off |
| `export <log>` | Print a HAR 1.2 file made from a log. `-` reads stdin |
| `ca` | Create or show the local CA |

| Flag | Applies to | Meaning |
| :-- | :-- | :-- |
| `--scope <file>` | `init`, `check`, `start`, `run` | Scope file (default `scope.json`) |
| `--identity <name>` | `start`, `run` | Identity for requests that do not name one |
| `--port <n>` | `start`, `run` | Port on `127.0.0.1` |
| `--log <file>` | `start`, `run` | Log file, appended to (default `scopetether.jsonl`) |
| `--log-bodies` | `start`, `run` | Also log the first 64 KiB of each body |
| `--out <file>` | `export` | Write to a file instead of stdout |
| `--renew` | `ca` | Replace the CA |
| `--json` | `check`, `ca` | Print JSON |

Exit codes: `0` success, `1` `check` found a request out of scope, `2` usage, configuration or runtime error. `run` exits with the code of the command.

```sh
cat urls.txt | scopetether check --json -
scopetether export scopetether.jsonl > session.har
```

## Scope file

```json
{
  "engagement": "ACME web test, ref 2026-014",
  "window": { "from": "2026-12-28T09:00:00Z", "to": "2027-01-10T18:00:00Z" },
  "allow": [
    {
      "host": "app.example.com",
      "schemes": ["https"],
      "methods": ["GET", "POST"],
      "paths": ["/api/**", "/login"]
    },
    { "host": "*.staging.example.com", "ports": [443, 8443] }
  ],
  "deny": [{ "host": "app.example.com", "paths": ["/api/payments/**"] }],
  "rate": { "requestsPerSecond": 5, "maxConcurrent": 4 }
}
```

- Everything not listed under `allow` is refused. `deny` wins over `allow`.
- `engagement`, `window` and at least one `allow` rule are required. Dates need `Z` or an offset. A rule can have its own, narrower `window`.
- A `window` can have hours that come back every day: `"daily": { "from": "22:00", "to": "06:00", "timeZone": "Europe/Berlin" }`. They are read on the clock of that time zone, so they follow daylight saving. `timeZone` is required; `to` is not included, may be `24:00`, and may be earlier than `from` to run past midnight.
- `host` is an exact name, `*.name` for subdomains (not the name itself), an IP address, or a CIDR range such as `10.0.8.0/22`. In `allow`, a range is at most a /8 (IPv4) or a /32 (IPv6).
- Left out, `methods` means `GET`, `HEAD` and `OPTIONS`; `ports` means 443 for https and 80 for http; `paths` means every path. In a `deny` rule, anything left out matches everything.
- In paths, `*` matches within one segment and `**` across segments. `/api/**` also matches `/api`. Queries are not matched.
- A path must be in scope as sent and also after decoding, resolving `..` and merging slashes. `/api/..%2fadmin` is refused if `/admin` is out of scope. Allowed requests go out exactly as the tool wrote them.
- `rate` defaults to 10 requests per second and 10 at once. Requests are spaced evenly and wait their turn. The cap is per gateway.
- `allowInvalidCertificates` lists hosts whose TLS certificate is not verified, for example a staging server with a self-signed one.
- Unknown keys are errors, so a typo cannot widen the scope. The file is read once, at start-up.

### Names and addresses

A request to an IP address needs an address or range under `allow`. A request to a name needs the name under `allow`, even if it resolves into an allowed range. Then the gateway resolves the name once, checks the result, and connects to a checked address without asking again, so changing the DNS answer in between has no effect. Where a name may lead depends on what the file lists:

| The scope file has | A name in scope may lead to |
| :-- | :-- |
| names only | public addresses |
| at least one address or range under `allow` | those addresses only, whatever ports and paths their rules have |
| an address or range under `deny` | not there, for the requests that rule matches |

`localhost` may always lead to the loopback address. Otherwise the request is refused with `address-not-in-scope`, so a site on a private network needs its range next to its name:

```json
"allow": [{ "host": "intranet.example.com" }, { "host": "10.0.8.0/22", "ports": [443] }]
```

If an engagement covers both an internal range and public sites whose addresses change, use two scope files. `scopetether check` does not look names up, so it cannot report this.

### Redirects

The gateway does not follow redirects; the tool does, and its next request is checked like any other. If the new address is out of scope, the gateway answers `403` and nothing is sent, so cookies and tokens do not leave the scope either. The log marks each redirect as in or out of scope.

A tool can still send its own credentials from one in-scope host to another. Credentials managed as an identity cannot do that.

### Identities

An identity holds credentials, so the tool does not have to. Values come from environment variables with `${NAME}`.

```json
"identities": {
  "alice": {
    "hosts": ["app.example.com"],
    "headers": { "Authorization": "Bearer {{token}}" },
    "loggedOut": { "status": [401], "location": "/login", "body": "Please sign in" },
    "refresh": {
      "url": "https://app.example.com/login",
      "json": { "user": "alice", "password": "${ALICE_PASSWORD}" },
      "capture": { "token": "json:data.token" }
    }
  }
}
```

- Pick one with `--identity alice`, or per request with the header `X-Scopetether-Identity: alice`. The value `anonymous` sends a request without credentials. The header is never forwarded.
- `headers` and `cookies` are added on the identity's own `hosts` only, and replace what the tool sent under the same name. In-scope hosts outside that list get the request without them.
- `loggedOut` matches any of: a status, text contained in the `Location` of a redirect, text contained in the first 64 KiB of the body.
- `refresh` is one request (`method` defaults to `POST`; body as `json`, `form` or `body`). It must be in scope itself. Cookies it sets are kept. `capture` takes values from the response with `json:<path>` or `header:<name>` for use as `{{name}}`. If the identity needs a captured value, or has no other credentials, the gateway logs in before the first request.
- When a response looks logged out, traffic for that identity waits while the gateway refreshes and replays the request once. If that fails the request gets a `503`. After three failures in a row the identity stays paused until the gateway restarts, to avoid locking the account. Without a `refresh` it is paused at once. Nothing is sent anonymously instead.
- Choose a pattern that only a dead session produces. If a page always answers 401, each request to it causes a refresh.

### WebSocket

A WebSocket starts with a `GET` request, and that request is held to the scope like any other: host, port, path, method, time window and address. Out of scope it is refused and nothing is sent. In scope, the identity's headers and cookies are added, and a logged-out answer is renewed and replayed. For `ws://` the scheme in the scope file is `http`, for `wss://` it is `https`.

- An open socket takes one of the `maxConcurrent` places until it closes. With `maxConcurrent: 1`, everything else waits, a session refresh included.
- `scopetether kill` closes open sockets, and so does the end of the time window.
- The log has the handshake as a `request` and a `response`, and a `websocket` record at the end: who closed it, and frames and payload bytes in each direction. Frame contents are not logged, not even with `--log-bodies`.
- Messages are passed on unread, so what a tool says over an open socket is not checked against the scope. If one endpoint can do things that are out of scope, leave its path out.
- Only WebSocket frames may follow the handshake. A client that sends anything else is cut off.

### Refusals

A refused request gets a short plain-text answer and the header `X-Scopetether-Refused` with the reason, such as `host-not-in-scope`, `address-not-in-scope`, `excluded`, `outside-window`, `kill-switch` or `identity-paused`. For HTTPS, a host that is out of scope is refused at `CONNECT`; paths and methods are checked inside the tunnel.

## Kill switch

`scopetether kill` works from any terminal. Requests in flight are cut off within about 200 ms, new ones are refused, and no gateway starts until `scopetether resume`. It stops traffic, not the tool.

To end the gateway itself, press Ctrl-C. On Windows, Ctrl-Break and closing the window work too. Requests in flight are cut off and the log ends with a `stop` record.

## HTTPS and the local CA

To check paths and methods inside HTTPS, scopetether decrypts it with a CA created on first use in `~/.scopetether` (or `SCOPETETHER_HOME`). The CA is valid for one year and is **not** added to any trust store. Keep `ca.key` private: whoever has it can impersonate sites to anything that trusts this CA. For the same reason, prefer trusting it per command, as `run` does, over installing it system-wide.

`run` sets `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (and lower-case forms), an empty `NO_PROXY`, `NODE_USE_ENV_PROXY`, and the CA path in `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`, `AWS_CA_BUNDLE` and `SCOPETETHER_CA`.

Not every client reads these:

| Client | What to do |
| :-- | :-- |
| curl on Linux, Python `urllib`, Node `fetch` | Nothing; checked in CI |
| wget on Ubuntu | Add `--ca-certificate="$SCOPETETHER_CA"`; checked in CI |
| curl on Windows (Schannel) | Add `--ssl-no-revoke --cacert "$SCOPETETHER_CA"`; tried by hand |
| Other tools | Use their proxy and CA options with `$SCOPETETHER_PROXY` and `$SCOPETETHER_CA` |

nuclei, sqlmap and ffuf have proxy options of their own, but have not been tested with scopetether.

If a client does not trust the CA, the gateway prints that a tunnel closed without a request.

## Log

The log is JSONL and only ever appended to. A `request` record is written before anything is sent; if it cannot be written, the request is not sent. A `response`, `error` or `refused` record follows.

Values of `Authorization`, `Cookie`, `Set-Cookie`, common API key headers, identity headers, and any known identity secret of four or more characters are replaced with `[redacted]`. Other secrets in URLs or bodies are not recognised, so treat logs and HAR files as confidential. Bodies are logged only with `--log-bodies`, and refresh bodies never. The file is not signed, so it is a record, not proof against tampering.

HAR files contain the requests that were sent. Refusals are in the JSONL log only.

## Limits

- Only traffic sent to the proxy is covered; see the notice at the top.
- HTTP/1.1 only. HTTP/2-only clients, HTTP/3 and gRPC do not work.
- With names only in the scope file, a name is trusted at any public address; the log records which one. List the addresses to pin them.
- The `Host` header must match the URL, so virtual-host discovery is refused.
- Requests are parsed and written again, so header order and malformed requests are not preserved. Tests for request smuggling do not work through it.
- Request bodies are limited to 10 MiB. A target that is silent for 60 seconds gets a `504`.
- The gateway listens on `127.0.0.1` without a password. Any process on the machine can use it while it runs, including its identities.
- It does not scan, fuzz, edit requests, hide its traffic or solve CAPTCHAs.

## Development

TypeScript on Node.js, no runtime dependencies. X.509 certificates are written by a small encoder in `src/der.ts` and `src/ca.ts`. See [CONTRIBUTING.md](CONTRIBUTING.md). The behaviour is specified in [SPEC.md](SPEC.md).

The website in `website/` is static: `npx wrangler pages deploy website --project-name scopetether`. When you change a file there, raise its `?v=` number.

Security reports: [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE)
