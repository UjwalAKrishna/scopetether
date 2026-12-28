# Launch pack

Post only after the repository is public, the package is on npm and the site is deployed. Fill in every bracketed placeholder, or delete the sentence.

## Hacker News

Title:

> Show HN: Scopetether – a proxy that keeps pentest tools inside the agreed scope

First comment:

> scopetether is a local forward proxy for authorised security testing. You write down hosts, paths, methods and a time window; everything else is refused before a connection is opened. Any tool that can use a proxy can sit behind it, including an AI agent whose scope would otherwise be a sentence in a prompt.
>
> It also holds the session. Credentials live in the gateway and are added only on the hosts you name. When a response looks logged out it logs in again and replays the request; if that fails, it refuses traffic instead of letting the tool carry on anonymously.
>
> Paths were the fiddly part. A path has to be in scope in every reading a server might settle on: percent-decoded, dot segments resolved, slashes merged, path parameters removed. What goes on the wire is still exactly what the tool wrote.
>
> Limits: it is a proxy, not a sandbox, so a tool with its own network path goes around it. HTTP/1.1 and WebSocket only, no HTTP/2 or HTTP/3. No runtime dependencies; the X.509 encoder is in the repository.
>
> [Your own reason for building it.] I would most like to hear about paths or headers that get past the scope check.

## Reddit

Read each subreddit's rules on self-promotion before posting; they change.

### r/netsec and r/AskNetsec (check whether tool posts are allowed)

Title: Enforcing engagement scope in a proxy instead of in each tool

> Each tool has its own idea of scope, and redirects are where they differ most. I wrote a small forward proxy that holds one scope file for all of them: deny by default, checked per request, with a time window, a rate cap and a kill switch. It writes a JSONL log before each request goes out, with HAR export.
>
> It cannot stop a tool that does not use the proxy. How do you handle that part: network namespace, firewall rules, something else?
>
> [repository link]

## X

1. An AI pentest agent's scope is usually a sentence in its prompt. scopetether puts it in a proxy: hosts, paths, methods and a time window, and everything else is refused before a connection is opened.
2. Redirect to another host? The tool's next request gets a 403 from the gateway. Nothing is sent, so no cookie or token goes with it.
3. Session expired mid-scan? It logs in again and replays the request. If that fails it stops, instead of scanning the login page.
4. `scopetether kill` stops everything from any terminal.
5. For authorised testing only. It is a proxy, not a sandbox: a tool with its own network path goes around it. [repository link]

## LinkedIn

> The scope of a security test is a contract. In practice it is often a flag in one tool and a sentence in the prompt of another.
>
> scopetether is an open source gateway that enforces it in one place: hosts, paths, methods, a time window and a rate cap, with a log of every request and a kill switch.
>
> It is for authorised testing, and it is a proxy, not a sandbox. [Your own experience here.]
>
> [repository link]

## Directories

Verify that each still accepts submissions: Terminal Trove, Console.dev, AlternativeTo, LibHunt, DevHunt, Kali Linux tool requests, `awesome-pentest`, `awesome-security`.

## Alternatives, for answering questions

- Burp Suite, ZAP, Caido and mitmproxy are interactive proxies with scope settings and scripting. scopetether has no interface for inspecting or editing requests; it only enforces, holds the session and records. Do not claim that nothing else does this.
- A firewall or network namespace controls hosts and cannot be bypassed by the tool, but does not see paths, methods or sessions. The two work well together.
