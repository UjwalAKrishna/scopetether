// A small site to try scopetether on. It only listens on this machine.
//   node examples/target.mjs
// Sessions last for four page views, so a tool that logs in once is soon logged out.
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";

const PORT = 18110;
const VIEWS_PER_SESSION = 4;
const sessions = new Map();

async function readBody(request) {
  let body = "";
  for await (const chunk of request) body += chunk;
  return new URLSearchParams(body);
}

const server = createServer(async (request, response) => {
  const { pathname } = new URL(request.url, `http://localhost:${PORT}`);
  const send = (status, body, headers = {}) =>
    response
      .writeHead(status, { "Content-Type": "text/plain", ...headers })
      .end(`${body}\n`);

  if (pathname === "/login" && request.method === "POST") {
    const form = await readBody(request);
    if (form.get("user") !== "alice" || form.get("password") !== "demo-only") {
      return send(403, "wrong user or password");
    }
    const id = randomBytes(12).toString("hex");
    sessions.set(id, VIEWS_PER_SESSION);
    return send(200, "welcome", { "Set-Cookie": `sid=${id}; HttpOnly` });
  }
  if (pathname === "/partner") {
    // Leaves the scope: the example allows localhost, not 127.0.0.1.
    return send(302, "moved", { Location: `http://127.0.0.1:${PORT}/partner` });
  }
  if (pathname.startsWith("/account/")) {
    const id = /(?:^|;\s*)sid=(\w+)/.exec(request.headers.cookie ?? "")?.[1];
    const views = sessions.get(id) ?? 0;
    if (views === 0) return send(302, "log in", { Location: "/login" });
    sessions.set(id, views - 1);
    return send(200, `alice's ${pathname.slice("/account/".length)}`);
  }
  return send(200, "hello");
});

server.listen(PORT, "127.0.0.1", () =>
  console.log(`Listening on http://localhost:${PORT}`),
);
