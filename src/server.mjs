// The local dashboard server.
//
// Binds 127.0.0.1 only and mints a random token at startup, which is why it
// prints a URL with `?t=…`. In live mode this process holds an operator
// credential that can create agents and write policies, so nothing else on the
// machine should be able to drive it by guessing the port. No secret VALUE ever
// crosses to the page: the API returns masked credentials and metadata only.

import { createServer } from "node:http";
import { createReadStream, existsSync, statSync } from "node:fs";
import { extname, join, normalize, resolve } from "node:path";
import { randomBytes, timingSafeEqual } from "node:crypto";

import { ROOT } from "./store.mjs";
import { STEPS, stepById } from "./model.mjs";

const WEB = resolve(ROOT, "web");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

export function startServer(backend, { port = 0, host = "127.0.0.1" } = {}) {
  const token = randomBytes(24).toString("base64url");

  function authorized(url, req) {
    const given = url.searchParams.get("t") ?? req.headers["x-twoclaws-token"];
    if (typeof given !== "string") return false;
    const a = Buffer.from(given);
    const b = Buffer.from(token);
    return a.length === b.length && timingSafeEqual(a, b);
  }

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, `http://${host}`);
    const send = (code, body, headers = {}) => {
      res.writeHead(code, {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        ...headers,
      });
      res.end(typeof body === "string" ? body : JSON.stringify(body));
    };

    try {
      if (url.pathname.startsWith("/api/")) {
        if (!authorized(url, req)) return send(401, { error: "bad or missing token" });
        return await api(url, req, send, backend);
      }
      return serveStatic(url.pathname, res, token);
    } catch (err) {
      send(500, { error: err?.message ?? String(err) });
    }
  });

  return new Promise((ok) => {
    server.listen(port, host, () => {
      const { port: actual } = server.address();
      ok({
        server,
        token,
        port: actual,
        url: `http://${host}:${actual}/?t=${token}`,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > 64 * 1024) throw new Error("request body too large");
    chunks.push(c);
  }
  if (!chunks.length) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new Error("body is not JSON");
  }
}

async function api(url, req, send, backend) {
  const route = url.pathname.replace(/^\/api\//, "");
  const body = req.method === "POST" ? await readBody(req) : {};

  const wrap = async (fn) => {
    try {
      const result = await fn();
      return send(200, {
        ok: true,
        result,
        state: await backend.snapshot(),
        activity: backend.log.list(60),
      });
    } catch (err) {
      return send(200, {
        ok: false,
        error: err?.message ?? String(err),
        code: err?.code ?? null,
        state: await backend.snapshot().catch(() => null),
        activity: backend.log.list(60),
      });
    }
  };

  switch (`${req.method} ${route}`) {
    case "GET state":
      return wrap(() => ({ steps: STEPS }));

    case "GET activity":
      return send(200, { ok: true, activity: backend.log.list(Number(url.searchParams.get("n")) || 60) });

    case "GET audit":
      return wrap(() => backend.auditTrail(Number(url.searchParams.get("n")) || 40));

    case "POST step": {
      const step = stepById(body.step);
      if (!step) return send(400, { ok: false, error: `unknown step "${body.step}"` });
      return wrap(() => {
        switch (step.id) {
          case "configure":
            return backend.configure();
          case "create-agents":
            return backend.createAgents();
          case "grant-read":
            return backend.grant("reader");
          case "grant-write":
            return backend.grant("writer");
          case "probe":
            return backend.probeAll();
          case "revoke":
            return backend.revoke(body.agent ?? "reader", body.how ?? "both");
          default:
            throw new Error(`step "${step.id}" has no action`);
        }
      });
    }

    case "POST probe":
      return wrap(() => backend.probe(body.agent, body.op));

    case "POST revoke":
      return wrap(() => backend.revoke(body.agent ?? "reader", body.how ?? "both"));

    case "POST restore":
      return wrap(() => backend.restore(body.agent ?? "reader"));

    case "POST reset":
      return wrap(() => backend.reset({ keepSecret: Boolean(body.keepSecret) }));

    default:
      return send(404, { ok: false, error: `no route for ${req.method} /api/${route}` });
  }
}

function serveStatic(pathname, res, token) {
  const rel = pathname === "/" ? "index.html" : normalize(pathname).replace(/^(\.\.[/\\])+/, "").replace(/^\/+/, "");
  const file = join(WEB, rel);
  if (!file.startsWith(WEB) || !existsSync(file) || !statSync(file).isFile()) {
    res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    return res.end("not found");
  }
  res.writeHead(200, {
    "content-type": MIME[extname(file)] ?? "application/octet-stream",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    // The page talks to this origin only, and loads no third-party anything.
    "content-security-policy":
      "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'",
  });
  createReadStream(file).pipe(res);
}
