// The dashboard server holds an operator credential in live mode, so the token
// gate and the 127.0.0.1 bind are security properties, not conveniences.

import { test } from "node:test";
import assert from "node:assert/strict";

import { createDemoBackend } from "../src/demo.mjs";
import { startServer } from "../src/server.mjs";

async function withServer(fn) {
  const s = await startServer(createDemoBackend(), { port: 0 });
  try {
    return await fn(s);
  } finally {
    await s.close();
  }
}

const base = (s) => `http://127.0.0.1:${s.port}`;

test("the server binds to loopback only", async () => {
  await withServer(async (s) => {
    assert.equal(s.server.address().address, "127.0.0.1");
    assert.match(s.url, /^http:\/\/127\.0\.0\.1:\d+\/\?t=.{20,}$/);
  });
});

test("API calls without the token are refused", async () => {
  await withServer(async (s) => {
    const res = await fetch(`${base(s)}/api/state`);
    assert.equal(res.status, 401);
  });
});

test("API calls with a wrong token are refused", async () => {
  await withServer(async (s) => {
    const res = await fetch(`${base(s)}/api/state?t=${"x".repeat(s.token.length)}`);
    assert.equal(res.status, 401);
  });
});

test("API calls with the token are served", async () => {
  await withServer(async (s) => {
    const res = await fetch(`${base(s)}/api/state?t=${s.token}`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.result.steps.length, 6);
    assert.equal(body.state.mode, "demo");
  });
});

test("the token also works as a header", async () => {
  await withServer(async (s) => {
    const res = await fetch(`${base(s)}/api/state`, { headers: { "x-twoclaws-token": s.token } });
    assert.equal(res.status, 200);
  });
});

test("the page itself is served, and only from web/", async () => {
  await withServer(async (s) => {
    const page = await fetch(`${base(s)}/`);
    assert.equal(page.status, 200);
    assert.match(page.headers.get("content-type"), /text\/html/);
    assert.match(page.headers.get("content-security-policy") ?? "", /connect-src 'self'/);

    for (const attempt of ["/../package.json", "/..%2fpackage.json", "/../../etc/hosts"]) {
      const res = await fetch(`${base(s)}${attempt}`);
      assert.equal(res.status, 404, `${attempt} must not be served`);
    }
  });
});

test("the six steps drive the whole demonstration over HTTP", async () => {
  await withServer(async (s) => {
    const post = async (path, body) => {
      const res = await fetch(`${base(s)}/api/${path}?t=${s.token}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      return res.json();
    };

    for (const step of ["configure", "create-agents", "grant-read", "grant-write", "probe"]) {
      const out = await post("step", { step });
      assert.equal(out.ok, true, `${step}: ${out.error ?? ""}`);
    }

    let { state } = await post("step", { step: "probe" });
    assert.equal(state.matrix.reader.write.outcome, "denied");
    assert.equal(state.matrix.writer.write.outcome, "allowed");

    await post("step", { step: "revoke", agent: "reader", how: "both" });
    ({ state } = await post("step", { step: "probe" }));
    assert.equal(state.matrix.reader.read.outcome, "denied");
    assert.equal(state.matrix.writer.read.outcome, "allowed");
    assert.equal(state.matrix.writer.write.outcome, "allowed");
  });
});

test("an unknown step is rejected rather than guessed at", async () => {
  await withServer(async (s) => {
    const res = await fetch(`${base(s)}/api/step?t=${s.token}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ step: "drop-everything" }),
    });
    assert.equal(res.status, 400);
  });
});

test("a backend error comes back as a message, not a crash", async () => {
  await withServer(async (s) => {
    const res = await fetch(`${base(s)}/api/step?t=${s.token}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ step: "create-agents" }), // no vault yet
    });
    const body = await res.json();
    assert.equal(res.status, 200);
    assert.equal(body.ok, false);
    assert.equal(body.code, "NO_VAULT");
  });
});
