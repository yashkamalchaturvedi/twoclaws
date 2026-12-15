// Exercises src/live.mjs — the real 1Claw code path — against a mock API that
// enforces policy server-side. This is where "the refusal comes from the vault,
// not from us" is actually checked: live.mjs never looks at a policy before
// calling, so a green cell here means a 2xx came back over HTTP.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { startMock1Claw } from "./mock-1claw.mjs";
import { OP_IDS, SECRET_PATH } from "../src/model.mjs";

let mock;
let home;
let createLiveBackend;

before(async () => {
  mock = await startMock1Claw();
  home = mkdtempSync(join(tmpdir(), "twoclaws-test-"));
  // config.mjs and store.mjs read these at import time, so set them first.
  process.env.ONECLAW_API_URL = mock.baseUrl;
  process.env.ONECLAW_API_KEY = mock.operatorKey;
  process.env.TWOCLAWS_HOME = home;
  ({ createLiveBackend } = await import("../src/live.mjs"));
});

after(async () => {
  await mock?.close();
  if (home) rmSync(home, { recursive: true, force: true });
});

const cell = (state, agent, op) => state.matrix?.[agent]?.[op];

test("the whole demonstration runs against a live API", async () => {
  const b = createLiveBackend();

  const configured = await b.configure();
  assert.equal(configured.vault.name, "default");
  assert.equal(configured.secret_path, SECRET_PATH);
  assert.ok(mock.state.secrets.has(SECRET_PATH), "the operator wrote the shared secret");

  const { agents } = await b.createAgents();
  assert.equal(agents.length, 2);
  assert.equal(mock.state.agents.size, 2);
  const ids = [...mock.state.agents.keys()];
  assert.notEqual(ids[0], ids[1]);

  // Each agent's key was stored privately, at 0600, and differs from the other's.
  const credsPath = join(home, "agents.json");
  assert.equal(statSync(credsPath).mode & 0o777, 0o600);
  const creds = JSON.parse(readFileSync(credsPath, "utf8"));
  assert.notEqual(creds.reader.api_key, creds.writer.api_key);
  assert.notEqual(creds.reader.agent_id, creds.writer.agent_id);

  await b.grant("reader");
  await b.grant("writer");
  assert.equal(mock.state.policies.length, 2);
  const [rp, wp] = mock.state.policies;
  assert.equal(rp.secret_path_pattern, wp.secret_path_pattern, "same path scope");
  assert.deepEqual(rp.permissions, ["read"]);
  assert.deepEqual(wp.permissions, ["read", "write"]);

  await b.probeAll();
  const state = await b.snapshot({ refresh: true });
  assert.equal(cell(state, "reader", "read").outcome, "allowed");
  assert.equal(cell(state, "reader", "write").outcome, "denied");
  assert.equal(cell(state, "reader", "write").status, 403);
  assert.equal(cell(state, "writer", "write").outcome, "allowed");
  // 204, not 403: write confers delete. Verified against api.1claw.co.
  assert.equal(cell(state, "writer", "delete").outcome, "allowed");
  assert.equal(cell(state, "writer", "delete").status, 204);

  // The 403 came back over HTTP from the mock, not from a local check.
  assert.ok(
    mock.state.calls.some((c) => c.method === "PUT" && c.status === 403),
    "a denied write must have reached the server",
  );
});

test("each probe authenticates as its own agent", async () => {
  const b = createLiveBackend();
  const creds = JSON.parse(readFileSync(join(home, "agents.json"), "utf8"));

  // Deactivating only the reader's identity must affect only the reader.
  const readerAgent = mock.state.agents.get(creds.reader.agent_id);
  readerAgent.is_active = false;
  assert.equal((await b.probe("reader", "read")).outcome, "denied");
  assert.equal((await b.probe("writer", "read")).outcome, "allowed");
  readerAgent.is_active = true;
});

test("a deactivated identity reports 401, not a bare failure", async () => {
  const b = createLiveBackend();
  const creds = JSON.parse(readFileSync(join(home, "agents.json"), "utf8"));
  const writer = mock.state.agents.get(creds.writer.agent_id);
  writer.is_active = false;
  try {
    const c = await b.probe("writer", "read");
    assert.equal(c.outcome, "denied");
    assert.equal(c.status, 401, "the token exchange refusal must surface as 401");
  } finally {
    writer.is_active = true; // never leave the fixture broken for the next test
  }
});

test("step 6 revokes the policy and the identity, and only for that agent", async () => {
  const b = createLiveBackend();
  const creds = JSON.parse(readFileSync(join(home, "agents.json"), "utf8"));

  const out = await b.revoke("reader", "both");
  assert.deepEqual(out.done, ["policy revoked", "identity deactivated"]);
  assert.equal(mock.state.policies.length, 1, "only the reader's policy is gone");
  assert.equal(mock.state.policies[0].principal_id, creds.writer.agent_id);
  assert.equal(mock.state.agents.get(creds.reader.agent_id).is_active, false);
  assert.equal(mock.state.agents.get(creds.writer.agent_id).is_active, true);

  await b.probeAll();
  const state = await b.snapshot({ refresh: true });
  for (const op of OP_IDS) {
    assert.equal(cell(state, "reader", op).outcome, "denied", `reader ${op}`);
  }
  assert.equal(cell(state, "writer", "read").outcome, "allowed");
  assert.equal(cell(state, "writer", "write").outcome, "allowed");
  assert.equal(state.agents[0].revoked, true);
  assert.equal(state.agents[1].revoked, false);
});

test("restore brings the revoked agent back without disturbing the other", async () => {
  const b = createLiveBackend();
  await b.restore("reader");
  assert.equal(mock.state.policies.length, 2);
  assert.equal((await b.probe("reader", "read")).outcome, "allowed");
  assert.equal((await b.probe("reader", "write")).outcome, "denied");
  assert.equal((await b.probe("writer", "write")).outcome, "allowed");
});

test("re-granting replaces a policy instead of stacking another", async () => {
  const b = createLiveBackend();
  const before = mock.state.policies.length;
  await b.grant("reader");
  await b.grant("reader");
  assert.equal(mock.state.policies.length, before, "steps must be idempotent");
});

test("the activity log records the real status of every call", async () => {
  const b = createLiveBackend();
  await b.probeAll();
  const entries = b.log.list(100);
  assert.ok(entries.every((e) => e.simulated === false), "live entries are not simulated");
  assert.ok(entries.some((e) => e.status === 403));
  assert.ok(entries.some((e) => e.status === 200));
  assert.ok(entries.every((e) => typeof e.ms === "number"));
});

test("the audit trail comes back from the API", async () => {
  const b = createLiveBackend();
  const { events, error } = await b.auditTrail(100);
  assert.equal(error, null);
  assert.ok(events.some((e) => e.action === "policy.create"));
  assert.ok(events.some((e) => e.action === "agent.deactivate"));
  const denial = events.find((e) => e.details?.decision === "deny");
  assert.ok(denial && denial.actor_type === "agent");
});

test("a snapshot sent to the browser carries no key and no secret value", async () => {
  const b = createLiveBackend();
  const creds = JSON.parse(readFileSync(join(home, "agents.json"), "utf8"));
  const serialised = JSON.stringify(await b.snapshot({ refresh: true }));
  for (const who of ["reader", "writer"]) {
    assert.ok(!serialised.includes(creds[who].api_key), `${who} key leaked`);
  }
  assert.ok(!serialised.includes(mock.state.secrets.get(SECRET_PATH).value), "secret value leaked");
  assert.ok(!serialised.includes(mock.operatorKey), "operator key leaked");
});

test("reset deletes both agents and the shared secret, and nothing else", async () => {
  const b = createLiveBackend();
  await b.configure();
  mock.state.secrets.set("unrelated/key", { path: "unrelated/key", value: "keep me", version: 1 });

  const out = await b.reset();
  assert.equal(out.removed.length, 2);
  assert.equal(mock.state.agents.size, 0);
  assert.equal(mock.state.secrets.has(SECRET_PATH), false);
  assert.equal(mock.state.secrets.has("unrelated/key"), true, "untouched");
});
