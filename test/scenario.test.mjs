// Runs the whole demonstration against the demo backend and checks the claim
// the deliverable makes: two identities, two policies, one secret, and a
// revocation that takes one agent down without touching the other.

import { test } from "node:test";
import assert from "node:assert/strict";

import { createDemoBackend } from "../src/demo.mjs";
import { AGENTS, OP_IDS, SECRET_PATH } from "../src/model.mjs";

async function setUp() {
  const b = createDemoBackend();
  await b.configure();
  await b.createAgents();
  await b.grant("reader");
  await b.grant("writer");
  return b;
}

const cell = (state, agent, op) => state.matrix?.[agent]?.[op];

test("step 2 gives the two agents different identities and different keys", async () => {
  const b = await setUp();
  const state = await b.snapshot();
  const [reader, writer] = state.agents;
  assert.ok(reader.id && writer.id);
  assert.notEqual(reader.id, writer.id, "agents must not share an identity");
  assert.notEqual(reader.agent_name, writer.agent_name);
  // Each holds its own key, but both are masked down to the type prefix, so the
  // two masks read the same. That indistinguishability is the point: a snapshot
  // of this screen tells you an agent HAS a credential, never which one.
  assert.ok(reader.has_key && writer.has_key);
  assert.match(reader.key_masked, /^ocv_/);
  assert.equal(reader.key_masked, writer.key_masked);
  assert.ok(!/[A-Za-z0-9_-]{12,}/.test(reader.key_masked.slice(4)));
});

test("steps 3 and 4 scope both policies to the same path", async () => {
  const b = await setUp();
  const [reader, writer] = (await b.snapshot()).agents;
  assert.equal(reader.policy.pattern, writer.policy.pattern);
  assert.deepEqual(reader.policy.permissions, ["read"]);
  assert.deepEqual(writer.policy.permissions, ["read", "write"]);
  assert.notEqual(reader.policy.id, writer.policy.id);
});

test("step 5 produces different answers for the two agents on one secret", async () => {
  const b = await setUp();
  await b.probeAll();
  const state = await b.snapshot();

  assert.equal(cell(state, "reader", "read").outcome, "allowed");
  assert.equal(cell(state, "reader", "write").outcome, "denied");
  assert.equal(cell(state, "reader", "write").status, 403);
  assert.equal(cell(state, "writer", "read").outcome, "allowed");
  assert.equal(cell(state, "writer", "write").outcome, "allowed");

  for (const agent of ["reader", "writer"]) {
    for (const op of OP_IDS) {
      assert.match(cell(state, agent, op).call, new RegExp(SECRET_PATH.replace(/\//g, "\\/")));
    }
  }
});

test("the reader cannot delete, but the writer can — write confers delete", async () => {
  const b = await setUp();
  await b.probeAll();
  const state = await b.snapshot();
  assert.equal(cell(state, "reader", "delete").outcome, "denied", "reader delete");
  assert.equal(cell(state, "writer", "delete").outcome, "allowed", "writer delete");
  assert.equal(cell(state, "writer", "delete").status, 204);
});

test("only the writer's calls move the secret's version", async () => {
  const b = await setUp();
  const before = (await b.snapshot()).secret.version;
  await b.probe("reader", "write");
  assert.equal((await b.snapshot()).secret.version, before, "a denied write must not change anything");
  await b.probe("writer", "write");
  assert.equal((await b.snapshot()).secret.version, before + 1);
});

test("step 6 takes one agent down and leaves the other operational", async () => {
  const b = await setUp();
  await b.probeAll();
  await b.revoke("reader", "both");
  await b.probeAll();
  const state = await b.snapshot();

  for (const op of OP_IDS) {
    assert.equal(cell(state, "reader", op).outcome, "denied", `reader ${op} after revocation`);
  }
  assert.equal(cell(state, "writer", "read").outcome, "allowed");
  assert.equal(cell(state, "writer", "write").outcome, "allowed");

  const [reader, writer] = state.agents;
  assert.equal(reader.revoked, true);
  assert.equal(reader.policy, null);
  assert.equal(writer.revoked, false);
  assert.deepEqual(writer.policy.permissions, ["read", "write"]);
});

test("revoking the policy alone still leaves the identity able to authenticate", async () => {
  const b = await setUp();
  await b.revoke("reader", "policy");
  const c = await b.probe("reader", "read");
  assert.equal(c.outcome, "denied");
  assert.equal(c.status, 403, "policy gone, credential still valid, so 403 rather than 401");
});

test("deactivating the identity alone refuses the credential outright", async () => {
  const b = await setUp();
  await b.revoke("writer", "identity");
  const c = await b.probe("writer", "read");
  assert.equal(c.outcome, "denied");
  assert.equal(c.status, 401);
});

test("revoking either agent works — the roles are not special-cased", async () => {
  const b = await setUp();
  await b.revoke("writer", "both");
  await b.probeAll();
  const state = await b.snapshot();
  assert.equal(cell(state, "reader", "read").outcome, "allowed");
  for (const op of OP_IDS) assert.equal(cell(state, "writer", op).outcome, "denied");
});

test("restore puts a revoked agent back", async () => {
  const b = await setUp();
  await b.revoke("reader", "both");
  await b.restore("reader");
  const c = await b.probe("reader", "read");
  assert.equal(c.outcome, "allowed");
  assert.equal((await b.snapshot()).agents[0].revoked, false);
});

test("every step is recorded in the activity log with a status code", async () => {
  const b = await setUp();
  await b.probeAll();
  await b.revoke("reader");
  const entries = b.log.list(100);
  assert.ok(entries.length >= 10);
  assert.ok(entries.every((e) => typeof e.status === "number" && e.method));
  assert.ok(entries.every((e) => e.simulated === true), "demo entries must be marked simulated");
  assert.ok(entries.some((e) => e.method === "access.grantAgent"));
  assert.ok(entries.some((e) => e.method === "access.revoke"));
  assert.ok(entries.some((e) => e.status === 403));
});

test("the audit trail names the actor and the decision", async () => {
  const b = await setUp();
  await b.probeAll();
  const { events } = await b.auditTrail(100);
  const denial = events.find((e) => e.details?.decision === "deny");
  assert.ok(denial, "a refusal should appear in the audit trail");
  assert.equal(denial.actor_type, "agent");
  assert.ok(denial.details.reason);
  assert.ok(events.some((e) => e.action === "policy.create"));
});

test("snapshots never carry a secret value or an agent's API key", async () => {
  const b = await setUp();
  await b.probeAll();
  const serialised = JSON.stringify(await b.snapshot());
  assert.ok(!/ocv_demo_[A-Za-z0-9_-]{8}/.test(serialised), "agent keys must stay masked");
  assert.ok(!/"value"/.test(serialised), "no secret value should be exposed");
  for (const a of AGENTS) assert.ok(serialised.includes(a.name));
});

test("reset clears everything", async () => {
  const b = await setUp();
  await b.probeAll();
  await b.reset();
  const state = await b.snapshot();
  assert.equal(state.vault, null);
  assert.equal(state.secret, null);
  assert.deepEqual(state.matrix, {});
  assert.ok(state.agents.every((a) => a.id === null));
});
