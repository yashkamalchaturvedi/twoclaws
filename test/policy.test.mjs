import { test } from "node:test";
import assert from "node:assert/strict";

import { evaluate, describeGrant } from "../src/policy.mjs";
import { PATH_PATTERN, SECRET_PATH, expectedOutcome, pathMatches } from "../src/model.mjs";

const reader = { id: "agent-reader", is_active: true };
const writer = { id: "agent-writer", is_active: true };

const policies = [
  {
    id: "p-read",
    principal_type: "agent",
    principal_id: reader.id,
    secret_path_pattern: PATH_PATTERN,
    permissions: ["read"],
    effect: "allow",
  },
  {
    id: "p-write",
    principal_type: "agent",
    principal_id: writer.id,
    secret_path_pattern: PATH_PATTERN,
    permissions: ["read", "write"],
    effect: "allow",
  },
];

const decide = (agent, op, opts = {}) =>
  evaluate({ agent, policies, path: SECRET_PATH, op, ...opts });

test("the read-only agent may read and may not write", () => {
  assert.equal(decide(reader, "read").allow, true);
  assert.equal(decide(reader, "write").allow, false);
  assert.equal(decide(reader, "write").status, 403);
});

test("the write agent may read and write", () => {
  assert.equal(decide(writer, "read").allow, true);
  assert.equal(decide(writer, "write").allow, true);
});

test("write DOES imply delete — deletion is a mutation", () => {
  // The opposite of what this project originally asserted. A real vault
  // returned 204 when an agent holding `read, write` deleted the secret.
  assert.equal(decide(writer, "delete").allow, true);
  assert.equal(decide(writer, "delete").status, 204);
});

test("read confers neither write nor delete", () => {
  // The enumeration claim still holds here: read is not a ladder rung.
  assert.equal(decide(reader, "write").allow, false);
  assert.equal(decide(reader, "write").status, 403);
  assert.equal(decide(reader, "delete").allow, false);
  assert.equal(decide(reader, "delete").status, 403);
  assert.match(decide(reader, "delete").reason, /not delete/);
});

test("an agent with no policy is denied rather than defaulted to allow", () => {
  const stranger = { id: "agent-nobody", is_active: true };
  const d = decide(stranger, "read");
  assert.equal(d.allow, false);
  assert.equal(d.status, 403);
  assert.match(d.reason, /no policy/);
});

test("a deactivated identity fails before policy is consulted", () => {
  const d = decide({ ...reader, is_active: false }, "read");
  assert.equal(d.allow, false);
  assert.equal(d.status, 401);
  assert.match(d.reason, /deactivated/);
});

test("revoking one agent's policy leaves the other's intact", () => {
  const without = policies.filter((p) => p.principal_id !== reader.id);
  const after = (agent, op) => evaluate({ agent, policies: without, path: SECRET_PATH, op });
  assert.equal(after(reader, "read").allow, false);
  assert.equal(after(writer, "read").allow, true);
  assert.equal(after(writer, "write").allow, true);
});

test("an explicit deny beats an allow of the same priority", () => {
  const withDeny = [
    ...policies,
    {
      id: "p-deny",
      principal_type: "agent",
      principal_id: writer.id,
      secret_path_pattern: PATH_PATTERN,
      permissions: ["write"],
      effect: "deny",
    },
  ];
  const d = evaluate({ agent: writer, policies: withDeny, path: SECRET_PATH, op: "write" });
  assert.equal(d.allow, false);
  assert.match(d.reason, /explicitly denies/);
});

test("a higher-priority allow outranks a deny", () => {
  const withDeny = [
    { ...policies[1], priority: 10 },
    {
      id: "p-deny",
      principal_type: "agent",
      principal_id: writer.id,
      secret_path_pattern: PATH_PATTERN,
      permissions: ["write"],
      effect: "deny",
      priority: 1,
    },
  ];
  assert.equal(
    evaluate({ agent: writer, policies: withDeny, path: SECRET_PATH, op: "write" }).allow,
    true,
  );
});

test("an expired grant stops working", () => {
  const expired = [{ ...policies[0], expires_at: "2020-01-01T00:00:00Z" }];
  const d = evaluate({ agent: reader, policies: expired, path: SECRET_PATH, op: "read" });
  assert.equal(d.allow, false);
});

test("a policy does not reach outside its path pattern", () => {
  const d = evaluate({ agent: reader, policies, path: "weather/other-key", op: "read" });
  assert.equal(d.allow, false);
  assert.equal(pathMatches(PATH_PATTERN, "weather/other-key"), false);
  assert.equal(pathMatches(PATH_PATTERN, SECRET_PATH), true);
});

test("describeGrant summarises what an agent actually holds", () => {
  assert.equal(describeGrant(policies, reader.id), `read on ${PATH_PATTERN}`);
  assert.equal(describeGrant(policies, writer.id), `read+write on ${PATH_PATTERN}`);
  assert.equal(describeGrant(policies, "nobody"), "no policy");
});

test("the evaluator agrees with the scenario's stated expectations", () => {
  for (const [agent, key] of [
    [reader, "reader"],
    [writer, "writer"],
  ]) {
    for (const op of ["read", "write", "delete"]) {
      assert.equal(
        decide(agent, op).allow ? "allowed" : "denied",
        expectedOutcome(key, op),
        `${key} ${op}`,
      );
    }
  }
});
