// Demo mode: the same six steps, the same screen, no vault and no credentials.
//
// Nothing here opens a socket. Every agent ID, policy ID and key is generated
// locally and is not a real credential, which is why this is the build that can
// be hosted publicly and shown on camera. The decisions come from
// `src/policy.mjs` — the same evaluator used to explain a live denial — so the
// story demo mode tells cannot drift from the one a live run tells.
//
// No `node:` imports in this file or anything it pulls in.

import { createLog } from "./activity.mjs";
import { AGENTS, OPS, PATH_PATTERN, SECRET_PATH, agentByKey, mask, opById } from "./model.mjs";
import { describeGrant, evaluate } from "./policy.mjs";
import { fakeAgentKey, fakeSecretValue, uuid } from "./random.mjs";

const DEMO_VAULT = { id: uuid(), name: "default" };

export function createDemoBackend() {
  const log = createLog();

  /** Everything demo mode knows, held in memory only. */
  let db = blank();

  function blank() {
    return {
      vault: null,
      secret: null,
      agents: {},
      policies: {},
      revoked: [],
      matrix: {},
      steps: {},
      audit: [],
      keys: {},
    };
  }

  const wait = (ms) => new Promise((r) => setTimeout(r, ms));

  /** Record a call in the log and in the demo's own audit trail. */
  async function sim({ method, as, note, status = 200, action, actor, details }, work) {
    await wait(70 + Math.random() * 110); // enough latency to read the log as it fills
    const result = typeof work === "function" ? work() : work;
    log.add({
      method,
      as,
      note,
      status,
      ms: Math.round(40 + Math.random() * 90),
      simulated: true,
      level: status >= 400 ? (status === 403 || status === 401 ? "denied" : "error") : "ok",
    });
    if (action) {
      db.audit.unshift({
        id: uuid(),
        action,
        actor_id: actor ?? "operator",
        actor_type: actor && actor !== "operator" ? "agent" : "user",
        resource_type: "secret",
        resource_id: db.vault?.id ?? DEMO_VAULT.id,
        details: details ?? {},
        created_at: new Date().toISOString(),
      });
      if (db.audit.length > 200) db.audit.length = 200;
    }
    return result;
  }

  const markStep = (id) => {
    db.steps = { ...db.steps, [id]: new Date().toISOString() };
  };

  /* ---------------- step 1 ---------------- */

  async function configure() {
    await sim({ method: "vault.list", as: "operator", note: "find the vault" });
    db.vault = { ...DEMO_VAULT };
    await sim({
      method: "secrets.set",
      as: "operator",
      note: `seed ${SECRET_PATH}`,
      action: "secret.create",
      details: { path: SECRET_PATH },
    });
    db.secret = {
      path: SECRET_PATH,
      present: true,
      version: 1,
      value: fakeSecretValue(),
      updated_at: new Date().toISOString(),
    };
    markStep("configure");
    return { vault: db.vault, secret_path: SECRET_PATH, seeded: true };
  }

  function requireVault() {
    if (!db.vault) {
      const err = new Error("No vault yet — run step 1 (configure) first.");
      err.code = "NO_VAULT";
      throw err;
    }
    return db.vault;
  }

  /* ---------------- step 2 ---------------- */

  async function createAgents() {
    requireVault();
    const made = [];
    for (const spec of AGENTS) {
      if (db.agents[spec.key]) {
        made.push({ ...db.agents[spec.key], reused: true });
        continue;
      }
      const id = uuid();
      const key = fakeAgentKey();
      await sim({
        method: "agents.create",
        as: "operator",
        note: `identity for ${spec.label}`,
        status: 201,
        action: "agent.create",
        details: { name: spec.name, agent_id: id },
      });
      db.keys[spec.key] = key;
      db.agents[spec.key] = {
        id,
        name: spec.name,
        key_masked: mask(key),
        is_active: true,
        created_at: new Date().toISOString(),
      };
      made.push(db.agents[spec.key]);
    }
    markStep("create-agents");
    return { agents: made };
  }

  /* ---------------- steps 3 & 4 ---------------- */

  async function grant(agentKey) {
    requireVault();
    const spec = agentByKey(agentKey);
    const agent = db.agents[agentKey];
    if (!agent) {
      const err = new Error(`No ${spec.label} agent yet — run step 2 first.`);
      err.code = "NO_AGENT";
      throw err;
    }
    const id = uuid();
    await sim({
      method: "access.grantAgent",
      as: "operator",
      note: `${spec.permissions.join(" + ")} on ${PATH_PATTERN} for ${spec.label}`,
      status: 201,
      action: "policy.create",
      details: { principal: spec.name, permissions: spec.permissions, pattern: PATH_PATTERN },
    });
    db.policies[agentKey] = {
      id,
      principal_type: "agent",
      principal_id: agent.id,
      secret_path_pattern: PATH_PATTERN,
      permissions: [...spec.permissions],
      effect: "allow",
      priority: 0,
      created_at: new Date().toISOString(),
    };
    db.revoked = db.revoked.filter((k) => k !== agentKey);
    agent.is_active = true;
    markStep(agentKey === "reader" ? "grant-read" : "grant-write");
    return { policy: db.policies[agentKey] };
  }

  /* ---------------- step 5 ---------------- */

  async function probe(agentKey, opId) {
    requireVault();
    const spec = agentByKey(agentKey);
    const op = opById(opId);
    const agent = db.agents[agentKey];
    const policies = Object.values(db.policies);

    const verdict = evaluate({
      agent: agent ? { id: agent.id, is_active: agent.is_active } : null,
      policies,
      path: SECRET_PATH,
      op: opId,
    });

    await sim({
      method: op.call,
      as: spec.label,
      note: opId === "read" ? SECRET_PATH : `${opId} ${SECRET_PATH}`,
      status: verdict.status,
      action: `secret.${opId}`,
      actor: agent?.id ?? spec.name,
      details: { path: SECRET_PATH, decision: verdict.allow ? "allow" : "deny", reason: verdict.reason },
    });

    if (verdict.allow && opId === "write" && db.secret) {
      db.secret.version += 1;
      db.secret.value = fakeSecretValue();
      db.secret.updated_at = new Date().toISOString();
    }

    const cell = {
      agent: agentKey,
      op: opId,
      call: `${op.call}("${SECRET_PATH}")`,
      as: `${spec.label} (${spec.name})`,
      status: verdict.status,
      outcome: verdict.allow ? "allowed" : "denied",
      message: verdict.allow ? null : httpMessage(verdict),
      reason: verdict.allow ? null : verdict.reason,
      version: verdict.allow && opId !== "delete" ? db.secret?.version ?? null : null,
      repaired: false,
      ms: Math.round(40 + Math.random() * 90),
      at: new Date().toISOString(),
    };
    db.matrix[agentKey] = { ...db.matrix[agentKey], [opId]: cell };
    return cell;
  }

  function httpMessage(verdict) {
    if (verdict.status === 401) return "Unauthorized: agent credential is not active";
    return `Forbidden: ${verdict.reason}`;
  }

  async function probeAll() {
    const cells = [];
    for (const spec of AGENTS) for (const op of OPS) cells.push(await probe(spec.key, op.id));
    markStep("probe");
    return { cells };
  }

  /* ---------------- step 6 ---------------- */

  async function revoke(agentKey, how = "both") {
    requireVault();
    const spec = agentByKey(agentKey);
    const agent = db.agents[agentKey];
    if (!agent) throw new Error(`No ${agentKey} agent to revoke.`);
    const done = [];

    if ((how === "policy" || how === "both") && db.policies[agentKey]) {
      await sim({
        method: "access.revoke",
        as: "operator",
        note: `revoke ${spec.label}'s policy ${db.policies[agentKey].id}`,
        status: 204,
        action: "policy.revoke",
        details: { principal: spec.name },
      });
      delete db.policies[agentKey];
      done.push("policy revoked");
    }

    if (how === "identity" || how === "both") {
      await sim({
        method: "agents.update",
        as: "operator",
        note: `deactivate ${spec.label}'s identity`,
        action: "agent.deactivate",
        details: { agent_id: agent.id, is_active: false },
      });
      agent.is_active = false;
      done.push("identity deactivated");
    }

    db.revoked = Array.from(new Set([...db.revoked, agentKey]));
    markStep("revoke");
    return { agent: agentKey, how, done };
  }

  async function restore(agentKey) {
    const agent = db.agents[agentKey];
    if (!agent) throw new Error(`No ${agentKey} agent to restore.`);
    await sim({
      method: "agents.update",
      as: "operator",
      note: `reactivate ${agentKey}`,
      action: "agent.activate",
      details: { agent_id: agent.id, is_active: true },
    });
    agent.is_active = true;
    const out = await grant(agentKey);
    db.revoked = db.revoked.filter((k) => k !== agentKey);
    db.steps = { ...db.steps, revoke: null };
    return out;
  }

  /* ---------------- views ---------------- */

  async function auditTrail(limit = 40) {
    return { events: db.audit.slice(0, limit), error: null };
  }

  async function snapshot() {
    const grants = Object.values(db.policies);
    return {
      mode: "demo",
      api_base: null,
      vault: db.vault,
      secret_path: SECRET_PATH,
      path_pattern: PATH_PATTERN,
      operator: { present: true, source: "demo fixture", masked: mask("1ck_demo_operator_key") },
      agents: AGENTS.map((spec) => {
        const rec = db.agents[spec.key];
        const policy = db.policies[spec.key] ?? null;
        const revoked = db.revoked.includes(spec.key);
        return {
          ...spec,
          id: rec?.id ?? null,
          agent_name: rec?.name ?? spec.name,
          key_masked: rec?.key_masked ?? null,
          has_key: Boolean(rec),
          is_active: Boolean(rec?.is_active) && !revoked,
          revoked,
          policy: policy
            ? {
                id: policy.id,
                pattern: policy.secret_path_pattern,
                permissions: policy.permissions,
                effect: policy.effect,
              }
            : null,
          grant_summary: rec ? describeGrant(grants, rec.id) : null,
        };
      }),
      secret: db.secret
        ? {
            path: db.secret.path,
            present: true,
            version: db.secret.version,
            updated_at: db.secret.updated_at,
            masked: mask(db.secret.value, 3),
          }
        : null,
      matrix: db.matrix,
      steps: db.steps,
      revoked: db.revoked,
    };
  }

  async function reset() {
    db = blank();
    log.clear();
    log.add({ method: "reset", as: "operator", note: "demo state cleared", status: 200, simulated: true });
    return { removed: AGENTS.map((a) => a.name), secret_deleted: true };
  }

  return {
    mode: "demo",
    log,
    snapshot,
    configure,
    createAgents,
    grant,
    probe,
    probeAll,
    revoke,
    restore,
    auditTrail,
    reset,
  };
}
