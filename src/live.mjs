// The live backend: every step below is a real call to a real 1Claw vault.
//
// The one rule this file keeps is that the probes in step 5 are made with each
// agent's OWN credential, through its own client. Nothing here checks a
// permission before calling — the 403s in the matrix are the vault's answer, not
// ours. `src/policy.mjs` is only consulted afterwards, to explain them.

import { randomBytes } from "node:crypto";
import { createClient } from "@1claw/sdk";

import { API_BASE, requireOperator, vaultName } from "./config.mjs";
import { createLog } from "./activity.mjs";
import { AGENTS, OPS, PATH_PATTERN, SECRET_PATH, agentByKey, mask, opById } from "./model.mjs";
import { describeGrant, evaluate } from "./policy.mjs";
import {
  markStep,
  patchState,
  readAgentCreds,
  readOperator,
  readState,
  writeAgentCred,
  writeState,
} from "./store.mjs";

const newSecretValue = () => `tc_${randomBytes(18).toString("base64url")}`;

export function createLiveBackend({ vault: vaultOverride } = {}) {
  const log = createLog();
  let operatorClient = null;

  function operator() {
    if (!operatorClient) {
      const op = requireOperator();
      operatorClient = createClient({ baseUrl: API_BASE, apiKey: op.api_key });
    }
    return operatorClient;
  }

  /** A client bound to one agent's own identity and key. */
  function agentClient(agentKey) {
    const creds = readAgentCreds()[agentKey];
    if (!creds?.api_key) {
      const err = new Error(`Agent "${agentKey}" has no stored key — run step 2 first.`);
      err.code = "NO_AGENT_KEY";
      throw err;
    }
    return createClient({
      baseUrl: API_BASE,
      apiKey: creds.api_key,
      agentId: creds.agent_id,
    });
  }

  /**
   * Render whatever the API put in `error.message` as text.
   *
   * It is usually a string, but 1Claw also returns structured detail there
   * (field errors, for example). Interpolating that straight into a template
   * yields "[object Object]", which tells you nothing at the one moment you
   * most need to know what went wrong.
   */
  function errorText(error) {
    const parts = [];
    for (const field of [error?.message, error?.detail]) {
      if (field == null) continue;
      parts.push(typeof field === "string" ? field : JSON.stringify(field));
    }
    if (!parts.length && error?.type) parts.push(String(error.type));
    return parts.join(" — ") || "no message";
  }

  function unwrap(envelope, what) {
    if (envelope.error) {
      const err = new Error(`${what}: ${errorText(envelope.error)}`);
      err.status = envelope.meta?.status;
      err.type = envelope.error.type;
      throw err;
    }
    return envelope.data;
  }

  /* ------------------------------------------------------------------ *
   * Step 1 — configure
   * ------------------------------------------------------------------ */

  async function configure() {
    const client = operator();
    const wanted = vaultName(vaultOverride);

    const list = unwrap(
      await log.call({ method: "vault.list", as: "operator", note: "find the vault" }, () =>
        client.vault.list(),
      ),
      "vault.list",
    );

    let vault = list.vaults?.find((v) => v.name === wanted);
    if (!vault) {
      vault = unwrap(
        await log.call(
          { method: "vault.create", as: "operator", note: `create vault "${wanted}"` },
          () => client.vault.create({ name: wanted, description: "twoclaws demo" }),
        ),
        "vault.create",
      );
    }

    // One secret, shared. Written by the human, not by either agent.
    const existing = await log.call(
      { method: "secrets.list", as: "operator", note: `list ${PATH_PATTERN}` },
      () => client.secrets.list(vault.id, "twoclaws/"),
    );
    const already = existing.data?.secrets?.some((s) => (s.path ?? s.key) === SECRET_PATH);

    if (!already) {
      unwrap(
        await log.call(
          { method: "secrets.set", as: "operator", note: `seed ${SECRET_PATH}` },
          () =>
            client.secrets.set(vault.id, SECRET_PATH, newSecretValue(), {
              metadata: { owner: "twoclaws", purpose: "shared target for two agent policies" },
            }),
        ),
        "secrets.set",
      );
    }

    patchState({
      mode: "live",
      vault: { id: vault.id, name: vault.name },
      secret_path: SECRET_PATH,
    });
    markStep("configure");
    return { vault: { id: vault.id, name: vault.name }, secret_path: SECRET_PATH, seeded: !already };
  }

  function requireVault() {
    const { vault } = readState();
    if (!vault?.id) {
      const err = new Error("No vault yet — run step 1 (configure) first.");
      err.code = "NO_VAULT";
      throw err;
    }
    return vault;
  }

  /* ------------------------------------------------------------------ *
   * Step 2 — two agents, two identities
   * ------------------------------------------------------------------ */

  async function createAgents() {
    const client = operator();
    const vault = requireVault();
    const state = readState();
    const made = [];

    for (const spec of AGENTS) {
      // An identity supplied by environment is one this tool did not create;
      // treat it exactly like one it did, so step 2 adopts it rather than
      // making a duplicate under the same name.
      const supplied = readAgentCreds()[spec.key];
      const known =
        state.agents?.[spec.key] ??
        (supplied?.agent_id ? { id: supplied.agent_id, name: spec.name, adopted: true } : null);
      if (known?.id) {
        const check = await log.call(
          { method: "agents.get", as: "operator", note: `${spec.label} already exists` },
          () => client.agents.get(known.id),
        );
        if (!check.error) {
          // Record it in state, not just in the reply. Without this an
          // adopted identity is forgotten the moment the call returns, and
          // every later step reports "run step 2 first" while the agent sits
          // there in the vault perfectly healthy.
          // Persist a supplied credential, not just read it. Adoption is
          // pointless if the key evaporates when the process ends: the
          // identity would be recorded while the means to act as it is lost,
          // and every probe would report "run step 2 first".
          if (supplied?.api_key && supplied?.agent_id) {
            writeAgentCred(spec.key, {
              agent_id: supplied.agent_id,
              api_key: supplied.api_key,
            });
          }
          const live = check.data?.agent ?? check.data ?? {};
          const record = {
            id: known.id,
            name: live.name ?? known.name ?? spec.name,
            key_masked: supplied?.api_key ? mask(supplied.api_key) : (known.key_masked ?? null),
            is_active: live.is_active !== false,
            created_at: live.created_at ?? known.created_at ?? new Date().toISOString(),
            adopted: Boolean(known.adopted),
          };
          state.agents = { ...state.agents, [spec.key]: record };
          writeState(state);
          made.push({ ...record, reused: true });
          continue;
        }
      }

      const created = unwrap(
        await log.call(
          { method: "agents.create", as: "operator", note: `identity for ${spec.label}` },
          () =>
            client.agents.create({
              name: spec.name,
              description: spec.description,
              auth_method: "api_key",
              vault_ids: [vault.id],
            }),
        ),
        "agents.create",
      );

      // The API key is returned exactly once. It goes straight to a 0600 file.
      if (!created.api_key) {
        throw new Error(`1Claw returned no API key for ${spec.name}`);
      }
      writeAgentCred(spec.key, { agent_id: created.agent.id, api_key: created.api_key });

      const record = {
        id: created.agent.id,
        name: created.agent.name,
        key_masked: mask(created.api_key),
        is_active: created.agent.is_active !== false,
        created_at: created.agent.created_at ?? new Date().toISOString(),
      };
      state.agents = { ...state.agents, [spec.key]: record };
      writeState(state);
      made.push(record);
    }

    markStep("create-agents");
    return { agents: made };
  }

  /* ------------------------------------------------------------------ *
   * Steps 3 & 4 — one policy each, same path, different permissions
   * ------------------------------------------------------------------ */

  async function grant(agentKey) {
    const client = operator();
    const vault = requireVault();
    const spec = agentByKey(agentKey);
    const state = readState();
    const agent = state.agents?.[agentKey];
    if (!agent?.id) {
      const err = new Error(`No ${spec.label} agent yet — run step 2 first.`);
      err.code = "NO_AGENT";
      throw err;
    }

    // Replace rather than stack, so re-running a step is idempotent.
    const prior = state.policies?.[agentKey];
    if (prior?.id) {
      await log.call(
        { method: "access.revoke", as: "operator", note: "drop the previous grant" },
        () => client.access.revoke(vault.id, prior.id),
      );
    }

    const policy = unwrap(
      await log.call(
        {
          method: "access.grantAgent",
          as: "operator",
          note: `${spec.permissions.join(" + ")} on ${PATH_PATTERN} for ${spec.label}`,
        },
        () =>
          client.access.grantAgent(vault.id, agent.id, spec.permissions, {
            secretPathPattern: PATH_PATTERN,
          }),
      ),
      "access.grantAgent",
    );

    state.policies = {
      ...state.policies,
      [agentKey]: {
        id: policy.id,
        pattern: policy.secret_path_pattern,
        permissions: policy.permissions,
        effect: policy.effect ?? "allow",
        created_at: policy.created_at,
      },
    };
    state.revoked = (state.revoked ?? []).filter((k) => k !== agentKey);
    if (state.agents?.[agentKey]) state.agents[agentKey].is_active = true;
    writeState(state);
    markStep(agentKey === "reader" ? "grant-read" : "grant-write");
    return { policy: state.policies[agentKey] };
  }

  /* ------------------------------------------------------------------ *
   * Step 5 — probe, as each agent, against the same secret
   * ------------------------------------------------------------------ */

  async function probe(agentKey, opId) {
    const vault = requireVault();
    const spec = agentByKey(agentKey);
    const op = opById(opId);
    if (!spec || !op) throw new Error(`unknown probe ${agentKey}/${opId}`);

    const client = agentClient(agentKey);
    const started = Date.now();
    let envelope;

    if (opId === "read") {
      envelope = await log.call(
        { method: "secrets.get", as: spec.label, note: SECRET_PATH },
        () => client.secrets.get(vault.id, SECRET_PATH, { reason: "twoclaws policy demo" }),
      );
    } else if (opId === "write") {
      envelope = await log.call(
        { method: "secrets.set", as: spec.label, note: `rotate ${SECRET_PATH}` },
        () => client.secrets.set(vault.id, SECRET_PATH, newSecretValue()),
      );
    } else {
      envelope = await log.call(
        { method: "secrets.delete", as: spec.label, note: `delete ${SECRET_PATH}` },
        () => client.secrets.delete(vault.id, SECRET_PATH),
      );
    }

    const status = envelope.meta?.status ?? (envelope.error ? 0 : 200);
    const allowed = !envelope.error;
    let repaired = false;

    // Nobody is granted delete in this scenario. If a pre-existing policy in
    // your vault allows it anyway, put the shared secret back so the rest of
    // the demonstration still has something to point at.
    if (allowed && opId === "delete") {
      await log.call(
        { method: "secrets.set", as: "operator", note: "restore the deleted secret" },
        () => operator().secrets.set(vault.id, SECRET_PATH, newSecretValue()),
      );
      repaired = true;
    }

    const cell = {
      agent: agentKey,
      op: opId,
      call: `${op.call}("${SECRET_PATH}")`,
      as: `${spec.label} (${spec.name})`,
      status,
      outcome: allowed ? "allowed" : "denied",
      message: envelope.error?.message ?? null,
      reason: allowed ? null : explain(agentKey, opId),
      version: envelope.data?.version ?? null,
      repaired,
      ms: Date.now() - started,
      at: new Date().toISOString(),
    };

    const state = readState();
    state.matrix = { ...state.matrix, [agentKey]: { ...state.matrix?.[agentKey], [opId]: cell } };
    writeState(state);
    return cell;
  }

  /** Why did the vault say no? Answered from the policies we can see. */
  function explain(agentKey, opId) {
    const state = readState();
    const agent = state.agents?.[agentKey];
    if (!agent?.id) return "agent does not exist";
    const policies = Object.entries(state.policies ?? [])
      .filter(([k]) => k === agentKey)
      .map(([, p]) => ({
        id: p.id,
        principal_type: "agent",
        principal_id: agent.id,
        secret_path_pattern: p.pattern,
        permissions: p.permissions,
        effect: p.effect,
      }));
    return evaluate({
      agent: { id: agent.id, is_active: agent.is_active !== false },
      policies,
      path: SECRET_PATH,
      op: opId,
    }).reason;
  }

  async function probeAll() {
    const cells = [];
    for (const spec of AGENTS) {
      for (const op of OPS) cells.push(await probe(spec.key, op.id));
    }
    markStep("probe");
    return { cells };
  }

  /* ------------------------------------------------------------------ *
   * Step 6 — revoke one agent, independently
   * ------------------------------------------------------------------ */

  async function revoke(agentKey, how = "both") {
    const client = operator();
    const vault = requireVault();
    const spec = agentByKey(agentKey);
    const state = readState();
    const agent = state.agents?.[agentKey];
    if (!agent?.id) throw new Error(`No ${agentKey} agent to revoke.`);
    const done = [];

    if (how === "policy" || how === "both") {
      const policy = state.policies?.[agentKey];
      if (policy?.id) {
        unwrap(
          await log.call(
            {
              method: "access.revoke",
              as: "operator",
              note: `revoke ${spec.label}'s policy ${policy.id}`,
            },
            () => client.access.revoke(vault.id, policy.id),
          ),
          "access.revoke",
        );
        state.policies = { ...state.policies, [agentKey]: { ...policy, revoked_at: new Date().toISOString() } };
        done.push("policy revoked");
      }
    }

    if (how === "identity" || how === "both") {
      unwrap(
        await log.call(
          {
            method: "agents.update",
            as: "operator",
            note: `deactivate ${spec.label}'s identity`,
          },
          () => client.agents.update(agent.id, { is_active: false }),
        ),
        "agents.update",
      );
      state.agents[agentKey].is_active = false;
      done.push("identity deactivated");
    }

    state.revoked = Array.from(new Set([...(state.revoked ?? []), agentKey]));
    writeState(state);
    markStep("revoke");
    return { agent: agentKey, how, done };
  }

  /** Undo step 6, so the demonstration can be run again. */
  async function restore(agentKey) {
    const client = operator();
    const state = readState();
    const agent = state.agents?.[agentKey];
    if (!agent?.id) throw new Error(`No ${agentKey} agent to restore.`);

    await log.call(
      { method: "agents.update", as: "operator", note: `reactivate ${agentKey}` },
      () => client.agents.update(agent.id, { is_active: true }),
    );
    const out = await grant(agentKey);
    const s = readState();
    s.revoked = (s.revoked ?? []).filter((k) => k !== agentKey);
    s.steps = { ...s.steps, revoke: null };
    writeState(s);
    return out;
  }

  /* ------------------------------------------------------------------ *
   * Supporting views
   * ------------------------------------------------------------------ */

  async function auditTrail(limit = 40) {
    const client = operator();
    const vault = readState().vault;
    if (!vault?.id) return { events: [], chain: null };
    const res = await log.call(
      { method: "audit.query", as: "operator", note: "vault audit trail" },
      () => client.audit.query({ resource_id: vault.id, limit }),
    );
    return { events: res.data?.events ?? [], error: res.error?.message ?? null };
  }

  async function liveGrants() {
    const vault = readState().vault;
    if (!vault?.id) return [];
    const res = await log.call(
      { method: "access.listGrants", as: "operator", note: "policies on the vault" },
      () => operator().access.listGrants(vault.id),
    );
    return res.data?.policies ?? [];
  }

  async function snapshot({ refresh = false } = {}) {
    const state = readState();
    const creds = readAgentCreds();
    const op = readOperator();
    let grants = null;
    let secret = null;

    if (refresh && state.vault?.id) {
      grants = await liveGrants();
      const meta = await log.call(
        { method: "secrets.list", as: "operator", note: "shared secret metadata" },
        () => operator().secrets.list(state.vault.id, "twoclaws/"),
      );
      const found = meta.data?.secrets?.find((s) => (s.path ?? s.key) === SECRET_PATH);
      if (found) {
        secret = {
          path: SECRET_PATH,
          present: true,
          version: found.version ?? null,
          updated_at: found.updated_at ?? found.created_at ?? null,
        };
      }
    }

    return {
      mode: "live",
      api_base: API_BASE,
      vault: state.vault,
      secret_path: SECRET_PATH,
      path_pattern: PATH_PATTERN,
      operator: {
        present: Boolean(op),
        source: op?.source ?? null,
        masked: op ? mask(op.api_key) : null,
      },
      agents: AGENTS.map((spec) => {
        const rec = state.agents?.[spec.key] ?? {};
        const policy = state.policies?.[spec.key] ?? null;
        const revoked = (state.revoked ?? []).includes(spec.key);
        const livePolicy = grants?.find(
          (p) => p.principal_type === "agent" && p.principal_id === rec.id,
        );
        return {
          ...spec,
          id: rec.id ?? null,
          agent_name: rec.name ?? spec.name,
          key_masked: rec.key_masked ?? (creds[spec.key] ? mask(creds[spec.key].api_key) : null),
          has_key: Boolean(creds[spec.key]?.api_key),
          is_active: rec.is_active !== false && !revoked,
          revoked,
          policy: revoked ? null : livePolicy
            ? {
                id: livePolicy.id,
                pattern: livePolicy.secret_path_pattern,
                permissions: livePolicy.permissions,
                effect: livePolicy.effect ?? "allow",
              }
            : policy && !policy.revoked_at
              ? policy
              : null,
          grant_summary: rec.id && grants ? describeGrant(grants, rec.id) : null,
        };
      }),
      secret,
      matrix: state.matrix ?? {},
      steps: state.steps ?? {},
      revoked: state.revoked ?? [],
    };
  }

  /** Tear the demonstration down: delete the agents and the shared secret. */
  async function reset({ keepSecret = false } = {}) {
    const client = operator();
    const state = readState();
    const removed = [];

    for (const spec of AGENTS) {
      const rec = state.agents?.[spec.key];
      if (!rec?.id) continue;
      const res = await log.call(
        { method: "agents.delete", as: "operator", note: `delete ${spec.label}` },
        () => client.agents.delete(rec.id),
      );
      if (!res.error) removed.push(spec.name);
    }

    if (!keepSecret && state.vault?.id) {
      await log.call(
        { method: "secrets.delete", as: "operator", note: `delete ${SECRET_PATH}` },
        () => client.secrets.delete(state.vault.id, SECRET_PATH),
      );
    }

    writeState({ ...readState(), agents: {}, policies: {}, revoked: [], matrix: {}, steps: {} });
    return { removed, secret_deleted: !keepSecret };
  }

  return {
    mode: "live",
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
