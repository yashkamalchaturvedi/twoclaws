// A small stand-in for the 1Claw API, enough to drive src/live.mjs end to end.
//
// It enforces access with the same evaluator the demo backend uses, so when
// live.mjs probes as an agent the 403 comes back over HTTP from "the server" —
// which is the behaviour under test. It is not a 1Claw emulator and does not
// try to be; it implements only the routes this project calls.

import { createServer } from "node:http";
import { randomUUID } from "node:crypto";

import { evaluate } from "../src/policy.mjs";

const b64url = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
const jwt = (payload) =>
  `${b64url({ alg: "none", typ: "JWT" })}.${b64url({
    ...payload,
    exp: Math.floor(Date.now() / 1000) + 3600,
  })}.sig`;

export async function startMock1Claw() {
  const state = {
    vaults: [],
    agents: new Map(), // id -> { id, name, is_active, api_key, ... }
    policies: [], // 1Claw-shaped policy records
    secrets: new Map(), // path -> { id, path, value, version, metadata, created_at }
    audit: [],
    calls: [], // every request, for assertions
  };

  const OPERATOR_KEY = "1ck_mock_operator";

  const audit = (action, actor_id, actor_type, details) =>
    state.audit.unshift({
      id: randomUUID(),
      action,
      actor_id,
      actor_type,
      resource_type: "secret",
      resource_id: state.vaults[0]?.id ?? "",
      org_id: "org_mock",
      details,
      created_at: new Date().toISOString(),
    });

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://mock");
    const path = url.pathname;
    let body = {};
    if (req.method !== "GET" && req.method !== "DELETE") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      if (chunks.length) {
        try {
          body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        } catch {
          body = {};
        }
      }
    }

    const send = (code, payload) => {
      state.calls.push({ method: req.method, path, status: code });
      res.writeHead(code, { "content-type": "application/json" });
      res.end(payload === undefined ? "" : JSON.stringify(payload));
    };

    /* ---- auth ---- */

    if (path === "/v1/auth/api-key-token") {
      if (body.api_key !== OPERATOR_KEY) return send(401, { detail: "bad operator key" });
      return send(200, { access_token: jwt({ sub: "operator", typ: "user" }) });
    }

    if (path === "/v1/auth/agent-token") {
      const agent = [...state.agents.values()].find((a) => a.api_key === body.api_key);
      if (!agent) return send(401, { detail: "unknown agent key" });
      if (!agent.is_active) return send(401, { detail: "agent is deactivated" });
      return send(200, { access_token: jwt({ sub: agent.id, typ: "agent" }) });
    }

    /* ---- who is calling ---- */

    const bearer = (req.headers.authorization ?? "").replace(/^Bearer\s+/i, "");
    let caller = null;
    try {
      caller = JSON.parse(Buffer.from(bearer.split(".")[1], "base64url").toString("utf8"));
    } catch {
      return send(401, { detail: "no token" });
    }
    if (!caller?.sub) return send(401, { detail: "no token" });
    const callerAgent = caller.typ === "agent" ? state.agents.get(caller.sub) : null;
    if (caller.typ === "agent" && !callerAgent?.is_active) {
      return send(401, { detail: "agent is deactivated" });
    }
    const isOperator = caller.typ === "user";

    /* ---- vaults ---- */

    if (path === "/v1/vaults" && req.method === "GET") {
      return send(200, { vaults: state.vaults });
    }
    if (path === "/v1/vaults" && req.method === "POST") {
      const v = { id: randomUUID(), name: body.name, description: body.description ?? "" };
      state.vaults.push(v);
      return send(201, v);
    }

    /* ---- agents (human-only, as in 1Claw) ---- */

    if (path === "/v1/agents" && req.method === "POST") {
      if (!isOperator) return send(403, { detail: "agents cannot create agents" });
      const agent = {
        id: randomUUID(),
        name: body.name,
        description: body.description ?? "",
        auth_method: "api_key",
        scopes: [],
        is_active: true,
        intents_api_enabled: false,
        shroud_enabled: false,
        vault_ids: body.vault_ids ?? [],
        created_at: new Date().toISOString(),
      };
      const api_key = `ocv_mock_${randomUUID().replace(/-/g, "")}`;
      state.agents.set(agent.id, { ...agent, api_key });
      audit("agent.create", "operator", "user", { name: agent.name });
      return send(201, { agent, api_key });
    }

    const agentMatch = path.match(/^\/v1\/agents\/([^/]+)$/);
    if (agentMatch) {
      const agent = state.agents.get(agentMatch[1]);
      if (!agent) return send(404, { detail: "no such agent" });
      if (req.method === "GET") return send(200, strip(agent));
      if (req.method === "PATCH") {
        if (!isOperator) return send(403, { detail: "agents cannot update agents" });
        Object.assign(agent, body);
        audit(body.is_active === false ? "agent.deactivate" : "agent.update", "operator", "user", {
          agent_id: agent.id,
        });
        return send(200, strip(agent));
      }
      if (req.method === "DELETE") {
        if (!isOperator) return send(403, { detail: "agents cannot delete agents" });
        state.agents.delete(agent.id);
        state.policies = state.policies.filter((p) => p.principal_id !== agent.id);
        return send(204);
      }
    }

    /* ---- policies (human-only) ---- */

    const policyList = path.match(/^\/v1\/vaults\/([^/]+)\/policies$/);
    if (policyList) {
      if (req.method === "GET") {
        return send(200, { policies: state.policies.filter((p) => p.vault_id === policyList[1]) });
      }
      if (req.method === "POST") {
        if (!isOperator) return send(403, { detail: "agents cannot write policies" });
        const policy = {
          id: randomUUID(),
          vault_id: policyList[1],
          secret_path_pattern: body.secret_path_pattern,
          principal_type: body.principal_type,
          principal_id: body.principal_id,
          permissions: body.permissions,
          conditions: body.conditions ?? {},
          effect: body.effect ?? "allow",
          priority: body.priority ?? 0,
          created_by: "operator",
          created_by_type: "user",
          created_at: new Date().toISOString(),
        };
        state.policies.push(policy);
        audit("policy.create", "operator", "user", {
          principal: policy.principal_id,
          permissions: policy.permissions,
        });
        return send(201, policy);
      }
    }

    const policyOne = path.match(/^\/v1\/vaults\/([^/]+)\/policies\/([^/]+)$/);
    if (policyOne && req.method === "DELETE") {
      if (!isOperator) return send(403, { detail: "agents cannot revoke policies" });
      const before = state.policies.length;
      state.policies = state.policies.filter((p) => p.id !== policyOne[2]);
      if (state.policies.length === before) return send(404, { detail: "no such policy" });
      audit("policy.revoke", "operator", "user", { policy_id: policyOne[2] });
      return send(204);
    }

    /* ---- secrets (policy-enforced for agents) ---- */

    const secretsList = path.match(/^\/v1\/vaults\/([^/]+)\/secrets$/);
    if (secretsList && req.method === "GET") {
      const prefix = url.searchParams.get("prefix") ?? "";
      const secrets = [...state.secrets.values()]
        .filter((s) => s.path.startsWith(prefix))
        .map(({ value, ...meta }) => meta);
      return send(200, { secrets });
    }

    const secretOne = path.match(/^\/v1\/vaults\/([^/]+)\/secrets\/(.+)$/);
    if (secretOne) {
      const key = decodeURIComponent(secretOne[2]);
      const op = req.method === "GET" ? "read" : req.method === "PUT" ? "write" : "delete";

      if (!isOperator) {
        const verdict = evaluate({
          agent: { id: callerAgent.id, is_active: callerAgent.is_active },
          policies: state.policies,
          path: key,
          op,
        });
        audit(`secret.${op}`, callerAgent.id, "agent", {
          path: key,
          decision: verdict.allow ? "allow" : "deny",
          reason: verdict.reason,
        });
        if (!verdict.allow) return send(verdict.status, { detail: verdict.reason });
      }

      if (req.method === "GET") {
        const s = state.secrets.get(key);
        if (!s) return send(404, { detail: "no such secret" });
        return send(200, { ...s, created_by: "operator" });
      }
      if (req.method === "PUT") {
        const prior = state.secrets.get(key);
        const next = {
          id: prior?.id ?? randomUUID(),
          path: key,
          type: body.type ?? "generic",
          value: body.value,
          version: (prior?.version ?? 0) + 1,
          metadata: body.metadata ?? prior?.metadata ?? {},
          created_at: prior?.created_at ?? new Date().toISOString(),
        };
        state.secrets.set(key, next);
        const { value, ...meta } = next;
        return send(200, meta);
      }
      if (req.method === "DELETE") {
        state.secrets.delete(key);
        return send(204);
      }
    }

    /* ---- audit ---- */

    if (path === "/v1/audit/events" && req.method === "GET") {
      const limit = Number(url.searchParams.get("limit")) || 50;
      return send(200, { events: state.audit.slice(0, limit), count: state.audit.length });
    }

    return send(404, { detail: `mock has no route for ${req.method} ${path}` });
  });

  const strip = ({ api_key, ...rest }) => rest;

  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  const { port } = server.address();

  return {
    state,
    operatorKey: OPERATOR_KEY,
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise((done) => server.close(done)),
  };
}
