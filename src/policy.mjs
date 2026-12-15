// A small policy evaluator. No `node:` imports — it ships to the browser too.
//
// In LIVE mode the 1Claw vault is the only thing that decides whether a call is
// allowed; this file never gates a live request. It is used for two things:
//   1. demo mode, where there is no vault, so something has to decide;
//   2. explaining a live decision after the fact ("no policy covers this path").
// Keeping one evaluator for both means the demo cannot drift from the story the
// live run tells.

import { OK_STATUS, grants, pathMatches } from "./model.mjs";

/**
 * Evaluate `op` on `path` for an agent against a set of 1Claw-shaped policies.
 * Follows the vault's own ordering: an inactive identity fails before policy is
 * considered, explicit deny beats allow, higher priority wins, and an absent
 * grant is a denial rather than a default-allow.
 *
 * @returns {{allow: boolean, status: number, reason: string, policyId: string|null}}
 */
export function evaluate({ agent, policies, path, op, now = new Date() }) {
  if (!agent) {
    return { allow: false, status: 401, reason: "no such agent", policyId: null };
  }
  if (agent.is_active === false) {
    return {
      allow: false,
      status: 401,
      reason: "agent identity is deactivated",
      policyId: null,
    };
  }

  const candidates = (policies ?? []).filter(
    (p) =>
      p.principal_type === "agent" &&
      p.principal_id === agent.id &&
      pathMatches(p.secret_path_pattern, path) &&
      !isExpired(p, now),
  );

  if (candidates.length === 0) {
    return {
      allow: false,
      status: 403,
      reason: `no policy grants this agent anything on ${path}`,
      policyId: null,
    };
  }

  // `grants` rather than `includes`: write confers delete. See CONFERS.
  const covering = candidates.filter((p) => grants(p.permissions, op));

  const denies = covering.filter((p) => (p.effect ?? "allow") === "deny");
  const allows = covering.filter((p) => (p.effect ?? "allow") === "allow");

  if (denies.length && !outranks(allows, denies)) {
    const p = highest(denies);
    return {
      allow: false,
      status: 403,
      reason: `policy explicitly denies ${op}`,
      policyId: p.id,
    };
  }

  if (allows.length) {
    const p = highest(allows);
    return {
      allow: true,
      status: OK_STATUS[op] ?? 200,
      reason: `policy grants ${(p.permissions ?? []).join(", ")} on ${p.secret_path_pattern}`,
      policyId: p.id,
    };
  }

  const nearest = highest(candidates);
  return {
    allow: false,
    status: 403,
    reason: `policy grants ${(nearest.permissions ?? []).join(", ")} on ${
      nearest.secret_path_pattern
    } — not ${op}`,
    policyId: nearest.id,
  };
}

function isExpired(policy, now) {
  return Boolean(policy.expires_at) && new Date(policy.expires_at) <= now;
}

function highest(list) {
  return list.reduce((best, p) => ((p.priority ?? 0) > (best.priority ?? 0) ? p : best), list[0]);
}

function outranks(allows, denies) {
  if (!allows.length) return false;
  return (highest(allows).priority ?? 0) > (highest(denies).priority ?? 0);
}

/** Human-readable summary of what a policy set gives one agent. */
export function describeGrant(policies, agentId) {
  const mine = (policies ?? []).filter(
    (p) => p.principal_type === "agent" && p.principal_id === agentId,
  );
  if (!mine.length) return "no policy";
  return mine
    .map(
      (p) =>
        `${(p.effect ?? "allow") === "deny" ? "deny " : ""}${(p.permissions ?? []).join("+")} on ${
          p.secret_path_pattern
        }`,
    )
    .join("; ");
}
