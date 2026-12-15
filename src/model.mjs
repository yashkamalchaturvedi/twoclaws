// The scenario, as data. No `node:` imports — this file also ships to the browser
// for the hosted demo, so both front ends describe the same demonstration.

/** One secret. Both agents are pointed at this exact path; only their policies differ. */
export const SECRET_PATH = "twoclaws/shared/api-key";

/** The glob both policies are scoped to. */
export const PATH_PATTERN = "twoclaws/**";

/** Default vault name, overridable with ONECLAW_VAULT / --vault. */
export const DEFAULT_VAULT = "default";

/**
 * The two agents. Each gets its own 1Claw identity and its own API key —
 * `permissions` is what its policy grants, and the only difference between them.
 */
export const AGENTS = [
  {
    key: "reader",
    name: "twoclaws-reader",
    label: "Reader",
    role: "Read-only agent",
    description: "twoclaws demo: read-only agent",
    permissions: ["read"],
    blurb: "A reporting agent. It needs the key to call an API, and nothing more.",
  },
  {
    key: "writer",
    name: "twoclaws-writer",
    label: "Writer",
    role: "Read + write agent",
    description: "twoclaws demo: read/write agent",
    permissions: ["read", "write"],
    blurb: "A rotation agent. It replaces the key on a schedule, so it also writes.",
  },
];

export const AGENT_KEYS = AGENTS.map((a) => a.key);
export const agentByKey = (key) => AGENTS.find((a) => a.key === key);

/**
 * The three operations each agent is probed with. `delete` is in the matrix on
 * purpose: neither policy grants it, which is how you see that 1Claw permissions
 * are enumerated rather than ranked, with one exception that this project
 * originally got wrong: see CONFERS below.
 */
export const OPS = [
  { id: "read", label: "read", call: "secrets.get", needs: "read" },
  { id: "write", label: "write", call: "secrets.set", needs: "write" },
  { id: "delete", label: "delete", call: "secrets.delete", needs: "delete" },
];

export const OP_IDS = OPS.map((o) => o.id);
export const opById = (id) => OPS.find((o) => o.id === id);

/**
 * What holding a permission actually confers.
 *
 * This project shipped asserting that permissions are enumerated and never
 * ranked, so that `write` could not delete. Running it against a real vault
 * disproved that in one call: an agent granted `read, write` deleted the
 * shared secret and got 204, not 403. `write` is the mutate permission, and
 * deletion is a mutation.
 *
 * The original claim survived 45 passing tests because the mock those tests
 * run against encoded the same wrong assumption — the fixture agreed with the
 * belief that produced it. Only the live API settled it.
 */
export const CONFERS = {
  read: ["read"],
  write: ["write", "delete"],
  delete: ["delete"],
};

/** Does this permission list cover `needs`, implications included? */
export function grants(permissions, needs) {
  return (permissions ?? []).some((p) => (CONFERS[p] ?? [p]).includes(needs));
}

/** The status 1Claw returns when an operation is allowed. */
export const OK_STATUS = { read: 200, write: 201, delete: 204 };

/** What the demonstration should produce, used by the UI and by the tests. */
export function expectedOutcome(agentKey, opId, { revoked = [] } = {}) {
  if (revoked.includes(agentKey)) return "denied";
  const agent = agentByKey(agentKey);
  if (!agent) return "denied";
  return grants(agent.permissions, opById(opId).needs) ? "allowed" : "denied";
}

/** The six steps of the demonstration, in order. */
export const STEPS = [
  {
    n: 1,
    id: "configure",
    title: "Configure 1Claw",
    detail:
      "Authenticate as the human operator, pick the vault, and write one secret for both agents to share.",
    button: "Configure",
  },
  {
    n: 2,
    id: "create-agents",
    title: "Create two agents with separate identities",
    detail:
      "Two agent records, two agent IDs, two API keys. Neither can present the other's credential.",
    button: "Create agents",
  },
  {
    n: 3,
    id: "grant-read",
    title: "Give the first agent read-only access",
    detail: `A policy on ${PATH_PATTERN} granting read, and only read, to the Reader.`,
    button: "Grant read",
  },
  {
    n: 4,
    id: "grant-write",
    title: "Give the second agent write access",
    detail: `A policy on the same ${PATH_PATTERN} granting read and write to the Writer.`,
    button: "Grant write",
  },
  {
    n: 5,
    id: "probe",
    title: "Test both against the same secret",
    detail:
      "Each agent attempts read, write and delete on the shared path, authenticated with its own key. The vault decides.",
    button: "Run the matrix",
  },
  {
    n: 6,
    id: "revoke",
    title: "Revoke one agent; the other keeps working",
    detail:
      "Revoke the Reader's policy and deactivate its identity, then re-run the matrix. The Writer is untouched.",
    button: "Revoke Reader",
  },
];

export const stepById = (id) => STEPS.find((s) => s.id === id);

/** Mask a credential for display. Never show more than the type prefix. */
export function mask(value, keep = 7) {
  if (!value) return "—";
  const head = value.slice(0, keep);
  return `${head}${"•".repeat(Math.max(8, Math.min(20, value.length - keep)))}`;
}

/** Shorten a UUID for display without losing its usefulness as a handle. */
export function shortId(id) {
  if (!id) return "—";
  return id.length <= 13 ? id : `${id.slice(0, 8)}…${id.slice(-4)}`;
}

/**
 * Does a glob like "twoclaws/**" cover this path? Mirrors the vault's own
 * matching closely enough for the demo backend; in live mode the server decides.
 */
export function pathMatches(pattern, path) {
  const rx = new RegExp(
    "^" +
      pattern
        .split("**")
        .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\\\*/g, "[^/]*"))
        .join(".*") +
      "$",
  );
  return rx.test(path);
}
