// Where twoclaws keeps things on disk.
//
//   .twoclaws/operator.json   the human's 1Claw API key      (0600)
//   .twoclaws/agents.json     the two agents' API keys        (0600)
//   .twoclaws/state.json      agent IDs, policy IDs, vault ID (no secrets)
//
// The whole directory is gitignored. Credential files are written at 0600 and
// their values are only ever returned to code in this process — never logged,
// never sent to the browser, never printed except masked.

import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
export const ROOT = resolve(here, "..");
export const HOME = process.env.TWOCLAWS_HOME ?? join(ROOT, ".twoclaws");

const OPERATOR = () => join(HOME, "operator.json");
const AGENTS = () => join(HOME, "agents.json");
const STATE = () => join(HOME, "state.json");

function ensureHome() {
  if (!existsSync(HOME)) mkdirSync(HOME, { recursive: true, mode: 0o700 });
  else
    try {
      chmodSync(HOME, 0o700);
    } catch {
      /* not fatal */
    }
  return HOME;
}

function readJson(path, fallback) {
  if (!existsSync(path)) return fallback;
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return fallback;
  }
}

function writePrivate(path, value) {
  ensureHome();
  writeFileSync(path, JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
  try {
    chmodSync(path, 0o600);
  } catch {
    /* not fatal */
  }
}

/* ---------- operator credential (the human) ---------- */

export function readOperator() {
  if (process.env.ONECLAW_API_KEY) {
    return { api_key: process.env.ONECLAW_API_KEY, source: "ONECLAW_API_KEY" };
  }
  const stored = readJson(OPERATOR(), null);
  if (stored?.api_key) return { ...stored, source: OPERATOR() };
  return null;
}

export function writeOperator(apiKey) {
  writePrivate(OPERATOR(), { api_key: apiKey, saved_at: new Date().toISOString() });
  return OPERATOR();
}

/* ---------- agent credentials ---------- */

/**
 * Agent credentials, from `.twoclaws/agents.json` or the environment.
 *
 * The environment path exists for identities that were created outside this
 * tool: 1Claw shows an agent's key exactly once, so an agent made in the
 * dashboard can never be read back. Supplying it as
 * `TWOCLAWS_READER_KEY` / `TWOCLAWS_READER_ID` (and the WRITER pair) lets the
 * demo drive an identity it did not create, without the key being written to
 * disk or printed. The environment wins over the stored file.
 */
export function readAgentCreds() {
  const creds = readJson(AGENTS(), {});
  for (const key of ["reader", "writer"]) {
    const id = process.env[`TWOCLAWS_${key.toUpperCase()}_ID`];
    const apiKey = process.env[`TWOCLAWS_${key.toUpperCase()}_KEY`];
    if (id && apiKey) {
      creds[key] = { agent_id: id, api_key: apiKey, source: "env" };
    }
  }
  return creds;
}

export function writeAgentCred(key, { agent_id, api_key }) {
  const all = readAgentCreds();
  all[key] = { agent_id, api_key, created_at: new Date().toISOString() };
  writePrivate(AGENTS(), all);
}

/* ---------- state (safe to read, safe to show) ---------- */

export const EMPTY_STATE = {
  mode: "live",
  vault: null,
  secret_path: null,
  agents: {},
  policies: {},
  revoked: [],
  steps: {},
};

export function readState() {
  return { ...EMPTY_STATE, ...readJson(STATE(), {}) };
}

export function writeState(next) {
  ensureHome();
  writeFileSync(STATE(), JSON.stringify(next, null, 2) + "\n", { mode: 0o600 });
  return next;
}

export function patchState(patch) {
  return writeState({ ...readState(), ...patch });
}

export function markStep(id, value = true) {
  const s = readState();
  s.steps = { ...s.steps, [id]: value ? new Date().toISOString() : null };
  return writeState(s);
}

/* ---------- housekeeping ---------- */

export function forgetLocalState() {
  for (const p of [AGENTS(), STATE()]) if (existsSync(p)) rmSync(p);
}

/** Permissions audit for `twoclaws doctor`. */
export function fileModes() {
  const out = [];
  for (const [label, path] of [
    ["home", HOME],
    ["operator", OPERATOR()],
    ["agents", AGENTS()],
    ["state", STATE()],
  ]) {
    if (!existsSync(path)) {
      out.push({ label, path, present: false });
      continue;
    }
    const mode = statSync(path).mode & 0o777;
    const want = label === "home" ? 0o700 : 0o600;
    out.push({ label, path, present: true, mode, ok: mode === want, want });
  }
  return out;
}
