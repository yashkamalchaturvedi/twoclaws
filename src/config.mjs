// Runtime configuration: API base URL, vault name, and the operator credential.

import { readOperator } from "./store.mjs";
import { DEFAULT_VAULT } from "./model.mjs";

export const API_BASE = process.env.ONECLAW_API_URL ?? "https://api.1claw.co";

export function vaultName(override) {
  return override ?? process.env.ONECLAW_VAULT ?? DEFAULT_VAULT;
}

/**
 * The human operator's credential. Steps 1–4 and 6 are human-only operations in
 * 1Claw (creating agents, writing policies, deactivating identities), which is
 * the point: an agent cannot widen its own access.
 */
export function requireOperator() {
  const op = readOperator();
  if (!op) {
    const err = new Error(
      "No 1Claw operator credential. Set ONECLAW_API_KEY=1ck_… or run `twoclaws login`.",
    );
    err.code = "NO_OPERATOR";
    throw err;
  }
  return op;
}

export function hasOperator() {
  return readOperator() !== null;
}
