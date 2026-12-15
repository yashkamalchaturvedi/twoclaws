// The hosted API. Same routes as the local server, same backend, same rules —
// the only difference is where the operator credential comes from.
//
// WHY THIS EXISTS. A static page cannot hold an operator key: shipping one to
// the browser hands every visitor the vault. So the key lives here, in the
// function's environment, and the browser gets only statuses and masked ids —
// exactly the arrangement `src/server.mjs` uses locally.
//
// ACCESS. This endpoint can create agents, write policies and delete secrets,
// so it is NOT public. It requires TWOCLAWS_TOKEN, and the page only switches
// out of demo mode when that token is in the URL. A visitor without it gets
// the fixture demo, which is what twoclaws.netlify.app should be.
//
// STATE. Serverless has no durable disk, so run state and the agents' own API
// keys are kept as secrets in 1Claw itself — the thing is a secret manager.
// They sit under `twoclaws-internal/`, deliberately OUTSIDE the `twoclaws/**`
// pattern the demo's policies grant on: were they inside it, the Writer agent
// would hold write access to the credentials of both agents, including the
// Reader's, and could grant itself the Reader's identity. That would quietly
// destroy the property this whole demonstration exists to show.

import { createClient } from "@1claw/sdk";
import { mkdirSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { timingSafeEqual } from "node:crypto";

// ONE home per process, fixed before anything imports store.mjs.
//
// store.mjs resolves TWOCLAWS_HOME at module-load time and caches it. A fresh
// temp dir per invocation therefore desynchronises the two halves of this
// function: the backend keeps writing to the dir from the first invocation
// while the flush reads the newest one, so the agents' credentials never
// reach the vault and every later invocation starts blind. Same directory
// every time, rehydrated from the vault on each request.
const HOME = join(tmpdir(), "twoclaws-home");
mkdirSync(HOME, { recursive: true });
process.env.TWOCLAWS_HOME = HOME;

const API_BASE = process.env.ONECLAW_API_URL ?? "https://api.1claw.co";
const VAULT = process.env.TWOCLAWS_VAULT ?? "twoclaws";
const STATE_PATH = "twoclaws-internal/state";
const CREDS_PATH = "twoclaws-internal/creds";

const json = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });

/** Constant-time compare, so the token can't be guessed a byte at a time. */
function tokenOk(given) {
  const want = process.env.TWOCLAWS_TOKEN ?? "";
  if (!want || !given) return false;
  const a = Buffer.from(given);
  const b = Buffer.from(want);
  return a.length === b.length && timingSafeEqual(a, b);
}

async function vaultId(client) {
  const res = await client.vault.list();
  if (res.error) throw new Error(`vault.list: ${res.error.message}`);
  const list = res.data?.vaults ?? res.data ?? [];
  const found = list.find((v) => v.name === VAULT);
  if (!found) throw new Error(`no vault named "${VAULT}"`);
  return found.id;
}

/** Read a JSON secret, or null when it isn't there yet. */
async function readJsonSecret(client, vid, path) {
  const res = await client.secrets.get(vid, path);
  if (res.error) return null;
  const raw = res.data?.value ?? res.data?.secret?.value;
  try {
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export default async (req) => {
  const url = new URL(req.url);
  const route = url.pathname.replace(/^\/(?:\.netlify\/functions\/api|api)\/?/, "");

  if (!tokenOk(url.searchParams.get("t"))) {
    return json(401, { ok: false, error: "bad or missing token" });
  }
  const operatorKey = process.env.ONECLAW_API_KEY;
  if (!operatorKey) {
    return json(500, { ok: false, error: "ONECLAW_API_KEY is not set on this deploy" });
  }

  const home = HOME;
  const client = createClient({ baseUrl: API_BASE, apiKey: operatorKey });
  const vid = await vaultId(client);

  // --- hydrate: vault -> /tmp, so the unchanged fs-backed store just works ---
  const state = await readJsonSecret(client, vid, STATE_PATH);
  const creds = await readJsonSecret(client, vid, CREDS_PATH);
  writeFileSync(join(home, "operator.json"), JSON.stringify({ api_key: operatorKey }), { mode: 0o600 });
  if (state) writeFileSync(join(home, "state.json"), JSON.stringify(state), { mode: 0o600 });
  if (creds) writeFileSync(join(home, "agents.json"), JSON.stringify(creds), { mode: 0o600 });

  const [{ createLiveBackend }, { handleApi }] = await Promise.all([
    import("../../src/live.mjs"),
    import("../../src/api-routes.mjs"),
  ]);

  const backend = createLiveBackend({ vault: VAULT });
  const body = req.method === "POST" ? await req.json().catch(() => ({})) : {};
  const result = await handleApi({
    backend,
    method: req.method,
    route,
    body,
    n: url.searchParams.get("n"),
  });

  // --- flush: /tmp -> vault, so the next invocation resumes where this left off ---
  for (const [file, path] of [["state.json", STATE_PATH], ["agents.json", CREDS_PATH]]) {
    const f = join(home, file);
    if (!existsSync(f)) continue;
    const res = await client.secrets.set(vid, path, readFileSync(f, "utf8"));
    if (res.error) console.error(`flush ${path}: ${res.error.message}`);
  }

  return json(result.status, result.body);
};

export const config = { path: ["/api/*", "/.netlify/functions/api/*"] };
