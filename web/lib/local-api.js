// Static mode. The demo backend runs inside the tab and this module answers the
// same routes the local server does, so `web/app.js` is byte-identical in both
// places and cannot grow a behaviour that only exists in one of them.
//
// Nothing here opens a socket. There is no credential on the page to protect,
// because every identity and key in demo mode is generated locally.

import { STEPS } from "./vendor/model.mjs";
import { createDemoBackend } from "./vendor/demo.mjs";

export async function createLocalApi() {
  const backend = createDemoBackend();

  const wrap = async (fn) => {
    try {
      const result = await fn();
      return {
        ok: true,
        result,
        state: await backend.snapshot(),
        activity: backend.log.list(60),
      };
    } catch (err) {
      return {
        ok: false,
        error: err?.message ?? String(err),
        code: err?.code ?? null,
        state: await backend.snapshot(),
        activity: backend.log.list(60),
      };
    }
  };

  const actions = {
    configure: () => backend.configure(),
    "create-agents": () => backend.createAgents(),
    "grant-read": () => backend.grant("reader"),
    "grant-write": () => backend.grant("writer"),
    probe: () => backend.probeAll(),
  };

  return {
    state: () => wrap(() => ({ steps: STEPS })),
    step: (step, opts = {}) =>
      wrap(() => {
        if (step === "revoke") return backend.revoke(opts.agent ?? "reader", opts.how ?? "both");
        const fn = actions[step];
        if (!fn) throw new Error(`unknown step "${step}"`);
        return fn();
      }),
    probe: (agent, op) => wrap(() => backend.probe(agent, op)),
    revoke: (agent, how) => wrap(() => backend.revoke(agent, how)),
    restore: (agent) => wrap(() => backend.restore(agent)),
    reset: () => wrap(() => backend.reset()),
    audit: () => wrap(() => backend.auditTrail(40)),
    activity: async () => ({ ok: true, activity: backend.log.list(60) }),
  };
}
