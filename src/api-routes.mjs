// The HTTP surface of the dashboard, in one place.
//
// Both transports call this: `src/server.mjs` for the local server and
// `netlify/functions/api.mjs` for the hosted one. Keeping the switch here is
// deliberate — this project already shipped a bug because a second
// implementation of the same rule was free to disagree with the first.
//
// Returns `{ status, body }`. It never touches a socket, so it is testable
// and reusable without one.

import { STEPS, stepById } from "./model.mjs";

const STEP_ACTIONS = {
  configure: (b) => b.configure(),
  "create-agents": (b) => b.createAgents(),
  "grant-read": (b) => b.grant("reader"),
  "grant-write": (b) => b.grant("writer"),
  probe: (b) => b.probeAll(),
  revoke: (b, body) => b.revoke(body.agent ?? "reader", body.how ?? "both"),
};

export async function handleApi({ backend, method, route, body = {}, n }) {
  const ok = (status, payload) => ({ status, body: payload });

  const wrap = async (fn) => {
    try {
      return ok(200, {
        ok: true,
        result: await fn(),
        state: await backend.snapshot(),
        activity: backend.log.list(60),
      });
    } catch (err) {
      // 200 with ok:false — a denied probe is a result, not a transport error.
      return ok(200, {
        ok: false,
        error: err?.message ?? String(err),
        code: err?.code ?? null,
        state: await backend.snapshot().catch(() => null),
        activity: backend.log.list(60),
      });
    }
  };

  switch (`${method} ${route}`) {
    case "GET state":
      return wrap(() => ({ steps: STEPS }));

    case "GET activity":
      return ok(200, { ok: true, activity: backend.log.list(Number(n) || 60) });

    case "GET audit":
      return wrap(() => backend.auditTrail(Number(n) || 40));

    case "POST step": {
      const step = stepById(body.step);
      if (!step) return ok(400, { ok: false, error: `unknown step "${body.step}"` });
      const action = STEP_ACTIONS[step.id];
      if (!action) return ok(400, { ok: false, error: `step "${step.id}" has no action` });
      return wrap(() => action(backend, body));
    }

    case "POST probe":
      return wrap(() => backend.probe(body.agent, body.op));

    case "POST revoke":
      return wrap(() => backend.revoke(body.agent ?? "reader", body.how ?? "both"));

    case "POST restore":
      return wrap(() => backend.restore(body.agent ?? "reader"));

    case "POST reset":
      return wrap(() => backend.reset({ keepSecret: Boolean(body.keepSecret) }));

    default:
      return ok(404, { ok: false, error: `no route for ${method} /api/${route}` });
  }
}
