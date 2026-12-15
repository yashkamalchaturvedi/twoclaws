// The dashboard. Renders whatever the backend reports and never decides a
// permission itself — a cell turns green because a 2xx came back, not because
// the page knows what the policy says.
//
// Two transports, one UI:
//   data-mode="server"  → the local twoclaws server (real vault or --demo)
//   data-mode="static"  → lib/local-api.js, the demo backend running in the tab
//
// The built page ships as "static" so the public URL is a safe fixture demo.
// A `?t=` token in the URL means a real backend is listening — the hosted
// function, or the local server — so the page talks to it instead. No token,
// no credential, no way to reach a vault: that is the point.

const HAS_TOKEN = Boolean(new URL(location.href).searchParams.get("t"));
const MODE = HAS_TOKEN ? "server" : (document.documentElement.dataset.mode ?? "server");

/* ------------------------------------------------------------------ *
 * transport
 * ------------------------------------------------------------------ */

const api = await (MODE === "static"
  ? import("./lib/local-api.js").then((m) => m.createLocalApi())
  : createServerApi());

async function createServerApi() {
  const token = new URL(location.href).searchParams.get("t");
  if (!token) {
    // Built as nodes with a class, not an innerHTML string with a style
    // attribute: this page ships under `style-src 'self'`, which blocks inline
    // styles, so a styled string here would render as unstyled text.
    const p = document.createElement("p");
    p.className = "page-error";
    p.append("This page needs the token the server printed. Open the URL from ");
    const code = document.createElement("code");
    code.textContent = "twoclaws serve";
    p.append(code, " \u2014 the one ending in ");
    const q = document.createElement("code");
    q.textContent = "?t=\u2026";
    p.append(q, ".");
    document.body.replaceChildren(p);
    throw new Error("missing token");
  }
  const hit = async (path, body) => {
    const res = await fetch(`/api/${path}${path.includes("?") ? "&" : "?"}t=${token}`, {
      method: body ? "POST" : "GET",
      headers: body ? { "content-type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) {
      const text = await res.text().catch(() => res.statusText);
      throw new Error(`server said ${res.status}: ${text.slice(0, 200)}`);
    }
    return res.json();
  };
  return {
    state: () => hit("state"),
    step: (step, opts = {}) => hit("step", { step, ...opts }),
    probe: (agent, op) => hit("probe", { agent, op }),
    revoke: (agent, how) => hit("revoke", { agent, how }),
    restore: (agent) => hit("restore", { agent }),
    reset: () => hit("reset", {}),
    audit: () => hit("audit"),
    activity: () => hit("activity"),
  };
}

/* ------------------------------------------------------------------ *
 * element handles
 * ------------------------------------------------------------------ */

const $ = (id) => document.getElementById(id);
const el = {
  where: $("where"),
  badge: $("mode-badge"),
  explainer: $("explainer"),
  steps: $("steps"),
  lanes: $("lanes"),
  matrix: $("matrix"),
  reasons: $("reasons"),
  activity: $("activity"),
  audit: $("audit"),
  tabsNote: $("tabs-note"),
  footNote: $("foot-note"),
  runAll: $("run-all"),
  reset: $("reset"),
  revokeAgent: $("revoke-agent"),
  revokeHow: $("revoke-how"),
  toast: $("toast"),
};

let STEPS = [];
let state = null;
let activity = [];
let busy = new Set();

/* ------------------------------------------------------------------ *
 * helpers
 * ------------------------------------------------------------------ */

const text = (s) => document.createTextNode(s ?? "");

function node(tag, attrs = {}, children = []) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === "dataset") Object.assign(n.dataset, v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of [].concat(children)) {
    if (c === null || c === undefined || c === false) continue;
    n.appendChild(typeof c === "object" ? c : text(c));
  }
  return n;
}

const clear = (n) => {
  while (n.firstChild) n.removeChild(n.firstChild);
};

const clock = (iso) => (iso ? String(iso).slice(11, 19) : "");

/** Shorten a UUID for display. The full value goes in the title attribute. */
const shortId = (id) => (!id ? "\u2014" : id.length <= 13 ? id : `${id.slice(0, 8)}\u2026${id.slice(-4)}`);

function toast(message, ok = false) {
  el.toast.textContent = message;
  el.toast.className = `toast${ok ? " ok" : ""}`;
  el.toast.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (el.toast.hidden = true), ok ? 2600 : 6000);
}

/** Run a backend action, absorb its reply, and keep the UI honest while it runs. */
async function act(key, fn) {
  if (busy.has(key)) return;
  busy.add(key);
  render();
  try {
    const reply = await fn();
    if (reply?.state) state = reply.state;
    if (reply?.activity) activity = reply.activity;
    if (reply?.ok === false) toast(reply.error ?? "that did not work");
    else if (reply?.ok && key !== "audit") toast(describe(key, reply.result), true);
    return reply;
  } catch (err) {
    toast(err?.message ?? String(err));
  } finally {
    busy.delete(key);
    render();
  }
}

function describe(key, result) {
  if (key === "reset") return "torn down";
  if (key?.startsWith("probe:")) {
    const [, agent, op] = key.split(":");
    return `${agent} ${op}: ${result?.status} ${result?.outcome}`;
  }
  if (key === "step:revoke" || key === "revoke") {
    return `${result?.agent}: ${(result?.done ?? []).join(" + ") || "revoked"}`;
  }
  if (key === "step:create-agents") return `${result?.agents?.length ?? 0} identities ready`;
  if (key === "step:configure") return `vault ${result?.vault?.name ?? "ready"}`;
  if (key?.startsWith("step:grant")) {
    return `${(result?.policy?.permissions ?? []).join(" + ")} granted`;
  }
  if (key === "step:probe") return "matrix complete";
  if (key === "restore") return "restored";
  return "done";
}

/* ------------------------------------------------------------------ *
 * render
 * ------------------------------------------------------------------ */

function render() {
  if (!state) return;
  renderHeader();
  renderSteps();
  renderLanes();
  renderMatrix();
  renderActivity();
}

function renderHeader() {
  const demo = state.mode === "demo";
  el.badge.textContent = demo ? "demo data" : "live vault";
  el.badge.className = `badge ${demo ? "demo" : "live"}`;
  el.explainer.hidden = MODE !== "static";

  clear(el.where);
  const bits = [];
  if (state.vault) bits.push(node("div", {}, [node("b", { text: "vault " }), state.vault.name]));
  bits.push(
    node("div", {}, [
      demo ? "no network · nothing stored" : state.api_base ?? "",
    ]),
  );
  for (const b of bits) el.where.appendChild(b);

  el.footNote.textContent = demo
    ? "Demo mode: every identity, policy and key on this page is generated locally and is not a real credential."
    : `Live mode: real calls to ${state.api_base}. Secret values never reach this page.`;
}

function renderSteps() {
  clear(el.steps);
  for (const step of STEPS) {
    const at = state.steps?.[step.id];
    const key = `step:${step.id}`;
    const running = busy.has(key);
    const li = node(
      "li",
      { class: `step${at ? " done" : ""}${running ? " running" : ""}` },
      [
        node("span", { class: "num", text: running ? "" : at ? "✓" : String(step.n) }, [
          running ? node("span", { class: "spin" }) : null,
        ]),
        node("div", {}, [
          node("div", { class: "title", text: step.title }),
          node("div", { class: "detail", text: step.detail }),
          at ? node("div", { class: "when", text: clock(at) }) : null,
        ]),
        node("button", {
          class: "btn tiny",
          text: running ? "…" : at ? "again" : step.button,
          disabled: busy.size > 0,
          onclick: () =>
            act(key, () =>
              api.step(step.id, {
                agent: el.revokeAgent.value,
                how: el.revokeHow.value,
              }),
            ),
        }),
      ],
    );
    el.steps.appendChild(li);
  }
}

function renderLanes() {
  clear(el.lanes);
  const [first, second] = state.agents;
  el.lanes.appendChild(lane(first));
  el.lanes.appendChild(secretCard());
  el.lanes.appendChild(lane(second));
}

function lane(agent) {
  const statusPill = agent.revoked
    ? node("span", { class: "pill off", text: "revoked" })
    : agent.id
      ? node("span", { class: "pill active", text: "active" })
      : node("span", { class: "pill pending", text: "not created" });

  const perms = agent.policy?.permissions?.length
    ? agent.policy.permissions.map((p) => node("span", { class: "perm", text: p }))
    : [node("span", { class: "perm none", text: agent.revoked ? "no policy" : "not granted" })];

  const body = [
      node("div", { class: "lane-head" }, [
        node("div", {}, [
          node("div", { class: "lane-id" }, [
            node("span", { class: "lane-dot" }),
            node("span", { class: "lane-name", text: agent.label }),
          ]),
          node("div", { class: "lane-role", text: agent.role }),
        ]),
        statusPill,
      ]),
      node("p", { class: "lane-blurb", text: agent.blurb }),
      node("div", { class: "perms" }, perms),
      node("dl", { class: "kv" }, [
        node("dt", { text: "agent" }),
        node("dd", { text: agent.agent_name }),
        node("dt", { text: "id" }),
        node("dd", { text: agent.id ?? "—" }),
        node("dt", { text: "key" }),
        node("dd", { text: agent.key_masked ?? "—" }),
        node("dt", { text: "policy" }),
        node("dd", {
          text: agent.policy ? `${agent.policy.id} · ${agent.policy.pattern}` : "none",
        }),
      ]),
      node("div", { class: "probe-list" }, probeRows(agent)),
      agent.revoked
        ? node("button", {
            class: "btn tiny",
            text: "restore this agent",
            disabled: busy.size > 0,
            onclick: () => act("restore", () => api.restore(agent.key)),
          })
        : node("button", {
            class: "btn tiny danger",
            text: `revoke ${agent.label}`,
            disabled: busy.size > 0 || !agent.id,
            onclick: () => act("revoke", () => api.revoke(agent.key, el.revokeHow.value)),
          }),
  ];

  return node(
    "div",
    { class: `lane${agent.revoked ? " revoked" : ""}`, dataset: { agent: agent.key } },
    node("div", { class: "lane-body" }, body),
  );
}

function probeRows(agent) {
  return ["read", "write", "delete"].map((op) => {
    const cell = state.matrix?.[agent.key]?.[op];
    const key = `probe:${agent.key}:${op}`;
    const running = busy.has(key);
    const cls = running ? "busy" : (cell?.outcome ?? "");
    return node("div", { class: `probe ${cls}` }, [
      node("span", { class: "op", text: op }),
      node("span", {
        class: "what",
        text: cell ? cell.call.replace(/^secrets\./, "") : `secrets.${op === "read" ? "get" : op}()`,
      }),
      node("span", {
        class: "code",
        text: running ? "…" : cell ? String(cell.status) : "—",
      }),
      node("button", {
        class: "btn tiny",
        text: "run",
        disabled: busy.size > 0 || !agent.has_key,
        title: agent.has_key ? `call as ${agent.agent_name}` : "create the agents first",
        onclick: () => act(key, () => api.probe(agent.key, op)),
      }),
    ]);
  });
}

function secretCard() {
  const s = state.secret;
  return node("div", { class: "secret" }, [
    node("div", { class: "secret-card" }, [
      node("div", { class: "secret-label", text: "one shared secret" }),
      node("div", { class: "secret-path", text: state.secret_path }),
      node("div", {
        class: "secret-meta",
        text: s?.present
          ? `version ${s.version ?? "?"}${s.masked ? ` · ${s.masked}` : ""}`
          : "not written yet",
      }),
    ]),
    node("p", {
      class: "secret-note",
      text: `Both agents target this exact path. Their policies are scoped to ${state.path_pattern} — the only difference is the permission list.`,
    }),
  ]);
}

function renderMatrix() {
  clear(el.matrix);
  const ops = ["read", "write", "delete"];

  const head = node("tr", {}, [
    node("th", { class: "corner", text: "" }),
    ...ops.map((o) => node("th", { text: o })),
  ]);
  el.matrix.appendChild(node("thead", {}, head));

  const body = node("tbody");
  for (const agent of state.agents) {
    const row = node("tr", {}, [
      node("td", { class: "who", dataset: { agent: agent.key } }, [
        node("span", { class: "who-name" }, [
          node("span", { class: "lane-dot" }),
          text(agent.label + (agent.revoked ? " †" : "")),
        ]),
        node("span", {
          class: "who-sub",
          text: agent.policy ? agent.policy.permissions.join(" + ") : "no policy",
        }),
      ]),
      ...ops.map((op) => {
        const cell = state.matrix?.[agent.key]?.[op];
        if (!cell) {
          return node("td", { class: "cell empty" }, [
            node("div", { class: "verdict-row" }, node("span", { class: "word", text: "not run" })),
            node("div", { class: "code", text: "—" }),
          ]);
        }
        // Status never rides on colour alone: every cell carries a glyph and a word.
        const allowed = cell.outcome === "allowed";
        return node(
          "td",
          { class: `cell ${cell.outcome}`, title: cell.reason ?? cell.message ?? "" },
          [
            node("div", { class: "verdict-row" }, [
              node("span", { class: "glyph", text: allowed ? "✓" : "✗" }),
              node("span", { class: "word", text: allowed ? "allowed" : "denied" }),
            ]),
            node("div", { class: "code", text: `${cell.status} · ${cell.ms}ms` }),
          ],
        );
      }),
    ]);
    body.appendChild(row);
  }
  el.matrix.appendChild(body);

  renderReasons();
}

function renderReasons() {
  clear(el.reasons);
  const ops = ["read", "write", "delete"];
  for (const agent of state.agents) {
    for (const op of ops) {
      const cell = state.matrix?.[agent.key]?.[op];
      if (!cell || cell.outcome === "allowed") continue;
      el.reasons.appendChild(
        node("li", {}, [
          node("span", { class: "st", text: String(cell.status) }),
          node("span", {}, [
            node("b", { text: `${agent.label} ${op}` }),
            text(` — ${cell.reason ?? cell.message ?? "refused"}`),
          ]),
        ]),
      );
    }
  }
  if (state.matrix && Object.keys(state.matrix).length) el.reasons.appendChild(verdict());
}

/** The claim the demonstration is meant to support, checked against the matrix. */
function verdict() {
  const ops = ["read", "write", "delete"];
  const revoked = state.agents.filter((a) => a.revoked);
  if (!revoked.length) {
    const differ = state.agents.some((a) =>
      ops.some(
        (op) =>
          state.matrix?.[a.key]?.[op]?.outcome !==
          state.matrix?.[state.agents.find((b) => b.key !== a.key).key]?.[op]?.outcome,
      ),
    );
    return node("li", {}, [
      node("div", { class: `verdict${differ ? "" : " pending"}` }, [
        node("h3", { text: "Where it stands" }),
        differ
          ? node("span", {}, [
              node("span", { class: "ok", text: "Same secret, different answers." }),
              text(" Two identities, two policies. Revoke one in step 6 to see them come apart."),
            ])
          : text("Run step 5 to probe both agents against the shared secret."),
      ]),
    ]);
  }

  const gone = revoked.every((a) => ops.every((op) => state.matrix?.[a.key]?.[op]?.outcome === "denied"));
  const survivors = state.agents.filter((a) => !a.revoked);
  const alive = survivors.every((a) =>
    (a.policy?.permissions ?? []).every((p) => state.matrix?.[a.key]?.[p]?.outcome === "allowed"),
  );

  return node("li", {}, [
    node("div", { class: `verdict${gone && alive ? "" : " pending"}` }, [
      node("h3", { text: "Independent revocation" }),
      node("div", {}, [
        node("span", { class: gone ? "ok" : "no", text: gone ? "✓" : "✗" }),
        text(` ${revoked.map((a) => a.label).join(", ")} is refused on every operation. `),
      ]),
      node("div", {}, [
        node("span", { class: alive ? "ok" : "no", text: alive ? "✓" : "✗" }),
        text(
          ` ${survivors.map((a) => a.label).join(", ")} still has ${
            survivors
              .map((a) => (a.policy?.permissions ?? []).join(" + "))
              .filter(Boolean)
              .join("; ") || "no policy"
          }. `,
        ),
      ]),
    ]),
  ]);
}

function renderActivity() {
  clear(el.activity);
  if (!activity.length) {
    el.activity.appendChild(
      node("tr", {}, node("td", { class: "empty", colspan: 6, text: "No calls yet. Run a step." })),
    );
  }
  for (const e of activity) {
    el.activity.appendChild(
      node("tr", {}, [
        node("td", { class: "t", text: clock(e.at) }),
        node("td", { class: `st ${e.level}`, text: e.status ? String(e.status) : "—" }),
        node("td", { class: "as", text: e.as ?? "" }),
        node("td", { class: "m", text: e.method }),
        node("td", { class: "n", text: e.note ?? e.message ?? "" }),
        node("td", { class: "sim", text: e.simulated ? "[simulated]" : `${e.ms ?? 0}ms` }),
      ]),
    );
  }
  el.tabsNote.textContent = `${activity.length} call${activity.length === 1 ? "" : "s"} · ${
    state?.mode === "demo" ? "simulated locally" : "real 1Claw API traffic"
  }`;
}

function renderAudit(events, error) {
  clear(el.audit);
  if (error) {
    el.audit.appendChild(node("tr", {}, node("td", { class: "empty", colspan: 5, text: error })));
    return;
  }
  if (!events?.length) {
    el.audit.appendChild(
      node("tr", {}, node("td", { class: "empty", colspan: 5, text: "No audit events yet." })),
    );
    return;
  }
  for (const e of events) {
    const detail = e.details?.reason ?? e.details?.path ?? e.details?.name ?? "";
    el.audit.appendChild(
      node("tr", {}, [
        node("td", { class: "t", text: clock(e.created_at) }),
        node("td", { class: "m", text: e.action }),
        node("td", { class: "as", text: e.actor_type ?? "" }),
        node("td", { class: "n", text: String(e.actor_id ?? "").slice(0, 8) }),
        node("td", { class: "n", text: typeof detail === "string" ? detail : JSON.stringify(detail) }),
      ]),
    );
  }
}

/* ------------------------------------------------------------------ *
 * wiring
 * ------------------------------------------------------------------ */

el.runAll.addEventListener("click", async () => {
  for (const step of STEPS) {
    const reply = await act(`step:${step.id}`, () =>
      api.step(step.id, { agent: el.revokeAgent.value, how: el.revokeHow.value }),
    );
    if (reply?.ok === false) return;
    if (step.id === "revoke") {
      // Re-run the matrix so the revocation is visible rather than asserted.
      await act("step:probe", () => api.step("probe"));
    }
  }
});

el.reset.addEventListener("click", () => {
  if (state?.mode !== "demo" && !confirm("Delete the two twoclaws agents and the shared secret from your vault?")) return;
  act("reset", () => api.reset());
});

const themeBtn = document.getElementById("theme");
themeBtn.addEventListener("click", () => {
  const prefersDark = matchMedia("(prefers-color-scheme: dark)").matches;
  const current = document.documentElement.dataset.theme ?? (prefersDark ? "dark" : "light");
  const next = current === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try {
    localStorage.setItem("twoclaws-theme", next);
  } catch {
    /* private mode: the choice just does not persist */
  }
});

for (const tab of document.querySelectorAll(".tab")) {
  tab.addEventListener("click", async () => {
    for (const t of document.querySelectorAll(".tab")) {
      t.classList.toggle("active", t === tab);
      t.setAttribute("aria-selected", String(t === tab));
    }
    for (const p of document.querySelectorAll(".panel")) {
      p.hidden = p.id !== `panel-${tab.dataset.panel}`;
    }
    if (tab.dataset.panel === "audit") {
      const reply = await act("audit", () => api.audit());
      renderAudit(reply?.result?.events, reply?.result?.error ?? (reply?.ok === false ? reply.error : null));
    }
  });
}

/* ------------------------------------------------------------------ *
 * boot
 * ------------------------------------------------------------------ */

const first = await api.state();
STEPS = first.result?.steps ?? first.steps ?? [];
state = first.state;
activity = first.activity ?? [];

for (const agent of state.agents) {
  el.revokeAgent.appendChild(node("option", { value: agent.key, text: agent.label }));
}

render();
if (first.ok === false) toast(first.error);
