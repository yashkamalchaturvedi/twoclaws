#!/usr/bin/env node
// twoclaws — two agents, two policies, one secret.
//
// Every command runs the same six steps as the dashboard, against the same
// backend. `--demo` swaps the real vault for an in-memory fixture.

import { createInterface } from "node:readline";
import { createLiveBackend } from "../src/live.mjs";
import { createDemoBackend } from "../src/demo.mjs";
import { startServer } from "../src/server.mjs";
import { hasOperator } from "../src/config.mjs";
import { AGENTS, OPS, PATH_PATTERN, SECRET_PATH, STEPS, shortId } from "../src/model.mjs";
import { fileModes, forgetLocalState, writeOperator } from "../src/store.mjs";
import {
  bold,
  cyan,
  cross,
  dim,
  grey,
  green,
  heading,
  red,
  renderActivity,
  renderMatrix,
  renderReasons,
  renderSteps,
  tick,
  yellow,
} from "../src/render.mjs";

const argv = process.argv.slice(2);
const command = argv.find((a) => !a.startsWith("-")) ?? "help";
const flag = (name) => argv.includes(`--${name}`);
const value = (name, fallback) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : fallback;
};
const positional = argv.filter((a) => !a.startsWith("--"));

const DEMO = flag("demo");

function backend() {
  if (DEMO) return createDemoBackend();
  if (!hasOperator()) {
    console.error(
      `\n  ${red("No 1Claw credential.")}\n\n  Either set an operator key:\n\n      ${cyan(
        "export ONECLAW_API_KEY=1ck_…",
      )}\n\n  or store one:  ${cyan("twoclaws login")}\n  or run without a vault at all:  ${cyan(
        "twoclaws run --demo",
      )}\n`,
    );
    process.exit(2);
  }
  return createLiveBackend({ vault: value("vault") });
}

function banner(b) {
  const where = DEMO ? yellow("demo data · no vault, no credentials") : grey("live 1Claw vault");
  console.log(`\n  ${bold("twoclaws")}  ${grey("two agents, two policies")}   ${where}`);
}

async function show(b, { refresh = true } = {}) {
  const state = await b.snapshot({ refresh });
  console.log(heading("Steps"));
  console.log(renderSteps(state));
  console.log(heading(`Access matrix · ${SECRET_PATH}`));
  console.log(renderMatrix(state));
  const reasons = renderReasons(state);
  if (reasons) {
    console.log(heading("Why each refusal"));
    console.log(reasons);
  }
  return state;
}

async function runStep(b, step, opts = {}) {
  process.stdout.write(`  ${grey(`${step.n}.`)} ${step.title} ${grey("…")}`);
  try {
    const result = await dispatch(b, step.id, opts);
    process.stdout.write(`\r  ${tick()} ${step.n}. ${step.title}${" ".repeat(12)}\n`);
    if (step.id === "configure" && result?.vault) {
      console.log(grey(`      vault ${result.vault.name} ${shortId(result.vault.id)}  secret ${SECRET_PATH}`));
    }
    if (step.id === "create-agents") {
      for (const a of result.agents ?? []) {
        console.log(grey(`      ${a.name.padEnd(18)} ${shortId(a.id)}  key ${a.key_masked ?? "stored"}`));
      }
    }
    if (step.id === "grant-read" || step.id === "grant-write") {
      const p = result.policy;
      console.log(grey(`      policy ${shortId(p.id)}  ${(p.permissions ?? []).join(" + ")} on ${p.pattern ?? p.secret_path_pattern}`));
    }
    if (step.id === "revoke") {
      console.log(grey(`      ${(result.done ?? []).join(", ")}`));
    }
    return result;
  } catch (err) {
    process.stdout.write(`\r  ${cross()} ${step.n}. ${step.title}${" ".repeat(12)}\n`);
    console.log(`      ${red(err.message)}`);
    throw err;
  }
}

function dispatch(b, id, opts = {}) {
  switch (id) {
    case "configure":
      return b.configure();
    case "create-agents":
      return b.createAgents();
    case "grant-read":
      return b.grant("reader");
    case "grant-write":
      return b.grant("writer");
    case "probe":
      return b.probeAll();
    case "revoke":
      return b.revoke(opts.agent ?? "reader", opts.how ?? "both");
    default:
      throw new Error(`unknown step ${id}`);
  }
}

async function cmdRun() {
  const b = backend();
  banner(b);
  const target = value("revoke", "reader");
  const how = value("how", "both");

  console.log(heading("Setting up"));
  for (const step of STEPS.filter((s) => s.n <= 4)) await runStep(b, step);

  console.log(heading(`Step 5 · both agents, one secret (${SECRET_PATH})`));
  await dispatch(b, "probe");
  let state = await b.snapshot({ refresh: false });
  console.log(renderMatrix(state));
  console.log("");
  console.log(renderReasons(state));

  console.log(heading(`Step 6 · revoke ${target}, keep the other running`));
  await runStep(b, STEPS[5], { agent: target, how });
  await dispatch(b, "probe");
  state = await b.snapshot({ refresh: false });
  console.log("");
  console.log(renderMatrix(state));
  console.log("");
  console.log(renderReasons(state));

  const survivor = AGENTS.find((a) => a.key !== target);
  const stillWorks = OPS.filter((o) => survivor.permissions.includes(o.needs)).every(
    (o) => state.matrix?.[survivor.key]?.[o.id]?.outcome === "allowed",
  );
  const gone = OPS.every((o) => state.matrix?.[target]?.[o.id]?.outcome === "denied");

  console.log(heading("Result"));
  console.log(
    `  ${gone ? tick() : cross()} ${target} is refused on every operation\n` +
      `  ${stillWorks ? tick() : cross()} ${survivor.key} still has ${survivor.permissions.join(
        " + ",
      )} on ${PATH_PATTERN}`,
  );
  console.log(heading("1Claw calls made"));
  console.log(renderActivity(b.log.list(40), 24));
  console.log("");
  if (!DEMO) console.log(grey(`  Run \`twoclaws restore ${target}\` to put it back, or \`twoclaws reset\` to tear it all down.\n`));
  process.exit(gone && stillWorks ? 0 : 1);
}

async function cmdStatus() {
  const b = backend();
  banner(b);
  const state = await show(b);
  console.log(heading("Identities"));
  for (const a of state.agents) {
    console.log(
      `  ${bold(a.label.padEnd(8))} ${grey(shortId(a.id))}  key ${a.key_masked ?? grey("none")}  ${
        a.is_active ? green("active") : yellow("deactivated")
      }`,
    );
    console.log(grey(`           ${a.policy ? `${a.policy.permissions.join(" + ")} on ${a.policy.pattern}` : "no policy"}`));
  }
  if (state.secret?.present) {
    console.log(heading("Shared secret"));
    console.log(`  ${state.secret.path}  ${grey(`version ${state.secret.version ?? "?"}`)}`);
  }
  console.log("");
}

async function cmdTest() {
  const b = backend();
  banner(b);
  await dispatch(b, "probe");
  const state = await b.snapshot({ refresh: false });
  console.log(heading(`Access matrix · ${SECRET_PATH}`));
  console.log(renderMatrix(state));
  console.log("");
  const reasons = renderReasons(state);
  if (reasons) console.log(reasons + "\n");
}

async function cmdRevoke() {
  const b = backend();
  const who = positional[1] ?? "reader";
  banner(b);
  await runStep(b, STEPS[5], { agent: who, how: value("how", "both") });
  await dispatch(b, "probe");
  const state = await b.snapshot({ refresh: false });
  console.log(heading("Access matrix after revocation"));
  console.log(renderMatrix(state));
  console.log("");
}

async function cmdRestore() {
  const b = backend();
  const who = positional[1] ?? "reader";
  banner(b);
  await b.restore(who);
  console.log(`  ${tick()} ${who} restored\n`);
}

async function cmdAudit() {
  const b = backend();
  banner(b);
  const { events, error } = await b.auditTrail(Number(value("limit", 30)));
  console.log(heading("1Claw audit trail"));
  if (error) console.log(`  ${red(error)}`);
  if (!events.length) console.log(grey("  no events"));
  for (const e of events) {
    const detail = e.details?.reason ?? e.details?.path ?? e.details?.name ?? "";
    console.log(
      `  ${grey(String(e.created_at).slice(0, 19).replace("T", " "))}  ${bold(
        String(e.action).padEnd(18),
      )} ${grey(String(e.actor_type ?? "").padEnd(6))} ${grey(shortId(e.actor_id))}  ${grey(detail)}`,
    );
  }
  console.log("");
}

async function cmdDoctor() {
  banner();
  console.log(heading("Local files"));
  for (const f of fileModes()) {
    if (!f.present) {
      console.log(`  ${grey("○")} ${f.label.padEnd(9)} ${grey("not created yet")}`);
      continue;
    }
    const mode = f.mode.toString(8).padStart(3, "0");
    console.log(
      `  ${f.ok ? tick() : cross()} ${f.label.padEnd(9)} ${f.path} ${
        f.ok ? grey(`(mode ${mode})`) : red(`mode ${mode}, want ${f.want.toString(8)}`)
      }`,
    );
  }
  console.log(heading("Credential"));
  console.log(hasOperator() ? `  ${tick()} operator key found` : `  ${cross()} no operator key (set ONECLAW_API_KEY or run \`twoclaws login\`)`);
  if (DEMO) return console.log("");

  console.log(heading("Vault"));
  try {
    const b = backend();
    const state = await b.snapshot({ refresh: true });
    console.log(state.vault ? `  ${tick()} ${state.vault.name} ${grey(shortId(state.vault.id))}` : `  ${grey("○")} not configured yet`);
    for (const a of state.agents) {
      console.log(
        `  ${a.id ? tick() : grey("○")} ${a.label.padEnd(8)} ${
          a.id ? grey(shortId(a.id)) : grey("not created")
        } ${a.grant_summary ? grey(a.grant_summary) : ""}`,
      );
    }
  } catch (err) {
    console.log(`  ${cross()} ${red(err.message)}`);
  }
  console.log("");
}

async function cmdLogin() {
  console.log(
    `\n  Paste your 1Claw ${bold("user")} API key (starts with ${cyan("1ck_")}).\n  ${grey(
      "It is written to .twoclaws/operator.json at mode 600 and never printed.",
    )}\n`,
  );
  const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  const key = await new Promise((r) => rl.question("  key: ", (a) => (rl.close(), r(a.trim()))));
  if (!key) {
    console.error(`  ${red("nothing entered")}\n`);
    process.exit(1);
  }
  if (!/^1ck_|^plt_/.test(key)) {
    console.log(`  ${yellow("warning:")} that does not look like a 1ck_ user key. Saving anyway.`);
  }
  const path = writeOperator(key);
  console.log(`\n  ${tick()} saved to ${path} ${grey("(mode 600, gitignored)")}\n`);
}

async function cmdReset() {
  const b = backend();
  banner(b);
  if (!DEMO && !flag("yes")) {
    console.log(
      `\n  This deletes the two ${bold("twoclaws")} agents and ${bold(
        SECRET_PATH,
      )} from your vault.\n  Re-run with ${cyan("--yes")} to confirm.\n`,
    );
    process.exit(1);
  }
  const out = await b.reset({ keepSecret: flag("keep-secret") });
  forgetLocalState();
  console.log(`  ${tick()} removed ${out.removed.join(", ") || "nothing"}${out.secret_deleted ? ` and ${SECRET_PATH}` : ""}\n`);
}

async function cmdServe() {
  const b = backend();
  const { url, port } = await startServer(b, { port: Number(value("port", 0)) });
  banner(b);
  console.log(`\n  Dashboard: ${cyan(url)}`);
  console.log(grey(`  127.0.0.1:${port} only · token required · Ctrl-C to stop\n`));
  if (flag("open")) {
    const { spawn } = await import("node:child_process");
    const opener = process.platform === "darwin" ? "open" : process.platform === "win32" ? "start" : "xdg-open";
    spawn(opener, [url], { stdio: "ignore", detached: true }).unref();
  }
}

function cmdHelp() {
  console.log(`
  ${bold("twoclaws")} ${grey("— two agents, two policies, one secret")}

  ${bold("twoclaws run")}              run all six steps and print the matrix
  ${bold("twoclaws serve")}            open the dashboard (${cyan("--open")}, ${cyan("--port N")})
  ${bold("twoclaws status")}           identities, policies and the last matrix
  ${bold("twoclaws test")}             re-run the matrix only
  ${bold("twoclaws revoke")} [agent]   revoke one agent (${cyan("--how policy|identity|both")})
  ${bold("twoclaws restore")} [agent]  undo a revocation
  ${bold("twoclaws audit")}            the vault's audit trail
  ${bold("twoclaws doctor")}           check credentials, file modes and vault access
  ${bold("twoclaws login")}            store a 1Claw operator key at mode 600
  ${bold("twoclaws reset")} --yes      delete the demo agents and secret

  ${bold("Flags")}
    ${cyan("--demo")}         in-memory fixture: no vault, no credentials, nothing to set up
    ${cyan("--vault NAME")}   vault to use (default: ${grey("$ONECLAW_VAULT or \"default\"")})

  Agents: ${AGENTS.map((a) => `${a.key} (${a.permissions.join("+")})`).join(", ")}
  Secret: ${SECRET_PATH}   Policy scope: ${PATH_PATTERN}
`);
}

const commands = {
  run: cmdRun,
  serve: cmdServe,
  status: cmdStatus,
  test: cmdTest,
  revoke: cmdRevoke,
  restore: cmdRestore,
  audit: cmdAudit,
  doctor: cmdDoctor,
  login: cmdLogin,
  reset: cmdReset,
  help: cmdHelp,
};

const run = commands[command] ?? cmdHelp;
try {
  await run();
} catch (err) {
  if (err?.code === "NO_OPERATOR") process.exit(2);
  console.error(`\n  ${red(err?.message ?? String(err))}\n`);
  process.exit(1);
}
