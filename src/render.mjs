// Terminal rendering. The matrix is the deliverable, so it gets to look right.

import { AGENTS, OPS, STEPS, shortId } from "./model.mjs";

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code) => (s) => (useColor ? `\u001b[${code}m${s}\u001b[0m` : String(s));

export const dim = c(2);
export const bold = c(1);
export const green = c(32);
export const red = c(31);
export const yellow = c(33);
export const cyan = c(36);
export const grey = c(90);

export const tick = () => green("✓");
export const cross = () => red("✗");

export function heading(text) {
  return `\n${bold(text)}\n${grey("─".repeat(Math.max(10, text.length)))}`;
}

/** The 2×3 access-control matrix: agents down the side, operations across. */
export function renderMatrix(state) {
  const nameWidth = Math.max(...AGENTS.map((a) => a.label.length), 8) + 2;
  const cellWidth = 14;
  const head =
    " ".repeat(nameWidth) + OPS.map((o) => o.label.padEnd(cellWidth)).join("");
  const lines = [grey(head)];

  for (const spec of AGENTS) {
    const agent = state.agents?.find((a) => a.key === spec.key);
    const revoked = agent?.revoked;
    const label = revoked ? yellow(`${spec.label}†`) : spec.label;
    const pad = nameWidth - spec.label.length - (revoked ? 1 : 0);
    let row = label + " ".repeat(Math.max(1, pad));
    for (const op of OPS) {
      const cell = state.matrix?.[spec.key]?.[op.id];
      if (!cell) {
        row += grey("—".padEnd(cellWidth));
        continue;
      }
      const mark = cell.outcome === "allowed" ? tick() : cross();
      const code = cell.outcome === "allowed" ? green(cell.status) : red(cell.status);
      row += `${mark} ${code}`.padEnd(cellWidth + (useColor ? 18 : 0));
    }
    lines.push(row);
  }

  const notes = [];
  for (const spec of AGENTS) {
    const agent = state.agents?.find((a) => a.key === spec.key);
    if (!agent) continue;
    const policy = agent.policy
      ? `${agent.policy.permissions.join(" + ")} on ${agent.policy.pattern}`
      : yellow("no policy");
    notes.push(
      `  ${spec.label.padEnd(7)} ${grey(shortId(agent.id))}  ${
        agent.is_active ? grey("active") : yellow("deactivated")
      }  ${policy}`,
    );
  }
  if (AGENTS.some((s) => state.agents?.find((a) => a.key === s.key)?.revoked)) {
    notes.push(grey("  † revoked in step 6"));
  }

  return [...lines, "", ...notes].join("\n");
}

/** Why each denial happened — the part that makes the matrix evidence. */
export function renderReasons(state) {
  const out = [];
  for (const spec of AGENTS) {
    for (const op of OPS) {
      const cell = state.matrix?.[spec.key]?.[op.id];
      if (!cell || cell.outcome === "allowed") continue;
      out.push(
        `  ${red(cell.status)} ${spec.label} ${bold(op.id)}  ${grey(cell.reason ?? cell.message ?? "")}`,
      );
    }
  }
  return out.join("\n");
}

export function renderSteps(state) {
  return STEPS.map((s) => {
    const at = state.steps?.[s.id];
    return `  ${at ? tick() : grey("○")} ${s.n}. ${s.title}${at ? grey(`  ${at.slice(11, 19)}`) : ""}`;
  }).join("\n");
}

export function renderActivity(entries, n = 14) {
  return entries
    .slice(0, n)
    .reverse()
    .map((e) => {
      const code =
        e.status === 0
          ? grey("---")
          : e.status >= 400
            ? red(String(e.status))
            : green(String(e.status));
      const as = (e.as ?? "").padEnd(10);
      return `  ${grey(e.at.slice(11, 19))} ${code} ${grey(as)} ${bold(e.method)} ${grey(e.note ?? "")}${
        e.simulated ? grey(" [simulated]") : ""
      }`;
    })
    .join("\n");
}
