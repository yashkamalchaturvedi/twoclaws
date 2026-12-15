// Build the hostable demo into dist/.
//
// Only the demo can be hosted, and that is deliberate: `twoclaws serve` without
// --demo holds an operator credential that can create agents and write policies
// on a real vault. Putting that behind a public URL would be the exact thing
// this project exists to argue against. Demo mode has no credential and no
// network, so it ships as plain files.
//
// The build refuses to copy any module that imports a `node:` built-in, so the
// hosted page cannot quietly grow a server dependency.

import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = dirname(fileURLToPath(import.meta.url));
const DIST = join(ROOT, "dist");

/** Browser-safe modules the demo backend needs. */
const VENDOR = ["model.mjs", "policy.mjs", "activity.mjs", "random.mjs", "demo.mjs"];

/** Logo and icon files. */
const ASSETS = ["mark.svg", "icon.svg", "logo-light.svg", "logo-dark.svg"];

rmSync(DIST, { recursive: true, force: true });
mkdirSync(join(DIST, "lib", "vendor"), { recursive: true });

for (const name of VENDOR) {
  const from = join(ROOT, "src", name);
  const source = readFileSync(from, "utf8");
  const offender = source.match(/from\s+["'](node:[^"']+)["']/);
  if (offender) {
    throw new Error(
      `src/${name} imports ${offender[1]} — it cannot ship to the browser. ` +
        "Move the Node-only part out, or drop it from VENDOR.",
    );
  }
  copyFileSync(from, join(DIST, "lib", "vendor", name));
}

copyFileSync(join(ROOT, "web", "app.js"), join(DIST, "app.js"));
copyFileSync(join(ROOT, "web", "styles.css"), join(DIST, "styles.css"));
copyFileSync(join(ROOT, "web", "theme-init.js"), join(DIST, "theme-init.js"));
copyFileSync(join(ROOT, "web", "lib", "local-api.js"), join(DIST, "lib", "local-api.js"));

mkdirSync(join(DIST, "assets"), { recursive: true });
for (const asset of ASSETS) {
  copyFileSync(join(ROOT, "web", "assets", asset), join(DIST, "assets", asset));
}

// The hosted page gets the explainer; the local one does not, because whoever
// ran `twoclaws serve` already knows what they are looking at.
const html = readFileSync(join(ROOT, "web", "index.html"), "utf8").replace(
  'data-mode="server"',
  'data-mode="static"',
);
writeFileSync(join(DIST, "index.html"), html);

writeFileSync(
  join(DIST, "_headers"),
  [
    "/*",
    "  X-Content-Type-Options: nosniff",
    "  Referrer-Policy: no-referrer",
    "  X-Frame-Options: DENY",
    // connect-src 'self': the page may call its own /api/* function and
    // nothing else. Not 'none' any more, because the hosted dashboard can now
    // drive a real vault — but still same-origin only, so the page cannot be
    // made to talk to another host.
    "  Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'",
    "",
  ].join("\n"),
);

const files = [
  "index.html",
  "app.js",
  "styles.css",
  "theme-init.js",
  "lib/local-api.js",
  ...ASSETS.map((a) => `assets/${a}`),
  ...VENDOR.map((v) => `lib/vendor/${v}`),
  "_headers",
];
console.log(`built dist/ (${files.length} files)`);
for (const f of files) console.log(`  ${f}`);
