<picture>
  <source media="(prefers-color-scheme: dark)" srcset="web/assets/logo-dark.svg">
  <img src="web/assets/logo-light.svg" alt="twoclaws" width="208" height="40">
</picture>

**Two agents, two policies, one secret.** A demonstration that separate
[1Claw](https://1claw.co) agent identities get separate, scoped permissions on
the *same* vault secret — and that either one can be revoked without touching
the other.

There is a CLI and a dashboard. Both drive the same six steps against the same
backend, and both can run with no vault at all (`--demo`).

**Live demo → [twoclaws.netlify.app](https://twoclaws.netlify.app)**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-dark.png">
  <img src="docs/dashboard-light.png" alt="The twoclaws dashboard after all six steps: the Reader revoked and refused on every operation, the Writer untouched.">
</picture>

## What it demonstrates

Two agents are created, each with its own 1Claw identity and its own API key.
Both are pointed at one secret, `twoclaws/shared/api-key`. Their policies are
scoped to the same glob, `twoclaws/**`. The **only** difference between them is
the permission list:

| | identity | policy | read | write | delete |
|---|---|---|---|---|---|
| **Reader** | `twoclaws-reader` | `read` on `twoclaws/**` | ✓ 200 | ✗ 403 | ✗ 403 |
| **Writer** | `twoclaws-writer` | `read, write` on `twoclaws/**` | ✓ 200 | ✓ 201 | ✓ 204 |

Then the Reader is revoked, and the matrix is run again:

| | | read | write | delete |
|---|---|---|---|---|
| **Reader** † | revoked | ✗ 401 | ✗ 401 | ✗ 401 |
| **Writer** | untouched | ✓ 200 | ✓ 201 | ✓ 204 |

Three things in there are worth more than the headline:

- **`delete` is refused for the Reader, and allowed for the Writer.** This
  project originally claimed the opposite — that permissions are enumerated
  and never ranked, so `write` could not delete. A real vault disproved it:
  the Writer deleted the shared secret and got `204`. `write` is the mutate
  permission, and deletion is a mutation. The enumeration claim does still
  hold for `read`, which confers neither write nor delete. The delete column
  exists so you can see which it is rather than take either on faith.
- **403 and 401 mean different things.** A revoked *policy* leaves a valid
  credential with nothing to use it on (403). A deactivated *identity* is
  refused before policy is even consulted (401). Step 6 does both by default;
  `--how policy` and `--how identity` do one at a time so you can see the
  difference.
- **The Writer's row does not move.** That is the whole claim: revocation is
  per-identity, not per-vault.

### What the live run corrected

Everything above is what a real vault returned, not what this project predicted.
Before it was ever run against `api.1claw.co`, it asserted `write` could not
delete — in the model, the evaluator, the README and three tests. All 45 tests
passed, because the mock they run against encoded the same assumption as the
code under test. A fixture agreeing with the belief that produced it proves
nothing. One live call settled it.

Success codes were wrong too: writes return `201` and deletes `204`, not `200`.

### The probes are real

Each cell in the matrix is a live call made by a client authenticated with
**that agent's own key**:

```js
const client = createClient({ baseUrl, apiKey: creds.api_key, agentId: creds.agent_id });
await client.secrets.set(vaultId, "twoclaws/shared/api-key", value);   // Reader → 403
```

Nothing in this project checks a permission before calling. The refusals come
back from the vault, and the status code shown in the UI is the one the vault
returned (`meta.status` off the SDK envelope). `src/policy.mjs` is consulted
only *afterwards*, to explain a denial in words.

## Run it

### Without a 1Claw account

```bash
npm install
node bin/twoclaws.mjs run --demo
```

Demo mode is an in-memory fixture: no vault, no network, no credentials. Every
identity and key it shows is generated locally and is not real. Useful for
seeing the shape of the thing before pointing it at your own vault — and it is
the build that gets hosted.

### Against a real vault

You need Node 18+ and a 1Claw account.

```bash
npm install
export ONECLAW_API_KEY=1ck_…     # or: node bin/twoclaws.mjs login
node bin/twoclaws.mjs run
```

That runs all six steps and prints the matrix twice — before and after
revocation:

```
Step 5 · both agents, one secret (twoclaws/shared/api-key)

          read          write         delete
Reader    ✓ 200         ✗ 403         ✗ 403
Writer    ✓ 200         ✓ 200         ✗ 403

  Reader  9840b679…f5df  active  read on twoclaws/**
  Writer  4f767348…86f4  active  read + write on twoclaws/**

  403 Reader write   policy grants read on twoclaws/** — not write
  403 Reader delete  policy grants read on twoclaws/** — not delete
  403 Writer delete  policy grants read, write on twoclaws/** — not delete

Step 6 · revoke reader, keep the other running

          read          write         delete
Reader†   ✗ 401         ✗ 401         ✗ 401
Writer    ✓ 200         ✓ 200         ✗ 403

Result
  ✓ reader is refused on every operation
  ✓ writer still has read + write on twoclaws/**
```

`twoclaws run` exits non-zero if either half of that result fails, so it works
as a check in CI as well as a demonstration.

### The dashboard

```bash
node bin/twoclaws.mjs serve --demo --open    # fixture data
node bin/twoclaws.mjs serve --open           # your vault
```

Step buttons down the left, the two agents either side of the shared secret,
the matrix underneath, and an **Activity** strip along the bottom that prints
the actual 1Claw SDK call behind every button — `access.grantAgent`,
`secrets.set`, `access.revoke` — with the status that came back. In `--demo`
those lines are marked `[simulated]` and the badge reads **demo data**.

It ships light and dark. Dark is a *selected* palette — its own steps against
the dark surface — rather than an inverted flip of the light one, and the
toggle beats the OS setting in both directions.

The **Audit trail** tab is the vault's own record of the same events, which is
the independent version: the activity log is this process describing itself,
the audit trail is 1Claw saying what it saw.

The server binds `127.0.0.1` only and mints a random token at startup, which is
why it prints a URL ending in `?t=…`. API calls without that token are refused.
In live mode this process holds a credential that can create agents and write
policies, so nothing else on the machine should be able to drive it by guessing
the port. No secret **value** ever crosses to the page.

## The six steps

| # | Step | What actually happens |
|---|---|---|
| 1 | Configure 1Claw | `vault.list` → `vault.create` if needed → `secrets.set` writes one shared secret, as the human |
| 2 | Two agents, two identities | `agents.create` twice. Each returns an API key **once**; it goes straight to `.twoclaws/agents.json` at mode 600 and is only ever displayed masked |
| 3 | Read-only for the first | `access.grantAgent(vault, reader, ["read"], { secretPathPattern: "twoclaws/**" })` |
| 4 | Write for the second | `access.grantAgent(vault, writer, ["read","write"], { secretPathPattern: "twoclaws/**" })` |
| 5 | Test both | six probes: `secrets.get` / `secrets.set` / `secrets.delete`, each as the agent itself |
| 6 | Revoke one | `access.revoke(vault, policyId)` **and** `agents.update(id, { is_active: false })`, then re-probe |

Steps 1–4 and 6 are human-only operations in 1Claw, which is the point worth
noticing: an agent cannot widen its own access or un-revoke itself. Only the
operator credential can.

Every step is idempotent. Re-running step 3 replaces the Reader's policy rather
than stacking a second one, so you can run the demonstration twice without
cleaning up in between.

## Commands

| Command | |
|---|---|
| `twoclaws run` | all six steps, matrix before and after revocation |
| `twoclaws serve` | the dashboard (`--open`, `--port N`) |
| `twoclaws status` | identities, policies and the last matrix |
| `twoclaws test` | re-run the matrix only |
| `twoclaws revoke [agent]` | `--how policy \| identity \| both` |
| `twoclaws restore [agent]` | undo a revocation |
| `twoclaws audit` | the vault's audit trail |
| `twoclaws doctor` | credentials, file modes, vault access |
| `twoclaws login` | store an operator key at mode 600 |
| `twoclaws reset --yes` | delete the demo agents and the shared secret |

Add `--demo` to any of them. `--vault NAME` picks the vault (default:
`$ONECLAW_VAULT`, else `default`).

```bash
npm link    # if you'd rather type `twoclaws` than `node bin/twoclaws.mjs`
```

## Where credentials live

```
.twoclaws/
├── operator.json   your 1Claw user key      (0600)
├── agents.json     the two agents' keys     (0600)
└── state.json      agent IDs, policy IDs    (no secrets)
```

The whole directory is gitignored. Agent keys are returned by the API exactly
once, at creation; they are written to that file and never printed, logged, or
sent to the browser — the dashboard only ever receives `ocv_••••`. `twoclaws
doctor` checks the file modes.

If you would rather not store anything, set `ONECLAW_API_KEY` in the
environment; it takes precedence over the file.

## Hosting

Only the demo can be hosted, and that is deliberate. `twoclaws serve` without
`--demo` holds an operator credential that can create agents and write policies
on a real vault, and it binds to loopback for that reason — the locality is the
security property, not a limitation. Putting it behind a public URL would be
the exact thing this project argues against.

Demo mode has no such problem, so it builds to static files:

```bash
node build-static.mjs     # → dist/
```

The build copies only the browser-safe modules (`model`, `policy`, `activity`,
`random`, `demo`) and **refuses to copy any file that imports a `node:`
built-in**, so the hosted page cannot quietly grow a server dependency. The
same `web/app.js` runs in both places: it picks its transport from
`data-mode` on the page, calling either the local server or
`web/lib/local-api.js`, which answers the same routes against the demo backend
inside the tab. The published headers set `connect-src 'none'`, so the hosted
page provably cannot call anything.

`netlify.toml` builds it on push: **Add new site → Import an existing project →
GitHub → twoclaws**. No environment variables — the demo has no secrets to give
it.

## Design notes

The Reader and the Writer are an **identity** pair: categorical slots 1 and 2
of a validated hue order. Both modes clear CVD and normal-vision separation
against their own surface (worst all-pairs ΔE 26.6 light / 27.5 dark, against
a ≥ 8 target). The Writer's orange sits at 2.88:1 on the light surface, under
3:1 — so it is never the only thing telling the lanes apart: every lane, row
and legend carries its name and an identity dot.

`allowed` and `denied` are **status**, a reserved pair that is never reused for
identity. Every cell that uses them carries a glyph *and* a word *and* the HTTP
code, so the matrix is readable in greyscale, at a glance, or by someone who
cannot separate red from green.

The logo is two claws holding one secret — the product in one mark. Sources in
[`web/assets/`](web/assets): `mark.svg` (monochrome, inherits `currentColor`),
`icon.svg` (app icon), and light/dark lockups.

## Layout

```
bin/twoclaws.mjs      the CLI
src/
  model.mjs           the scenario as data: agents, ops, steps, paths
  policy.mjs          policy evaluator — demo decisions, and live explanations
  live.mjs            the real 1Claw backend
  demo.mjs            the fixture backend (browser-safe)
  server.mjs          loopback dashboard server, token-gated
  store.mjs           .twoclaws/ — 0600 credential files, state
  activity.mjs        the call log
  render.mjs          terminal output
web/                  the dashboard: index.html, app.js, styles.css,
                      theme-init.js, assets/ (logo, icon, lockups)
test/                 45 tests, node:test — including mock-1claw.mjs,
                      a stand-in API that live.mjs is driven against
build-static.mjs      web/ + demo backend → dist/
```

## Tests

```bash
npm test
```

45 tests, in four files:

- **`policy.test.mjs`** — the evaluator: deny beats allow, priority, expiry,
  path scoping, and that no policy means refusal rather than a default-allow.
- **`scenario.test.mjs`** — the six steps end to end: the matrix, independent
  revocation, policy-only vs identity-only revocation, version counters, the
  audit trail.
- **`live.test.mjs`** — `src/live.mjs`, the real 1Claw code path, driven
  against `mock-1claw.mjs`: a stand-in API that enforces policy server-side, so
  a green cell means a 2xx genuinely came back over HTTP. It also checks the
  credential file is 0600, that each agent's key differs, and that `reset`
  touches nothing else in the vault.
- **`server.test.mjs`** — the token gate, path traversal, error handling.

Two tests exist specifically to stop the demonstration drifting: one asserts
the evaluator agrees with the scenario's stated expectations, another asserts
that nothing serialised to the browser ever contains an API key or a secret
value.

The mock test earned its keep straight away. When an agent's identity is
deactivated, the SDK's token exchange *throws* before any request is
dispatched, and the only record of the refusal is `HTTP 401` inside the error
message rather than a status on an envelope — so step 6's most important cell
was reporting `0` instead of `401`. See the note in `src/activity.mjs`.

## Notes

- Nothing is granted `delete`. The delete probe targets the shared secret, and
  if a pre-existing policy in your vault allows it anyway, the operator
  immediately rewrites the secret and the cell is flagged `repaired` — so the
  rest of the demonstration still has something to point at.
- `twoclaws reset --yes` deletes both agents and the shared secret. It will not
  touch anything else in your vault.
- Tested against `@1claw/sdk` 0.63.7.

## Licence

MIT
