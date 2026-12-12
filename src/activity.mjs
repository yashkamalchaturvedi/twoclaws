// The activity log. Every 1Claw call the demo makes is recorded here with the
// SDK method, the identity that made it and the HTTP status that came back, so
// the dashboard can show the API traffic rather than a claim about it.
// No `node:` imports — shared with the browser.

let seq = 0;

/**
 * The HTTP status behind a thrown SDK error.
 *
 * Most failures come back as an envelope with `meta.status`, but one does not:
 * when an agent's identity has been deactivated, the SDK's token exchange
 * throws a plain Error before any request is dispatched, and its only record of
 * the refusal is "HTTP 401" inside the message. Reporting that as status 0
 * would turn step 6's most important cell — a revoked agent being refused —
 * into an unexplained blank, so dig the code out of the text.
 */
function statusOf(err) {
  if (typeof err?.status === "number") return err.status;
  const found = /\bHTTP (\d{3})\b/.exec(err?.message ?? "");
  return found ? Number(found[1]) : 0;
}

export function createLog({ limit = 400 } = {}) {
  const entries = [];

  function add(entry) {
    const record = {
      id: ++seq,
      at: new Date().toISOString(),
      level: "info",
      simulated: false,
      ...entry,
    };
    entries.unshift(record);
    if (entries.length > limit) entries.length = limit;
    return record;
  }

  /**
   * Time a 1Claw SDK call and record it. `fn` must return an SDK envelope
   * ({ data, error, meta }); the real HTTP status is read from `meta.status`.
   */
  async function call({ method, as, note, simulated = false }, fn) {
    const started = Date.now();
    let envelope;
    let thrown = null;
    try {
      envelope = await fn();
    } catch (err) {
      thrown = err;
      envelope = {
        data: null,
        error: { type: err?.type ?? "exception", message: err?.message ?? String(err) },
        meta: { status: statusOf(err) },
      };
    }
    const status = envelope?.meta?.status ?? (envelope?.error ? 0 : 200);
    add({
      method,
      as,
      note,
      status,
      ms: Date.now() - started,
      simulated,
      level: envelope?.error ? (status === 403 || status === 401 ? "denied" : "error") : "ok",
      message: envelope?.error?.message,
    });
    if (thrown && !envelope?.error) throw thrown;
    return envelope;
  }

  return {
    add,
    call,
    list: (n = 120) => entries.slice(0, n),
    clear: () => {
      entries.length = 0;
    },
  };
}
