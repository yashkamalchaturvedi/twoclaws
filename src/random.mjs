// Random helpers that work in Node and in the browser, so demo mode behaves the
// same whether it runs behind the local server or as a static page.
// `globalThis.crypto` is standard in Node 18+ and in every target browser.

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export function randomBytesArray(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function randomToken(length = 24) {
  return Array.from(randomBytesArray(length), (b) => B64URL[b % 64]).join("");
}

export function uuid() {
  if (globalThis.crypto?.randomUUID) return globalThis.crypto.randomUUID();
  const b = randomBytesArray(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** An `ocv_`-shaped agent key, for demo mode only. Never a real credential. */
export const fakeAgentKey = () => `ocv_demo_${randomToken(28)}`;
export const fakeSecretValue = () => `tc_${randomToken(24)}`;
