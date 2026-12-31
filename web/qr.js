// Decodes SaKSI QR codes. Same format as saksi/qr.py.
const ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
const LIMIT = 65536;                                // a QR cannot expand into a huge document

export function b45decode(s) {
  const v = [...s].map(c => { const i = ALPHABET.indexOf(c); if (i < 0) throw new Error("bad QR character"); return i; });
  const out = [];
  for (let i = 0; i < v.length; i += 3) {
    const c = v.slice(i, i + 3);
    if (c.length === 1) throw new Error("bad QR length");
    const n = c[0] + c[1] * 45 + (c.length === 3 ? c[2] * 2025 : 0);
    if (n > (c.length === 3 ? 65535 : 255)) throw new Error("bad QR value");
    if (c.length === 3) out.push(n >> 8, n & 255); else out.push(n);
  }
  return new Uint8Array(out);
}

async function inflateJson(bytes) {
  const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("deflate")).getReader();
  const parts = []; let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > LIMIT) { reader.cancel(); throw new Error("QR data is too large"); }
    parts.push(value);
  }
  return JSON.parse(await new Blob(parts).text());
}
const hex = b => [...b].map(v => v.toString(16).padStart(2, "0")).join("");
const b64 = b => btoa(String.fromCharCode(...b));

export async function decode(text) {
  if (text.startsWith("SKT1:")) return { kind: "keys", data: await inflateJson(b45decode(text.slice(5))) };
  if (text.startsWith("SKC1:")) return { kind: "checkpoint", data: await inflateJson(b45decode(text.slice(5))) };
  if (text.startsWith("SKR1:")) return { kind: "receipt", data: await inflateJson(b45decode(text.slice(5))) };
  if (!text.startsWith("SK1:")) throw new Error("not a SaKSI QR code");
  const all = b45decode(text.slice(4)), n = all[0] * 256 + all[1];
  const h = await inflateJson(all.slice(2, 2 + n));
  let at = 2 + n;
  const take = k => { if (at + k > all.length) throw new Error("QR data is incomplete"); at += k; return all.slice(at - k, at); };
  const salts = {}; for (const k of Object.keys(h.f).sort()) salts[k] = hex(take(16));
  const hidden = {}; for (const k of h.h || []) hidden[k] = hex(take(32));
  const root = hex(take(32)), log_sig = b64(take(64));
  const witness_sigs = {}; for (const w of h.w) witness_sigs[w] = b64(take(64));
  const meta = { ...h.m }; for (const k of h.g) meta[k] = b64(take(64));
  const map_root = h.x[0] ? hex(take(32)) : "";
  meta.prev_leaf = h.x[1] ? hex(take(32)) : null;
  if ((all.length - at) % 32) throw new Error("QR data is incomplete");
  const proof = []; while (at < all.length) proof.push(hex(take(32)));
  return { kind: "record", data: { v: 1, printed_fields: h.f, salts, ...(h.h ? { hidden } : {}), meta, index: h.i, proof,
    checkpoint: { origin: h.o, size: h.n, root, timestamp_ms: h.t, log_sig, witness_sigs, map_root } } };
}
