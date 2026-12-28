// SaKSI phone verifier — the same 5 steps as saksi/verifier.py, in the browser, fully offline.
// Uses only the browser's built-in WebCrypto (SHA-256 + Ed25519). No server needed.
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

function nfc(x) {
  if (typeof x === "string") return x.normalize("NFC");
  if (Array.isArray(x)) return x.map(nfc);
  if (x && typeof x === "object") {
    const o = {};
    for (const k of Object.keys(x)) o[k.normalize("NFC")] = nfc(x[k]);
    return o;
  }
  return x;
}
export function canonical(x) {
  x = nfc(x);
  if (Array.isArray(x)) return "[" + x.map(canonical).join(",") + "]";
  if (x && typeof x === "object")
    return "{" + Object.keys(x).sort().map(k => JSON.stringify(k) + ":" + canonical(x[k])).join(",") + "}";
  return JSON.stringify(x);
}
const hex = b => [...new Uint8Array(b)].map(v => v.toString(16).padStart(2, "0")).join("");
const unhex = h => new Uint8Array(h.match(/../g).map(v => parseInt(v, 16)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const sha = async bytes => new Uint8Array(await subtle.digest("SHA-256", bytes));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

export async function fieldHash(name, value, salt) { return hex(await sha(enc.encode(canonical({ f: name, s: salt, v: value })))); }
const leafHash = async data => sha(cat(new Uint8Array([0]), data));
const nodeHash = async (l, r) => sha(cat(new Uint8Array([1]), l, r));

// RFC 9162 section 2.1.3.2
export async function verifyInclusion(index, size, leaf, proof, root) {
  if (index >= size) return false;
  let fn = index, sn = size - 1, r = leaf;
  for (const p of proof) {
    if (sn === 0) return false;
    if ((fn & 1) || fn === sn) {
      r = await nodeHash(p, r);
      if (!(fn & 1)) { do { fn >>= 1; sn >>= 1; } while (!((fn & 1) || fn === 0)); }
    } else r = await nodeHash(r, p);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && eq(r, root);
}

async function edVerify(pubB64, msg, sigB64) {
  try {
    const key = await subtle.importKey("raw", unb64(pubB64), { name: "Ed25519" }, false, ["verify"]);
    return await subtle.verify({ name: "Ed25519" }, key, unb64(sigB64), msg);
  } catch { return false; }
}

export async function verify(printed, bundle, trust, latestVersion = null) {
  const fh = {};
  for (const k of Object.keys(printed)) {
    if (!(k in bundle.salts)) return { status: "red", reason: `printed field '${k}' has no salt: paper does not match record` };
    fh[k] = await fieldHash(k, printed[k], bundle.salts[k]);
  }
  const body = { ...bundle.meta, field_hashes: fh };
  const leaf = await leafHash(enc.encode(canonical(body)));
  const cp = bundle.checkpoint;
  if (!(await verifyInclusion(bundle.index, cp.size, leaf, bundle.proof.map(unhex), unhex(cp.root))))
    return { status: "red", reason: "The printed details do not match the log. This paper was altered or is forged." };
  const msg = enc.encode(canonical({ origin: cp.origin, size: cp.size, root: cp.root, timestamp_ms: cp.timestamp_ms }));
  if (!(await edVerify(trust.log, msg, cp.log_sig))) return { status: "red", reason: "Checkpoint not signed by the log" };
  const good = [];
  for (const [w, s] of Object.entries(cp.witness_sigs || {}))
    if (trust.witnesses[w] && await edVerify(trust.witnesses[w], msg, s)) good.push(w);
  if (good.length < (trust.quorum || 2)) return { status: "red", reason: `Only ${good.length} witness signatures (need ${trust.quorum || 2})` };
  const m = bundle.meta;
  const base = { dept: m.dept, record_id: m.record_id, version: m.version, checkpoint_time_ms: cp.timestamp_ms, signers: good };
  if (latestVersion !== null && latestVersion > m.version)
    return { ...base, status: "amber", reason: `Genuine, but a newer version (v${latestVersion}) exists. Ask for the latest copy.` };
  return { ...base, status: "green", reason: `Logged by ${m.dept} (v${m.version}) and unchanged since.` +
    (latestVersion === null ? " Offline check: valid as of the checkpoint time shown; it cannot know about later corrections." : "") };
}
