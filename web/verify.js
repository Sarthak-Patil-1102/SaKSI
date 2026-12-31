// SaKSI phone verifier — the same 5 steps as saksi/verifier.py, in the browser, fully offline.
// SHA-256 comes from the browser. Ed25519 too, or from @noble/ed25519 on browsers that lack it.
// Every result has a `code` so the page can show it in English, Hindi or Marathi.
export const CACHE_DAYS = 7;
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

// RFC 9162 section 2.1.4.2: does the new tree contain the old one unchanged?
export async function verifyConsistency(oldSize, newSize, oldRoot, newRoot, proofHex) {
  if (oldSize === newSize) return proofHex.length === 0 && eq(oldRoot, newRoot);
  if (oldSize <= 0 || oldSize > newSize) return false;
  let path = proofHex.map(unhex);
  let fn = oldSize - 1, sn = newSize - 1;
  if ((oldSize & (oldSize - 1)) === 0) path = [oldRoot, ...path];
  if (!path.length) return false;
  while (fn & 1) { fn >>= 1; sn >>= 1; }
  let fr = path[0], sr = path[0];
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if ((fn & 1) || fn === sn) {
      fr = await nodeHash(c, fr); sr = await nodeHash(c, sr);
      if (!(fn & 1)) { do { fn >>= 1; sn >>= 1; } while (!((fn & 1) || fn === 0)); }
    } else sr = await nodeHash(sr, c);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && eq(fr, oldRoot) && eq(sr, newRoot);
}

async function edVerify(pubB64, msg, sigB64) {
  let pub, sig;
  try { pub = unb64(pubB64); sig = unb64(sigB64); } catch { return false; }
  try {
    const key = await subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
    return await subtle.verify({ name: "Ed25519" }, key, sig, msg);
  } catch {
    try { return await (await import("./vendor/noble-ed25519.js")).verifyAsync(sig, msg, pub); } catch { return false; }
  }
}

function checkpointMessage(cp) {
  const m = { origin: cp.origin, size: cp.size, root: cp.root, timestamp_ms: cp.timestamp_ms };
  if (cp.map_root) m.map_root = cp.map_root;
  return enc.encode(canonical(m));
}

// Log signature + at least 2 of 3 witnesses, always with keys this phone already trusts.
export async function checkCheckpoint(cp, trust) {
  const msg = checkpointMessage(cp), quorum = trust.quorum || 2, good = [];
  if (!(await edVerify(trust.log, msg, cp.log_sig))) return { ok: false, code: "log_sig", signers: good };
  for (const [w, s] of Object.entries(cp.witness_sigs || {}))
    if (Object.hasOwn(trust.witnesses, w) && await edVerify(trust.witnesses[w], msg, s)) good.push(w);
  return { ok: good.length >= quorum, code: "quorum", signers: good };
}

// The officer-key and newer-version lists are signed by the log.
export async function checkLists(t) {
  return edVerify(t.log, enc.encode(canonical({ officers: t.officers, disowned: t.disowned, superseded: t.superseded, list_size: t.list_size })), t.lists_sig);
}

async function checkOfficers(body, index, keys) {
  const signed = Object.fromEntries(Object.entries(body).filter(([k]) => k !== "officer_sig" && k !== "second_sig"));
  const msg = enc.encode(canonical(signed)), names = [];
  const pairs = [["officer", "officer_key", "officer_sig"]];
  if (["second_officer", "second_key", "second_sig"].some(k => k in body)) pairs.push(["second_officer", "second_key", "second_sig"]);
  for (const [who, kid, sig] of pairs) {
    const k = Object.hasOwn(keys, body[kid]) ? keys[body[kid]] : null;
    if (!k || k.officer !== body[who] || k.dept !== body.dept || index < k.from) return { ok: false, code: "officer_unknown" };
    if (k.revoked !== null && index > k.revoked) return { ok: false, code: "officer_revoked" };
    if (!(await edVerify(k.public, msg, body[sig] || ""))) return { ok: false, code: "officer_sig" };
    names.push(body[who]);
  }
  if (names.length === 2 && names[0] === names[1]) return { ok: false, code: "officer_sig" };
  return { ok: true, names };
}

// Latest-version map (saksi/record_map.py): "present", "absent" or "invalid".
export async function verifyMapProof(p, mapRootHex) {
  try {
    const key = await sha(enc.encode(canonical([p.dept, p.record_id])));
    const bit = (k, d) => (k[d >> 3] >> (7 - (d & 7))) & 1;
    if (p.path.length > 256) return "invalid";
    let node = new Uint8Array(32);
    if (p.end) {
      const ek = unhex(p.end.key), ev = unhex(p.end.value);
      if (ek.length !== 32 || ev.length !== 32) return "invalid";
      for (let d = 0; d < p.path.length; d++) if (bit(ek, d) !== bit(key, d)) return "invalid";
      node = await sha(cat(new Uint8Array([2]), ek, ev));
    }
    for (let d = p.path.length - 1; d >= 0; d--) {
      const sib = unhex(p.path[d]);
      node = await sha(bit(key, d) ? cat(new Uint8Array([3]), sib, node) : cat(new Uint8Array([3]), node, sib));
    }
    if (hex(node) !== mapRootHex) return "invalid";
    if (p.end && p.end.key === hex(key)) {
      if (!p.state) return "invalid";
      const v = hex(await sha(enc.encode(canonical({ latest: p.state.latest, leaf: p.state.leaf, status: p.state.status }))));
      return v === p.end.value ? "present" : "invalid";
    }
    return p.state ? "invalid" : "absent";
  } catch { return "invalid"; }
}

export async function verify(printed, bundle, trust, latestVersion = null) {
  const red = (code, reason) => ({ status: "red", code, reason });
  const cp = bundle.checkpoint;
  if (trust.origin && cp.origin !== trust.origin) {          // a record from another state's log
    const other = Object.hasOwn(trust.others || {}, cp.origin) ? trust.others[cp.origin] : null;
    if (!other) return red("unknown_log", `Unknown log '${cp.origin}': this app has no trusted keys for it`);
    trust = { ...other, saved_ms: trust.saved_ms };
  }
  const fh = {};
  for (const k of Object.keys(printed)) {
    if (!Object.hasOwn(bundle.salts, k)) return red("mismatch", `printed field '${k}' has no salt: paper does not match record`);
    fh[k] = await fieldHash(k, printed[k], bundle.salts[k]);
  }
  const hidden = bundle.hidden || {};                        // fields the holder chose not to share: only their hashes
  if (Object.keys(hidden).some(k => k in fh)) return red("mismatch", "a field is both shown and hidden");
  const body = { ...bundle.meta, field_hashes: { ...fh, ...hidden } };
  const leaf = await leafHash(enc.encode(canonical(body)));
  if (!(await verifyInclusion(bundle.index, cp.size, leaf, bundle.proof.map(unhex), unhex(cp.root))))
    return red("mismatch", "The printed details do not match the log. This paper was altered or is forged.");
  const sigs = await checkCheckpoint(cp, trust);
  if (!sigs.ok) return red(sigs.code, sigs.code === "log_sig" ? "Checkpoint not signed by the log"
    : `Only ${sigs.signers.length} witness signatures (need ${trust.quorum || 2})`);
  let officers = [];
  if (trust.officers) {
    const o = await checkOfficers(body, bundle.index, trust.officers);
    if (!o.ok) return red(o.code, "Officer signature not accepted: " + { officer_unknown: "unknown key", officer_revoked: "the key was revoked before this record was logged", officer_sig: "invalid signature" }[o.code]);
    officers = o.names;
  }
  if (Object.hasOwn(trust.disowned || {}, body.dept) && trust.disowned[body.dept].includes(bundle.index))
    return red("disowned", "The department declared this entry forged: it was signed with a stolen key");
  const m = bundle.meta;
  const base = { dept: m.dept, record_id: m.record_id, version: m.version, record_type: m.record_type, hidden: Object.keys(hidden).sort(), checkpoint_time_ms: cp.timestamp_ms, signers: sigs.signers, officers };
  const amber = (code, reason, extra = {}) => ({ ...base, status: "amber", code, reason, ...extra });
  if (m.kind === "revoke") return amber("revoked", "This record has been REVOKED. Do not accept it.");
  const id = `${m.dept}|${m.record_id}`, online = latestVersion !== null;
  const known = Object.hasOwn(trust.superseded || {}, id) ? trust.superseded[id] : null;
  if (known && known.version > m.version) {                   // works offline, from the saved list
    if (known.revoked) return amber("revoked", "This record was later REVOKED. Do not accept it.");
    latestVersion = Math.max(latestVersion || 0, known.version);
  }
  if (latestVersion !== null && latestVersion > m.version)
    return amber("newer", `Genuine, but a newer version (v${latestVersion}) exists. Ask for the latest copy.`, { latest: latestVersion });
  if (!online && trust.saved_ms && Date.now() - trust.saved_ms > CACHE_DAYS * 86400000)
    return amber("stale", `Matches the log, but this phone's saved lists are more than ${CACHE_DAYS} days old. Go online to check for changes.`);
  return { ...base, status: "green", code: online ? "ok" : "ok_offline", reason: `Logged by ${m.dept} (v${m.version}) and unchanged since.` +
    (online ? "" : " Offline check: valid as of the checkpoint time shown; it cannot know about later corrections.") };
}

// RTI receipt: this office received exactly this question on this date.
export async function verifyReceipt(r, trust) {
  const red = code => ({ status: "red", code }), e = r.entry, cp = r.checkpoint;
  if (e.type !== "rti_application" || await fieldHash("question", r.question, r.salt) !== e.question_hash) return red("receipt_bad");
  if (cp.origin !== trust.origin) return red("unknown_log");
  if (!(await verifyInclusion(r.index, cp.size, await leafHash(enc.encode(canonical(e))), r.proof.map(unhex), unhex(cp.root)))) return red("receipt_bad");
  const s = await checkCheckpoint(cp, trust);
  if (!s.ok) return red(s.code);
  const o = await checkOfficers(e, r.index, trust.officers || {});
  return o.ok ? { status: "green", code: "receipt_ok", signers: s.signers, officers: o.names } : red(o.code);
}

export { unhex };
