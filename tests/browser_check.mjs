// Runs the phone's own code (web/verify.js, web/qr.js) on data made by Python. Called by test_browser_code.py.
import fs from "node:fs";
import { verify, verifyMapProof, verifyConsistency, checkLists, checkCheckpoint, verifyReceipt, unhex } from "../web/verify.js";
import { decode } from "../web/qr.js";
const d = JSON.parse(fs.readFileSync(0, "utf8")), out = {};
for (const [name, c] of Object.entries(d.records)) {
  const b = (await decode(c.qr)).data;
  out[name] = (await verify({ ...b.printed_fields, ...c.change }, b, c.trust, c.latest)).code;
}
for (const [name, x] of Object.entries(d.receipts)) out[name] = (await verifyReceipt((await decode(x)).data, d.trust)).code;
for (const [name, p] of Object.entries(d.maps)) out[name] = await verifyMapProof(p.proof, p.root);
for (const [name, c] of Object.entries(d.consistency)) out[name] = await verifyConsistency(c.old, c.new, unhex(c.a), unhex(c.b), c.proof);
out.lists = await checkLists(d.trust);
out.keysQr = (await decode(d.keysQr)).data.log === d.trust.log;
out.cp = (await checkCheckpoint((await decode(d.cpQr)).data, d.trust)).ok;
console.log(JSON.stringify(out));
