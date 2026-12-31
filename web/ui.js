// Small helpers shared by the dashboard and the console.
export const esc = x => String(x ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);

// The same alarm seen by several monitors or witnesses is one line that names them all.
export function group(alerts) {
  const m = new Map();
  for (const a of alerts) {
    const k = a.kind + '|' + a.detail, w = a.monitor || a.witness || a.dept || '';
    if (m.has(k)) m.get(k).by.add(w); else m.set(k, { ...a, by: new Set([w]) });
  }
  return [...m.values()].reverse();
}

const NAMES = {
  DB_TAMPERED: 'Database row was changed', RECORD_DELETED: 'Record was deleted', NOT_IN_LOG: 'Record was never logged',
  KEY_MISUSE: 'Officer key was misused', BAD_OFFICER_SIGNATURE: 'Officer signature is not valid', BACKDATED: 'Record was backdated',
  BROKEN_VERSION_CHAIN: 'Version history is broken', BLOCKED_CHANGE: 'Change was blocked', HIGH_RISK_CHANGE: 'High-risk change',
  BULK_TYPO_FIXES: 'Many typo fixes at once', FRAUD_PATTERN: 'Suspicious pattern', SPLIT_VIEW: 'Two versions of the log',
  HISTORY_REWRITTEN: 'History was rewritten', STALE_LOG: 'Log has stopped', PEER_REWRITTEN: 'Other state caught a rewrite',
  ENTRIES_DISOWNED: 'Entries declared forged',
};
export const alarmName = kind => NAMES[kind] || kind.replaceAll('_', ' ').toLowerCase().replace(/^./, c => c.toUpperCase());

// The fine-line rosette printed on stamp paper, drawn from a formula.
export function rosette(lines = 10, petals = 16, size = 400) {
  const c = size / 2; let out = '';
  for (let i = 0; i < lines; i++) {
    let d = ''; const turn = i * 2 * Math.PI / lines;
    for (let s = 0; s <= 720; s++) {
      const a = s * Math.PI / 360, r = c * (.7 + .28 * Math.cos(petals / 2 * a + turn));
      d += (s ? 'L' : 'M') + (c + r * Math.cos(a)).toFixed(1) + ' ' + (c + r * Math.sin(a)).toFixed(1);
    }
    out += `<path d="${d}Z"/>`;
  }
  return `<svg viewBox="0 0 ${size} ${size}" fill="none" stroke="currentColor" stroke-width=".8" aria-hidden="true">${out}</svg>`;
}
