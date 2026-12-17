// Fastest log secret redactor: mask API keys, emails, and card numbers.
// Order matters and matches the brief exactly: keys first, then emails on
// the key-redacted text, then cards on the result. Instead of running the
// three regexes over the whole log (the email pattern backtracks badly on
// long word tokens), keys and emails are found with anchored scans:
// Buffer.indexOf jumps straight to each "k_" / "@" candidate in native
// code, and only the short neighbourhood around a candidate is examined
// byte by byte. Cards keep a regex, but spelled out digit by digit
// (\d\d\d\d instead of \d{4}), which V8 scans far faster, over a latin1
// view of the bytes so every non-matching byte round-trips exactly.

const fs = typeof require === 'function' ? require('fs') : process.getBuiltinModule('fs');

// Byte classes for the three anchored scans.
const KEYT = new Uint8Array(256); // [A-Za-z0-9_-]  key tail
const LOCT = new Uint8Array(256); // [A-Za-z0-9._%+-] email local part
const DOMT = new Uint8Array(256); // [A-Za-z0-9.-]  email domain part
const LETT = new Uint8Array(256); // [A-Za-z]       email TLD
for (let c = 48; c < 58; c++) KEYT[c] = LOCT[c] = DOMT[c] = 1;
for (let c = 65; c < 91; c++) KEYT[c] = LOCT[c] = DOMT[c] = LETT[c] = 1;
for (let c = 97; c < 123; c++) KEYT[c] = LOCT[c] = DOMT[c] = LETT[c] = 1;
KEYT[95] = KEYT[45] = 1;
LOCT[46] = LOCT[95] = LOCT[37] = LOCT[43] = LOCT[45] = 1;
DOMT[46] = DOMT[45] = 1;

const KBUF = Buffer.from('k_');
const KEYBUF = Buffer.from('[KEY]');
const EMBUF = Buffer.from('[EMAIL]');
const CARDBUF = Buffer.from('[CARD]');
const CARD = /\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g;

const name = fs.readdirSync('/input')[0];
const buf = fs.readFileSync('/input/' + name);
const n = buf.length;

// Pass 1: API keys /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g as intervals.
// Every prefix ends in "k_", so indexOf('k_') finds every candidate; the
// byte before it decides whether it is sk_/pk_ or the tail of mfk_.
const keys = [];
let pos = 0;
while (true) {
  const k = buf.indexOf(KBUF, pos);
  if (k < 0) break;
  let start = -1;
  const p = k > 0 ? buf[k - 1] : 0;
  if (p === 115 || p === 112) start = k - 1; // s / p
  else if (p === 102 && k > 1 && buf[k - 2] === 109) start = k - 2; // m f
  if (start < 0) { pos = k + 2; continue; }
  let e = k + 2;
  while (e < n && KEYT[buf[e]]) e++;
  if (e - k >= 14) { keys.push(start, e); pos = e; } // tail of 12+
  else pos = k + 2;
}

// Pass 2: emails on the key-redacted text, as intervals in the original
// coordinates. A key interval acts as the "[KEY]" barrier it becomes:
// local-part expansion stops at its end, domain expansion at its start,
// so e.g. john.sk_...@corp.com stays john.[KEY]@corp.com, not an email.
const emails = [];
pos = 0;
let lastEnd = 0;
let ki = 0;
while (true) {
  const a = buf.indexOf(64, pos); // '@'
  if (a < 0) break;
  while (ki < keys.length && keys[ki + 1] <= a) ki += 2;
  let barrier = lastEnd;
  if (ki >= 2 && keys[ki - 1] > barrier) barrier = keys[ki - 1];
  let l = a;
  while (l > barrier && LOCT[buf[l - 1]]) l--;
  if (l === a) { pos = a + 1; continue; }
  let rLimit = n;
  if (ki < keys.length && keys[ki] > a) rLimit = keys[ki];
  let r = a + 1;
  while (r < rLimit && DOMT[buf[r]]) r++;
  // The regex domain [A-Za-z0-9.-]+\.[A-Za-z]{2,} backtracks to the
  // rightmost dot that still has two letters after it; find it directly.
  let letters = 0, d = -1, tld = 0;
  for (let i = r - 1; i > a + 1; i--) {
    const c = buf[i];
    if (LETT[c]) letters++;
    else if (c === 46) { if (letters >= 2) { d = i; tld = letters; break; } letters = 0; }
    else letters = 0;
  }
  if (d < 0) { pos = a + 1; continue; }
  const e = d + 1 + tld;
  emails.push(l, e);
  lastEnd = e;
  pos = e;
}

// Apply the key/email intervals into one preallocated buffer (a single
// memcpy pass; string joins of slices are several times slower).
let t = buf;
if (keys.length || emails.length) {
  let total = n;
  for (let i = 0; i < keys.length; i += 2) total -= keys[i + 1] - keys[i] - 5;
  for (let i = 0; i < emails.length; i += 2) total -= emails[i + 1] - emails[i] - 7;
  t = Buffer.allocUnsafe(total);
  let last = 0, off = 0, i = 0, j = 0;
  while (i < keys.length || j < emails.length) {
    let s, e, rep;
    if (j >= emails.length || (i < keys.length && keys[i] < emails[j])) {
      s = keys[i]; e = keys[i + 1]; rep = KEYBUF; i += 2;
    } else {
      s = emails[j]; e = emails[j + 1]; rep = EMBUF; j += 2;
    }
    off += buf.copy(t, off, last, s);
    off += rep.copy(t, off);
    last = e;
  }
  buf.copy(t, off, last);
}

// Pass 3: cards over a latin1 view (byte-exact for any UTF-8 input).
// Collect match intervals with exec and write the untouched slices plus
// "[CARD]" markers with writev, instead of materialising a replaced
// string and re-encoding it: two whole-buffer allocations saved.
const str = t.toString('latin1');
let m, last = 0, parts = null;
while ((m = CARD.exec(str)) !== null) {
  if (!parts) parts = [];
  parts.push(t.subarray(last, m.index), CARDBUF);
  last = m.index + m[0].length;
}
const fd = fs.openSync('/output/' + name.replace(/\.in$/, '.out'), 'w');
if (!parts) {
  fs.writeSync(fd, t);
} else {
  parts.push(t.subarray(last));
  for (let i = 0; i < parts.length; i += 1024) {
    fs.writevSync(fd, parts.slice(i, i + 1024));
  }
}
fs.closeSync(fd);
