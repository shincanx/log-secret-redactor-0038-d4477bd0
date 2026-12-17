# Fastest Log Secret Redactor: Mask PII & Keys

![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)
![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/shincanx/log-secret-redactor-0038-d4477bd0/rank.svg)
![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/shincanx/log-secret-redactor-0038-d4477bd0/reward.svg)

Entry for the make.fun bounty
[Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f).

`main.ts` (Node.js 22, standard library only) reads the log from
`/input/<id>.in` and writes the sanitized log to `/output/<id>.out`,
replacing API keys with `[KEY]`, email addresses with `[EMAIL]`, and
16-digit card sequences with `[CARD]`, in that order, leaving every
other byte untouched.

## How it is fast

Running the three brief regexes over the whole log is slow: the email
pattern backtracks on every long word token. Instead:

- **Keys** are found by anchored scan — every `sk_`/`pk_`/`mfk_` prefix
  ends in `k_`, so `Buffer.indexOf('k_')` jumps natively to each
  candidate and only its tail is checked byte by byte.
- **Emails** are anchored on `@` the same way: expand the local part
  left and the domain right from each `@`, then take the rightmost dot
  with two letters after it (exactly where the regex backtracks to).
  Key intervals act as the `[KEY]` barrier they become, so the pass
  order semantics are preserved without materialising intermediate text.
- Key/email intervals are applied into one preallocated buffer (single
  memcpy pass; joining string slices is several times slower).
- **Cards** keep a regex over a latin1 view of the bytes (byte-exact for
  any UTF-8), but spelled out digit by digit — `\d\d\d\d` instead of
  `\d{4}` — which V8 scans far faster. Matches are collected with
  `exec` and the output is written with `writev` from untouched slices,
  saving a replaced-string allocation and a re-encode.

Local benchmark (CPU ms, interleaved min, 4 MiB synthetic logs) versus
the previous entry's approach (latin1 segment scan + `{4}` card regex +
string joins): sparse secrets 2.7 vs 17.5, no secrets 6.0 vs 9.9,
dense secrets 9.6 vs 20.4, adversarial long tokens 4.8 vs 10.5;
1 MiB sparse 0.95 vs 4.34. Correctness fuzzed against the oracle
three-regex implementation on 20,000 random soups plus the brief's
edge cases, and byte-compared on the kit's public examples.

## License

MIT — see [LICENSE](LICENSE).
