# web-bot-auth-directory-checker

A small checker for a Web Bot Auth key directory — the JWKS document an
agent publishes at `/.well-known/http-message-signatures-directory` under
draft-ietf-webbotauth-httpsig-protocol-01 (IETF Web Bot Auth working
group). It reads a directory document you supply, plus a time you supply,
and refuses the directory when its own claims break the draft's directory
rules.

## What it checks

- Every key carries the members the draft requires, in the right shape:
  key type, curve or material of the right length, and key material that
  decodes cleanly.
- A key's `use`, when present, is `sig`.
- A key's `alg`, when present, is a JOSE algorithm name that fits the key
  (draft -01 keeps the JWK `alg` namespace separate from the signature
  `alg` namespace; this checker follows -01). A symmetric algorithm never
  fits a published key.
- A key's `kid` is the key's RFC 7638 thumbprint, recomputed from the key
  itself — the draft's Section 5.2 rule.
- The validity window is not empty or already passed, and no expired key
  is still published (the draft's rotation steps end with removing
  expired keys).
- No key material appears twice — and when two directories are supplied
  together, the same key material is not published in both.

## What it does not do — the limits, plainly

- It checks documents you supply. It fetches nothing from the network.
- It verifies no signature. A pass says the directory is internally
  consistent with the draft's directory rules; it never says a request
  signature verifies, and it never says an operator is honest. The draft
  reserves those questions to origin policy.
- It is bound to draft -01 as published on 29 October 2026. A later
  revision can change a rule; re-read the current draft before relying
  on a result.
- The thumbprint code is anchored against RFC 8037 Appendix A.3: it
  reproduces that appendix's published example exactly.

## The finding it was built around

Section 5.5.1 of the draft (both -00 and -01) prints an example directory
whose `kid` does not recompute as the thumbprint of the key it labels.
The printed kid is `NFcWBst6DXG-N35nHdzMrioWntdzNZghQSkjHNMMSjw`; the
key's thumbprint is `poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U`. The
draft's own Appendix E.2.3 publishes the same key with the recomputed
kid, so the draft currently disagrees with itself. An independent
recomputation (a short Python script over the RFC 7638 recipe, anchored
on the same RFC 8037 example) agrees with both values above.

`examples/draft-01-example-directory.json` is the example as printed —
this checker refuses it, on the kid rule.
`examples/corrected-01-directory.json` is the same directory with the kid
corrected — it passes inside its window and is refused after it, on the
expired-key rule.

## Build and run

One Rust file, no crates. Rust 2021 edition.

```
rustc --edition 2021 -O webbotauth-directory-check.rs -o webbotauth-directory-check
./webbotauth-directory-check 1713000000 examples/corrected-01-directory.json
```

The first argument is the current time as Unix seconds; the checker
judges validity windows against the time you give it, never against a
clock of its own. One or two directory files may follow.

## Tests

```
rustc --edition 2021 -D warnings --test webbotauth-directory-check.rs -o checker-tests
./checker-tests
```

17 tests, covering each rule above, including the draft's printed
example (refused) and its corrected form (accepted inside its window).

## Licence

MIT — see LICENSE.
