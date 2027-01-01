# Contributing

- Zero dependencies, offline, no upload — keep it that way. The tool must
  never accept or store a private key; certificates only.
- Every size claim needs a source or a measurement: link the RFC, standard,
  or your measured chain (issuer + DER sizes) in the PR.
- Allowances stay explicit parameters, never hidden constants.
- Run `npm test` before a PR; add a known-value test for any new key type
  or preset. Hindi/Marathi strings must stay in parity with English
  (a test enforces this).
- Calibration data welcome: predicted vs actual `/Contents` size from a real
  signed PDF, with key type, chain sizes, and timestamp on/off.
