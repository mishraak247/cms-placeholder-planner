# CMS Placeholder Planner

**How many bytes should your PDF signature placeholder reserve — before the bigger key overflows it?**

![CI](https://img.shields.io/badge/CI-Node%2018%2F20%2F22-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-green)
![Version](https://img.shields.io/badge/version-0.1.0-orange)
![Offline](https://img.shields.io/badge/offline-no%20upload-brightgreen)

A PDF digital signature is written into a `/Contents` placeholder whose size
must be fixed **before** signing. Reserve too little and signing fails at the
last step; reserve blindly and every document carries dead hex. The right
number depends on the signer key, the embedded certificate chain, revocation
material, and whether an RFC 3161 timestamp token rides along — and it just
changed for a whole country: from **1 January 2027**, India's Controller of
Certifying Authorities stopped fresh Digital Signature Certificates being
issued with RSA 2048 / ECC P-256 keys; fresh DSCs use **RSA 4096 / P-384**,
with validity capped at one year. Measured Dec 2026, a full RSA-4096 chain
with an RSA-4096 timestamp needed **11,713 bytes** — overflowing the 8,192
and 9,472-byte reservations two widely used PDF libraries default to.

This tool turns that surprise into a budget you can see, tune, and test in CI.

## Try it

- **Web demo:** open `index.html` (or the GitHub Pages copy once published).
  Pick a key, chain length, and timestamp; verdicts update live. EN/HI/MR.
- **CLI:** no install, Node ≥ 18, zero dependencies.

```bash
node src/cli.mjs --preset india-dsc-2027 --reserved 8192
```

Real output:

```text
Signer: RSA 4096 · chain: 3 certificate(s) [1762, 1762, 1762] DER bytes
  certificates      5286 bytes  — 3 embedded certificate(s), DER bytes
  signature          516 bytes  — RSA 4096 signature value + OCTET STRING header
  signedAttrs        180 bytes  — signed attributes allowance
  structure          320 bytes  — CMS SignedData / SignerInfo scaffolding allowance
  timestamp         4420 bytes  — RFC 3161 token: 2 TSA certificate(s), RSA 4096 signature, TSTInfo allowance
Estimated CMS size:      10722 bytes (low end 10722)
Recommended reservation: 12544 bytes (15% margin, 256-aligned) = 25088 hex chars in /Contents
  reserved 8192: OVERFLOW (headroom -2530 bytes vs estimate)
```

Exit code is `1` when a `--reserved` capacity overflows, so CI can gate a
signing-service deploy on it. `--json` gives the full breakdown.

## What it models — and what it refuses to fake

- **Exact where exactness exists:** RSA signature = modulus length
  (2048 → 256 B, 4096 → 512 B); ECDSA DER maximum (P-256 → 72 B,
  P-384 → 104 B) with a low end, because real ECDSA signatures shrink;
  ASN.1 DER length-field sizes at every boundary; PEM certificate DER sizes
  measured from the actual base64.
- **Explicit allowances, never hidden constants:** signed attributes,
  CMS scaffolding, TSTInfo — each is a named, tunable parameter.
- **The hex trap, stated:** `/Contents` is a hex string, so every reserved
  byte costs **2 characters** in the file.
- **Refusals:** private keys pasted into the certificate measurer are
  rejected unread; unknown key types and negative sizes throw instead of
  being guessed.
- **Honest status:** this is an estimator, not a signer and not a guarantee.
  Certificate sizes vary by issuer (the presets use typical sizes — measure
  your own chain), and you should test-sign one document with your real
  chain and timestamp authority before shipping.

## Library

```js
import { planPlaceholder, planPreset, measurePemCertificates } from "./src/core.mjs";

const plan = planPreset("india-dsc-2027");
plan.estimatedBytes;     // 10722
plan.recommendedBytes;   // 12544
plan.verdicts;           // [{ reservedBytes: 8192, verdict: "overflow", … }, …]

const mine = planPlaceholder({
  signerKey: "ecdsa-p384",
  chainCertBytes: measurePemCertificates(pemText).sizes, // exact, not typical
  timestamp: { key: "ecdsa-p384", chainCount: 2 },
  revocationBytes: 1400, // embedded OCSP response
});
```

Presets: `india-dsc-2026`, `india-dsc-2027`, `india-dsc-2027-ecc`,
`rsa-4096-no-timestamp`, `ml-dsa-65-future` (post-quantum sizing, FIPS 204
signature sizes). Keys: RSA 2048/3072/4096, ECDSA P-256/P-384, Ed25519,
ML-DSA-44/65/87.

## Why existing options fail

- PDF libraries hard-code a reservation (8,192 / 9,472 bytes measured in the
  wild) sized for yesterday's keys; the failure appears only when a real
  RSA-4096 + timestamp signature is written.
- Commercial PDF toolkits estimate internally, but the estimate is locked
  inside a paid, platform-specific library — not a free, auditable budget a
  small signing service can run in CI.
- Generic "signature size" charts count the signature value only and forget
  the chain, the timestamp token, revocation material, and hex doubling —
  which is most of the bytes.

## Tests

```bash
npm test   # node --test, 13 tests
```

Known-value tests (DER length boundaries 127/128/255/256/65535/65536, RSA
and ECDSA signature sizes, a hand-computed plan total, PEM measurement) plus
a 300-case property test: longer chains and bigger margins never shrink the
plan, the recommendation always covers the estimate, hex is always 2×.

## Roadmap

- Import a real signed PDF and compare predicted vs actual `/Contents` size.
- PAdES profile presets (B-B / B-T / B-LT) with revocation defaults.
- More locales beyond EN/HI/MR; calibrated typical-certificate sizes per CA.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports:
[SECURITY.md](SECURITY.md). Research and sources:
[docs/research.md](docs/research.md).

## Licence

MIT — see [LICENSE](LICENSE).
