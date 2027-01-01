# Research — 1 January 2027

## Problem and evidence

A PDF signature `/Contents` placeholder must be sized before signing. Two
things changed the arithmetic for a large population on a fixed date:

- India's Controller of Certifying Authorities (CCA), Office Order
  E-3186222/1366/2026-27 dated 8 Dec 2026: fresh end-user Digital Signature
  Certificates capped at one-year validity from 8 Dec 2026, and from
  **1 Jan 2027** fresh DSC issuance with RSA 2048 / ECC P-256 stops — fresh
  DSCs use **RSA 4096 / ECC P-384**.
  Sources: ET Government report on the CCA order
  (https://government.economictimes.indiatimes.com/news/digital-india/india-strengthens-digital-signature-security-prepares-for-transition-to-post-quantum-cryptography/136586556);
  TaxGuru summary with the order text
  (https://taxguru.in/chartered-accountant/cca-restricts-fresh-digital-signature-certificate-dsc-validity-year-validity.html).
- Measured consequence (FlowVerify, Dec 2026,
  https://www.flowverify.co/blog/dsc-key-size-rsa-4096-pdf-signature-placeholder):
  a PDF signature with a full RSA-2048 chain + timestamp took 8,128 bytes;
  RSA-4096 signer + RSA-2048 timestamp 9,921; RSA-4096 + RSA-4096 timestamp
  **11,713 bytes**. Two widely used PDF libraries reserve 8,192 and 9,472
  bytes by default — both overflow. Each RSA certificate grew by exactly
  512 bytes (256 public key + 256 issuer signature); an RSA signature is
  512 bytes, 684 in Base64.

## Existing solutions and the gap

- Commercial PDF toolkits (e.g. the Delphi PDF library documented at
  loslab.com) estimate `/Contents` capacity internally from chain / CRL /
  OCSP / timestamp sizes with a safety margin — proof the need is real, but
  locked inside a paid, platform-specific product, not an auditable budget.
- Placeholder-insertion libraries (e.g. `@signpdf/placeholder-pdf-lib`)
  insert the slot; sizing it correctly for the chain is left to the caller.
- Signature-size charts count the signature value only.
- No standalone, free, offline planner found that budgets chain +
  signature + signed attributes + timestamp token + revocation + hex
  doubling, grades common reserved capacities, and can gate CI.

## Standards used

- RFC 5652 (CMS): SignedData / SignerInfo structure — certificates set,
  signedAttrs, signature OCTET STRING, unsignedAttrs (timestamp token).
- RFC 3161: Time-Stamp Protocol token (itself a CMS SignedData).
- ASN.1 DER length encoding (short form < 128, long form thereafter).
- FIPS 204: ML-DSA signature sizes (44 → 2,420 B, 65 → 3,309 B,
  87 → 4,627 B) for the post-quantum preset.

## Skill learned and applied

ASN.1 DER size accounting for CMS SignedData: which components scale with
key size (signature value, each certificate's public key + issuer
signature), which are fixed scaffolding, and where variable-length encoding
(ECDSA INTEGERs, DER length fields) forces a range instead of a point
estimate. Proof: boundary tests at DER length 127/128/255/256/65535/65536,
ECDSA maximum derivation (P-384 = 104 B), hand-computed plan total, and a
300-case monotonicity property test — 13/13 passing.

Creative twist: the "two clocks" preset pair — `india-dsc-2026` vs
`india-dsc-2027` graded against the old 8,192-byte default in one command,
plus a PEM measurer that sizes your real (public) certificates and refuses
private keys unread.

## Name collision check (1 Jan 2027)

- `cms-placeholder-planner`: no exact GitHub repository found in web search;
  no npm package found (`site:npmjs.com/package/cms-placeholder-planner`
  returned no results). Rejected names: `pdf-signature-size-planner`,
  `signature-placeholder-planner` (clearer concept collision with
  placeholder-insertion libraries; "signature placement planner" tools also
  pollute that search space).

## Licence audit

No third-party code adopted. References above are factual/standards sources
summarised in our own words; the commercial toolkit documentation was read
only to confirm the gap, nothing copied. This repo is original code, MIT.

## Breakout score — 15/20

- Uniqueness 4: dated regulatory break + exact/allowance budget + CI gate;
  no free equivalent found.
- Shareability 3: one-command overflow demo; niche but screenshot-clear.
- Audience 4: every PDF-signing service, DSC-based workflow, and e-sign
  developer globally; India wedge today, ML-DSA preset tomorrow.
- Timing 4: the key-size change took effect the day this was built.
