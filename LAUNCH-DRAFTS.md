# Launch drafts — for Harsh's approval, never auto-post

## Reddit (r/programming / r/cryptography style)
Title: India's digital-signature keys doubled today. Your PDF placeholder probably didn't.

From 1 Jan 2027, fresh Indian DSCs are RSA-4096/P-384 instead of
RSA-2048/P-256. A measured RSA-4096 chain + timestamp signature is 11,713
bytes; two popular PDF libraries reserve 8,192 / 9,472 by default. I built a
free offline planner that budgets chain + signature + timestamp + revocation
+ hex doubling, grades your current reservation, and exits 1 in CI on
overflow. Estimate with explicit allowances, not a guarantee — measure your
real chain (PEM measurer included, private keys refused).

## X / LinkedIn
Your PDF signature placeholder was sized for RSA-2048. India's DSCs went
RSA-4096 today. Measured: 11,713 bytes vs 8,192-byte library defaults.
Free offline planner + CLI CI gate: cms-placeholder-planner. EN/HI/MR.

## dev.to / Hashnode outline
1. The placeholder you size before you can sign.
2. What the CCA order changed on 1 Jan 2027.
3. Anatomy of the bytes: chain, signature, signedAttrs, timestamp, hex.
4. Exact vs allowance: DER accounting and the ECDSA range.
5. Gate it in CI; test-sign before shipping.

## Product Hunt
Tagline: Reserve enough bytes for your PDF signature — before the bigger key overflows it.
Gallery: CLI overflow output, web demo verdict table, 2026 vs 2027 presets.

## Show HN
Briefing notes only — Harsh hand-writes the HN text himself.
