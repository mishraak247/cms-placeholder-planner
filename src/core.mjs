// cms-placeholder-planner — estimate how many bytes to reserve in a PDF
// signature /Contents placeholder before signing, so a bigger key, a longer
// certificate chain, or an RFC 3161 timestamp does not overflow the slot.
//
// Honest scope: this is a transparent size budget, not a signer and not a
// guarantee. Certificate sizes vary by issuer; measure your own chain with
// measurePemCertificates() or pass exact DER byte counts. Always test-sign
// one document with your real chain before shipping.

/** Signature value sizes. RSA is exact (modulus length). ECDSA is the DER
 * maximum for the curve (SEQUENCE of two INTEGERs, each up to field size + 1
 * sign byte); real signatures are usually a few bytes shorter, which is why
 * the planner also reports a low end. ML-DSA sizes are FIPS 204 values. */
export const KEY_TYPES = Object.freeze({
  "rsa-2048": { label: "RSA 2048", signatureBytes: 256, signatureBytesMin: 256, typicalCertBytes: 1250 },
  "rsa-3072": { label: "RSA 3072", signatureBytes: 384, signatureBytesMin: 384, typicalCertBytes: 1500 },
  "rsa-4096": { label: "RSA 4096", signatureBytes: 512, signatureBytesMin: 512, typicalCertBytes: 1762 },
  "ecdsa-p256": { label: "ECDSA P-256", signatureBytes: 72, signatureBytesMin: 68, typicalCertBytes: 850 },
  "ecdsa-p384": { label: "ECDSA P-384", signatureBytes: 104, signatureBytesMin: 100, typicalCertBytes: 950 },
  "ed25519": { label: "Ed25519", signatureBytes: 64, signatureBytesMin: 64, typicalCertBytes: 800 },
  "ml-dsa-44": { label: "ML-DSA-44 (post-quantum)", signatureBytes: 2420, signatureBytesMin: 2420, typicalCertBytes: 4200 },
  "ml-dsa-65": { label: "ML-DSA-65 (post-quantum)", signatureBytes: 3309, signatureBytesMin: 3309, typicalCertBytes: 5600 },
  "ml-dsa-87": { label: "ML-DSA-87 (post-quantum)", signatureBytes: 4627, signatureBytesMin: 4627, typicalCertBytes: 7600 },
});

/** Reserved-byte defaults seen in the wild / in library documentation.
 * 8192 and 9472 are the two defaults measured against in Dec 2026 reporting
 * on India's DSC key-size change; 16384 / 24576 are common larger reserves. */
export const COMMON_RESERVES = Object.freeze([8192, 9472, 16384, 24576]);

/** Bytes an ASN.1 DER length field occupies for a content of `contentBytes`.
 * Short form below 128; long form is 0x80|n followed by n length bytes. */
export function derLengthFieldBytes(contentBytes) {
  assertNonNegativeInt(contentBytes, "contentBytes");
  if (contentBytes < 128) return 1;
  let n = 0;
  for (let v = contentBytes; v > 0; v = Math.floor(v / 256)) n += 1;
  return 1 + n;
}

/** Tag byte + length field for one DER TLV wrapping `contentBytes`. */
export function derTlvOverhead(contentBytes) {
  return 1 + derLengthFieldBytes(contentBytes);
}

function assertNonNegativeInt(value, name) {
  if (!Number.isInteger(value) || value < 0) {
    throw new TypeError(`${name} must be a non-negative integer, got ${value}`);
  }
}

function keyInfo(key) {
  const info = KEY_TYPES[key];
  if (!info) {
    throw new RangeError(`unknown key type "${key}"; expected one of ${Object.keys(KEY_TYPES).join(", ")}`);
  }
  return info;
}

function resolveChain(chainCertBytes, chainCount, key, what) {
  if (Array.isArray(chainCertBytes)) {
    chainCertBytes.forEach((b, i) => assertNonNegativeInt(b, `${what}[${i}]`));
    return [...chainCertBytes];
  }
  const count = chainCount ?? 3;
  assertNonNegativeInt(count, `${what}Count`);
  return Array.from({ length: count }, () => keyInfo(key).typicalCertBytes);
}

/**
 * Plan a placeholder reservation.
 *
 * @param {object} opts
 * @param {string} [opts.signerKey="rsa-4096"] key in KEY_TYPES
 * @param {number[]} [opts.chainCertBytes] exact DER size of each embedded
 *   signer-chain certificate (leaf first). Overrides chainCount.
 * @param {number} [opts.chainCount=3] certificates embedded, sized with the
 *   typical certificate size for the signer key when exact sizes are unknown.
 * @param {null|{key?:string, chainCertBytes?:number[], chainCount?:number,
 *   tstInfoBytes?:number}} [opts.timestamp] RFC 3161 timestamp token budget;
 *   null/omitted means no timestamp.
 * @param {number} [opts.revocationBytes=0] embedded OCSP/CRL DER bytes.
 * @param {number} [opts.signedAttrsBytes=180] signed attributes allowance
 *   (content-type, message-digest, signing-time, signing-certificate-v2…).
 * @param {number} [opts.structureAllowanceBytes=320] CMS SignedData /
 *   SignerInfo scaffolding: OIDs, algorithm identifiers, issuer+serial,
 *   SET/SEQUENCE headers. Deliberately explicit so it can be tuned.
 * @param {number} [opts.marginPercent=15] safety margin on the estimate.
 * @param {number[]} [opts.reservedBytes] capacities to grade; defaults to
 *   COMMON_RESERVES.
 * @returns a breakdown with estimate, low end, recommended reservation
 *   (margin applied, aligned up to 256 bytes), hex-character counts (PDF
 *   /Contents is a hex string: 2 characters per byte), and a verdict per
 *   reserved capacity.
 */
export function planPlaceholder(opts = {}) {
  const signerKey = opts.signerKey ?? "rsa-4096";
  const signer = keyInfo(signerKey);
  const chain = resolveChain(opts.chainCertBytes, opts.chainCount, signerKey, "chainCertBytes");
  const revocationBytes = opts.revocationBytes ?? 0;
  const signedAttrsBytes = opts.signedAttrsBytes ?? 180;
  const structureAllowanceBytes = opts.structureAllowanceBytes ?? 320;
  const marginPercent = opts.marginPercent ?? 15;
  assertNonNegativeInt(revocationBytes, "revocationBytes");
  assertNonNegativeInt(signedAttrsBytes, "signedAttrsBytes");
  assertNonNegativeInt(structureAllowanceBytes, "structureAllowanceBytes");
  if (!(marginPercent >= 0 && marginPercent <= 200)) {
    throw new RangeError(`marginPercent must be between 0 and 200, got ${marginPercent}`);
  }

  const components = [];
  const add = (id, bytes, note) => components.push({ id, bytes, note });

  const certBytes = chain.reduce((a, b) => a + b, 0);
  add("certificates", certBytes, `${chain.length} embedded certificate(s), DER bytes`);
  add("signature", signer.signatureBytes + derTlvOverhead(signer.signatureBytes),
    `${signer.label} signature value + OCTET STRING header`);
  add("signedAttrs", signedAttrsBytes, "signed attributes allowance");
  add("structure", structureAllowanceBytes, "CMS SignedData / SignerInfo scaffolding allowance");
  if (revocationBytes > 0) add("revocation", revocationBytes, "embedded OCSP / CRL material");

  let timestampLowSaving = 0;
  if (opts.timestamp) {
    const tsKey = opts.timestamp.key ?? signerKey;
    const ts = keyInfo(tsKey);
    const tsChain = resolveChain(opts.timestamp.chainCertBytes, opts.timestamp.chainCount ?? 2, tsKey, "timestamp.chainCertBytes");
    const tstInfoBytes = opts.timestamp.tstInfoBytes ?? 220;
    assertNonNegativeInt(tstInfoBytes, "timestamp.tstInfoBytes");
    const tsBytes =
      tsChain.reduce((a, b) => a + b, 0) +
      ts.signatureBytes + derTlvOverhead(ts.signatureBytes) +
      tstInfoBytes + 160; // unsignedAttrs wrapper + token scaffolding allowance
    add("timestamp", tsBytes,
      `RFC 3161 token: ${tsChain.length} TSA certificate(s), ${ts.label} signature, TSTInfo allowance`);
    timestampLowSaving = ts.signatureBytes - ts.signatureBytesMin;
  }

  const estimatedBytes = components.reduce((a, c) => a + c.bytes, 0);
  const lowBytes = estimatedBytes
    - (signer.signatureBytes - signer.signatureBytesMin)
    - timestampLowSaving;
  const recommendedBytes = Math.ceil((estimatedBytes * (1 + marginPercent / 100)) / 256) * 256;

  const reserved = opts.reservedBytes ?? COMMON_RESERVES;
  const verdicts = reserved.map((capacity) => {
    assertNonNegativeInt(capacity, "reservedBytes entry");
    return {
      reservedBytes: capacity,
      fitsEstimate: capacity >= estimatedBytes,
      fitsRecommended: capacity >= recommendedBytes,
      headroomBytes: capacity - estimatedBytes,
      verdict: capacity >= recommendedBytes ? "comfortable"
        : capacity >= estimatedBytes ? "tight" : "overflow",
    };
  });

  return {
    signerKey,
    chainCertBytes: chain,
    components,
    estimatedBytes,
    lowBytes,
    marginPercent,
    recommendedBytes,
    // PDF /Contents holds hex: every reserved byte costs 2 file characters.
    estimatedHexChars: estimatedBytes * 2,
    recommendedHexChars: recommendedBytes * 2,
    verdicts,
    warnings: [
      "Estimate, not a guarantee: certificate sizes vary by issuer — measure your real chain.",
      "Test-sign one document with the real chain and timestamp authority before shipping.",
    ],
  };
}

/** Side-by-side presets. Certificate sizes are the typical values above;
 * the India DSC pair shows the 1 Jan 2027 CCA key-size change
 * (RSA 2048 → 4096, P-256 → P-384 for fresh DSCs) with a timestamp. */
export const PRESETS = Object.freeze({
  "india-dsc-2026": { signerKey: "rsa-2048", chainCount: 3, timestamp: { key: "rsa-2048", chainCount: 2 } },
  "india-dsc-2027": { signerKey: "rsa-4096", chainCount: 3, timestamp: { key: "rsa-4096", chainCount: 2 } },
  "india-dsc-2027-ecc": { signerKey: "ecdsa-p384", chainCount: 3, timestamp: { key: "ecdsa-p384", chainCount: 2 } },
  "rsa-4096-no-timestamp": { signerKey: "rsa-4096", chainCount: 3 },
  "ml-dsa-65-future": { signerKey: "ml-dsa-65", chainCount: 3, timestamp: { key: "ml-dsa-65", chainCount: 2 } },
});

export function planPreset(name, overrides = {}) {
  const preset = PRESETS[name];
  if (!preset) throw new RangeError(`unknown preset "${name}"; expected one of ${Object.keys(PRESETS).join(", ")}`);
  return planPlaceholder({ ...structuredClone(preset), ...overrides });
}

/**
 * Measure exact DER byte sizes of PEM certificates pasted by the user.
 * Certificates are public; private keys are refused outright so nobody
 * pastes a secret into a sizing tool.
 * @returns {{count:number, sizes:number[], totalBytes:number}}
 */
export function measurePemCertificates(text) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  if (/PRIVATE KEY/.test(text)) {
    throw new Error("Refusing to read a private key. Paste certificates only — they are public.");
  }
  const blocks = [...text.matchAll(/-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----/g)];
  if (blocks.length === 0) throw new Error("No PEM certificate block found.");
  const sizes = blocks.map(([, body]) => {
    const b64 = body.replace(/\s+/g, "");
    if (b64.length % 4 !== 0) throw new Error("Malformed base64 in certificate block.");
    const padding = b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0;
    return (b64.length / 4) * 3 - padding;
  });
  return { count: sizes.length, sizes, totalBytes: sizes.reduce((a, b) => a + b, 0) };
}
