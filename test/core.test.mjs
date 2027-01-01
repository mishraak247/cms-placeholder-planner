import { test } from "node:test";
import assert from "node:assert/strict";
import {
  KEY_TYPES, derLengthFieldBytes, derTlvOverhead,
  planPlaceholder, planPreset, measurePemCertificates,
} from "../src/core.mjs";
import { STRINGS } from "../src/i18n.mjs";
import { run } from "../src/cli.mjs";

test("DER length field boundaries are exact", () => {
  assert.equal(derLengthFieldBytes(0), 1);
  assert.equal(derLengthFieldBytes(127), 1);   // short form max
  assert.equal(derLengthFieldBytes(128), 2);   // long form, 1 length byte
  assert.equal(derLengthFieldBytes(255), 2);
  assert.equal(derLengthFieldBytes(256), 3);
  assert.equal(derLengthFieldBytes(65535), 3);
  assert.equal(derLengthFieldBytes(65536), 4);
  assert.equal(derTlvOverhead(256), 1 + 3);
});

test("RSA signature size is exactly modulus length", () => {
  assert.equal(KEY_TYPES["rsa-2048"].signatureBytes, 256);
  assert.equal(KEY_TYPES["rsa-4096"].signatureBytes, 512);
});

test("ECDSA DER maximum: P-256 = 72, P-384 = 104", () => {
  // SEQUENCE header 2 + two INTEGERs of (2 header + field+1) each.
  assert.equal(KEY_TYPES["ecdsa-p256"].signatureBytes, 2 + 2 * (2 + 33));
  assert.equal(KEY_TYPES["ecdsa-p384"].signatureBytes, 2 + 2 * (2 + 49));
});

test("known-value plan: RSA-4096, 3 typical certs, no timestamp", () => {
  const plan = planPlaceholder({ signerKey: "rsa-4096", chainCount: 3 });
  // certs 3*1762=5286, signature 512+4, signedAttrs 180, structure 320
  assert.equal(plan.estimatedBytes, 5286 + 516 + 180 + 320);
  assert.equal(plan.lowBytes, plan.estimatedBytes); // RSA has no size variance
  assert.equal(plan.recommendedHexChars, plan.recommendedBytes * 2);
  assert.equal(plan.recommendedBytes % 256, 0);
  assert.ok(plan.recommendedBytes >= plan.estimatedBytes * 1.15);
});

test("exact certificate sizes override typical sizes", () => {
  const plan = planPlaceholder({ signerKey: "rsa-2048", chainCertBytes: [1000, 900] });
  assert.equal(plan.components.find((c) => c.id === "certificates").bytes, 1900);
});

test("India DSC 2027 preset overflows the old 8192 default; 2026 fits it", () => {
  const before = planPreset("india-dsc-2026");
  const after = planPreset("india-dsc-2027");
  assert.ok(after.estimatedBytes > before.estimatedBytes);
  assert.equal(after.verdicts.find((v) => v.reservedBytes === 8192).verdict, "overflow");
  assert.equal(before.verdicts.find((v) => v.reservedBytes === 8192).verdict, "tight");
});

test("timestamp adds a component and grows the estimate", () => {
  const plain = planPlaceholder({ signerKey: "rsa-4096", chainCount: 3 });
  const stamped = planPlaceholder({
    signerKey: "rsa-4096", chainCount: 3,
    timestamp: { key: "rsa-4096", chainCount: 2 },
  });
  assert.ok(stamped.estimatedBytes > plain.estimatedBytes);
  assert.ok(stamped.components.some((c) => c.id === "timestamp"));
});

test("ECDSA low end is below the maximum-based estimate", () => {
  const plan = planPlaceholder({ signerKey: "ecdsa-p384", chainCount: 3 });
  assert.equal(plan.estimatedBytes - plan.lowBytes, 4);
});

test("PEM measurement counts DER bytes exactly and refuses private keys", () => {
  const der = Buffer.alloc(300, 7);
  const pem = `-----BEGIN CERTIFICATE-----\n${der.toString("base64")}\n-----END CERTIFICATE-----`;
  assert.deepEqual(measurePemCertificates(pem), { count: 1, sizes: [300], totalBytes: 300 });
  assert.throws(() => measurePemCertificates("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"),
    /private key/);
  assert.throws(() => measurePemCertificates("no certs here"), /No PEM/);
});

test("invalid inputs are rejected, never guessed", () => {
  assert.throws(() => planPlaceholder({ signerKey: "rsa-1024" }), RangeError);
  assert.throws(() => planPlaceholder({ chainCertBytes: [-1] }), TypeError);
  assert.throws(() => planPlaceholder({ marginPercent: 500 }), RangeError);
  assert.throws(() => planPreset("nope"), RangeError);
});

test("EN/HI/MR string parity", () => {
  const keys = Object.keys(STRINGS.en).sort();
  assert.deepEqual(Object.keys(STRINGS.hi).sort(), keys);
  assert.deepEqual(Object.keys(STRINGS.mr).sort(), keys);
});

test("CLI exit code 1 on overflow, 0 when comfortable, JSON parses", () => {
  assert.equal(run(["--preset", "india-dsc-2027", "--reserved", "8192"]).code, 1);
  assert.equal(run(["--preset", "india-dsc-2027", "--reserved", "24576"]).code, 0);
  const parsed = JSON.parse(run(["--preset", "india-dsc-2027", "--json"]).output);
  assert.equal(parsed.signerKey, "rsa-4096");
});

test("property: bigger key / longer chain / more margin never shrinks the plan (300 cases)", () => {
  let seed = 42;
  const rand = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
  const keys = Object.keys(KEY_TYPES);
  for (let i = 0; i < 300; i += 1) {
    const key = keys[Math.floor(rand() * keys.length)];
    const chain = 1 + Math.floor(rand() * 5);
    const margin = Math.floor(rand() * 60);
    const base = planPlaceholder({ signerKey: key, chainCount: chain, marginPercent: margin });
    const longer = planPlaceholder({ signerKey: key, chainCount: chain + 1, marginPercent: margin });
    const safer = planPlaceholder({ signerKey: key, chainCount: chain, marginPercent: margin + 10 });
    assert.ok(longer.estimatedBytes >= base.estimatedBytes);
    assert.ok(safer.recommendedBytes >= base.recommendedBytes);
    assert.ok(base.recommendedBytes >= base.estimatedBytes);
    assert.ok(base.lowBytes <= base.estimatedBytes);
    assert.equal(base.estimatedHexChars, base.estimatedBytes * 2);
  }
});
