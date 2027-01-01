#!/usr/bin/env node
// CLI: plan a PDF signature /Contents reservation.
// Exit codes: 0 ok · 1 a --reserved capacity overflows the recommendation · 2 usage/input error
import { planPlaceholder, planPreset, PRESETS, KEY_TYPES } from "./core.mjs";

const HELP = `cms-placeholder-planner — reserve enough bytes for a PDF CMS signature

Usage:
  node src/cli.mjs [--preset NAME] [--signer KEY] [--chain N]
                   [--cert-bytes 1250,1100,900] [--timestamp-key KEY]
                   [--revocation-bytes N] [--margin PCT]
                   [--reserved BYTES] [--json]

Presets: ${Object.keys(PRESETS).join(", ")}
Keys:    ${Object.keys(KEY_TYPES).join(", ")}

Examples:
  node src/cli.mjs --preset india-dsc-2027 --reserved 8192
  node src/cli.mjs --signer ecdsa-p384 --chain 3 --timestamp-key ecdsa-p384 --json
`;

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") out.help = true;
    else if (arg === "--json") out.json = true;
    else if (arg.startsWith("--")) {
      const value = argv[i + 1];
      if (value === undefined) throw new Error(`missing value for ${arg}`);
      out[arg.slice(2)] = value;
      i += 1;
    } else throw new Error(`unexpected argument: ${arg}`);
  }
  return out;
}

function intArg(value, name) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0) throw new Error(`--${name} must be a non-negative integer`);
  return n;
}

export function run(argv) {
  const args = parseArgs(argv);
  if (args.help) return { code: 0, output: HELP };

  const overrides = {};
  if (args.signer) overrides.signerKey = args.signer;
  if (args.chain) overrides.chainCount = intArg(args.chain, "chain");
  if (args["cert-bytes"]) {
    overrides.chainCertBytes = args["cert-bytes"].split(",").map((s) => intArg(s.trim(), "cert-bytes"));
  }
  if (args["timestamp-key"]) overrides.timestamp = { key: args["timestamp-key"], chainCount: 2 };
  if (args["no-timestamp"]) overrides.timestamp = null;
  if (args["revocation-bytes"]) overrides.revocationBytes = intArg(args["revocation-bytes"], "revocation-bytes");
  if (args.margin) overrides.marginPercent = Number(args.margin);
  if (args.reserved) overrides.reservedBytes = [intArg(args.reserved, "reserved")];

  const plan = args.preset ? planPreset(args.preset, overrides) : planPlaceholder(overrides);
  const overflow = plan.verdicts.some((v) => v.verdict === "overflow");

  if (args.json) return { code: overflow ? 1 : 0, output: JSON.stringify(plan, null, 2) + "\n" };

  const lines = [
    `Signer: ${KEY_TYPES[plan.signerKey].label} · chain: ${plan.chainCertBytes.length} certificate(s) [${plan.chainCertBytes.join(", ")}] DER bytes`,
    ...plan.components.map((c) => `  ${c.id.padEnd(14)} ${String(c.bytes).padStart(7)} bytes  — ${c.note}`),
    `Estimated CMS size:      ${plan.estimatedBytes} bytes (low end ${plan.lowBytes})`,
    `Recommended reservation: ${plan.recommendedBytes} bytes (${plan.marginPercent}% margin, 256-aligned) = ${plan.recommendedHexChars} hex chars in /Contents`,
    ...plan.verdicts.map((v) =>
      `  reserved ${v.reservedBytes}: ${v.verdict.toUpperCase()} (headroom ${v.headroomBytes} bytes vs estimate)`),
    ...plan.warnings.map((w) => `Note: ${w}`),
  ];
  return { code: overflow ? 1 : 0, output: lines.join("\n") + "\n" };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    const { code, output } = run(process.argv.slice(2));
    process.stdout.write(output);
    process.exit(code);
  } catch (err) {
    process.stderr.write(`error: ${err.message}\n\n${HELP}`);
    process.exit(2);
  }
}
