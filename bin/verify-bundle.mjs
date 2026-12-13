#!/usr/bin/env node
/**
 * Zero-dependency offline Ed25519 evidence bundle & CycloneDX attestation verifier CLI.
 * Usage: node bin/verify-bundle.mjs <bundle.json> [--pubkey <spki-der-hex>]
 * Exits 0 if cryptographically valid, 1 if invalid or tampered.
 */
import crypto from "node:crypto";
import fs from "node:fs";

function fail(reason, extra = {}) {
  console.log(JSON.stringify({ valid: false, reason, ...extra }, null, 2));
  process.exit(1);
}

const args = process.argv.slice(2);
if (args.length < 1 || args.includes("--help") || args.includes("-h")) {
  fail("Usage: node bin/verify-bundle.mjs <bundle.json> [--pubkey <spki-der-hex>]");
}

const filePath = args[0];
let overridePubKeyHex = null;
const pubIdx = args.indexOf("--pubkey");
if (pubIdx !== -1 && args[pubIdx + 1]) {
  overridePubKeyHex = args[pubIdx + 1].trim();
}

let raw;
try {
  raw = fs.readFileSync(filePath, "utf8");
} catch (err) {
  fail(`Cannot read bundle file: ${err instanceof Error ? err.message : String(err)}`);
}

let bundle;
try {
  bundle = JSON.parse(raw);
} catch (err) {
  fail(`Invalid JSON bundle: ${err instanceof Error ? err.message : String(err)}`);
}

const target =
  bundle && typeof bundle === "object" && bundle.evidence_bundle && typeof bundle.evidence_bundle === "object"
    ? bundle.evidence_bundle
    : bundle;

if (!target || typeof target !== "object") {
  fail("Bundle root is not a JSON object");
}

const chainSha256 = typeof target.chain_sha256 === "string" ? target.chain_sha256 : null;
const sigHex = typeof target.signature_ed25519_hex === "string" ? target.signature_ed25519_hex : null;
const pubHex = overridePubKeyHex || (typeof target.verifying_key_hex === "string" ? target.verifying_key_hex : null);
const keyId = typeof target.key_id === "string" ? target.key_id : null;

if (!chainSha256 || !sigHex || !pubHex) {
  fail("Missing required cryptographic fields (chain_sha256, signature_ed25519_hex, verifying_key_hex)", {
    key_id: keyId,
  });
}

let payloadHashVerified = null;
if (typeof target.signed_payload === "string") {
  const computed = crypto.createHash("sha256").update(target.signed_payload, "utf8").digest("hex");
  payloadHashVerified = computed === chainSha256;
  if (!payloadHashVerified) {
    fail("Payload hash mismatch: signed_payload SHA-256 does not equal chain_sha256", {
      key_id: keyId,
      chain_sha256: chainSha256,
      computed_sha256: computed,
      payload_hash_verified: false,
    });
  }
}

try {
  const pubKey = crypto.createPublicKey({
    key: Buffer.from(pubHex, "hex"),
    format: "der",
    type: "spki",
  });
  const sigBuf = Buffer.from(sigHex, "hex");
  const valid = crypto.verify(null, Buffer.from(chainSha256, "utf8"), pubKey, sigBuf);
  if (!valid) {
    fail("Ed25519 signature verification failed", {
      key_id: keyId,
      chain_sha256: chainSha256,
      payload_hash_verified: payloadHashVerified,
    });
  }
  console.log(
    JSON.stringify(
      {
        valid: true,
        key_id: keyId,
        chain_sha256: chainSha256,
        payload_hash_verified: payloadHashVerified,
      },
      null,
      2,
    ),
  );
  process.exit(0);
} catch (err) {
  fail(`Cryptographic verification error: ${err instanceof Error ? err.message : String(err)}`, {
    key_id: keyId,
    chain_sha256: chainSha256,
  });
}
