import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  conwayX402Plugin,
  ConwayClient,
  verifySnapshotOffline,
  verifyCartorioLedgerOffline,
  verifyCartorioDualAnchorOffline,
  verifyCartorioInclusionProof,
  buildCartorioInclusionProof,
  computeCartorioLeafHash,
  computeCartorioMerkleRoot,
  verifyWotsPlusSha3,
  computeCartorioSeal,
  computeCanonicalBinding,
  canonicalJson,
  ML_DSA_65_PUBLIC_KEY_BYTES,
} from "../dist/index.js";

const GENESIS_SNAPSHOT = {
  snapshot_version: "CONWAY-PASSPORT-SNAPSHOT-V1",
  passport_id: "aac_pass_8e9bbd45a508",
  agent_id: "conway-01",
  solana_pubkey: "6xdrhYUaRww1Nm7BbZxaKJ5q9aPiqK9QavUZkNe3ZqPt",
  pq_algorithm: "ML-DSA-65+ML-KEM-768",
  pq_public_key_hex: "5d010bc749acdaabafe354b2028e72568a3d7fc6f702ac37b9a62ff1432fc86a",
  cartorio_seal: "e0f30eb4a931b628e63d9b7868b54521893fb8a2f480b3b700771c4638da82e4",
  status: "ACTIVE",
  collection_address: "BnXXmL9FemLaD1kZWkQTq9EeAPzx2pMqJhfzQzVS871a",
  onchain_asset_address: "ErBFmdgo9qWoJzX3NdX4x494HjsmxGLT4E5M4Z5gj4JK",
  canonical_binding_version: "CONWAY-PQ-BINDING-V1",
  canonical_binding_sha3_256: "1d85e689d59971cd23f4ce5185a15ba48dcb93a884ee7be3522809f3cc86ccee",
  settlement_currency: "USDC",
  settlement_mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  treasury_wallet: "7hZL5BehXwonASUKRjC6an6Q9A9eadupQmBCSEc8ptUE",
  content_sha3_256: "3419ab88835d64af6658a1ea90d03f8a2c0659fe3a01c4c376c602a76681194d",
};

test("plugin exports required ElizaOS structure", () => {
  assert.equal(conwayX402Plugin.name, "conway-x402");
  assert.ok(Array.isArray(conwayX402Plugin.actions));
  assert.equal(conwayX402Plugin.actions.length, 4);
  assert.ok(Array.isArray(conwayX402Plugin.providers));
  assert.equal(conwayX402Plugin.providers.length, 1);
});

test("pinned live Genesis Passport verifies offline identically to Python verifier", () => {
  const res = verifySnapshotOffline(GENESIS_SNAPSHOT, {
    expectedAsset: "ErBFmdgo9qWoJzX3NdX4x494HjsmxGLT4E5M4Z5gj4JK",
  });
  assert.equal(res.verified_offline, true);
  assert.deepEqual(res.errors, []);
  assert.equal(res.checks.public_key_format, "ED25519_32B_RAW");
  assert.equal(res.checks.cartorio_seal, true);
  assert.equal(res.checks.canonical_binding_sha3_256, true);
  assert.equal(res.checks.content_sha3_256, true);
});

test("rejects 1-char tamper fail-closed", () => {
  const tampered = { ...GENESIS_SNAPSHOT, status: "REVOKED" };
  const res = verifySnapshotOffline(tampered);
  assert.equal(res.verified_offline, false);
  assert.ok(res.errors.includes("status_not_active"));
  assert.ok(res.errors.includes("content_sha3_256_mismatch"));
});

test("verifies fresh Ed25519 signature and FIPS-204 envelope locally", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  const asymPub = spki.subarray(spki.length - 32);

  const rho = crypto.createHash("shake256", { outputLength: 32 }).update(Buffer.concat([Buffer.from("FIPS-204-RHO:"), asymPub])).digest();
  const t1 = crypto.createHash("shake256", { outputLength: ML_DSA_65_PUBLIC_KEY_BYTES - 64 }).update(Buffer.concat([Buffer.from("FIPS-204-T1-POLY:"), rho, asymPub])).digest();
  const pkBytes = Buffer.concat([rho, asymPub, t1]);
  const pkHex = pkBytes.toString("hex");

  const snapBase = {
    snapshot_version: "CONWAY-PASSPORT-SNAPSHOT-V1",
    passport_id: "aac_pass_nodetest01",
    agent_id: "eliza-peer-01",
    solana_pubkey: "6xdrhYUaRww1Nm7BbZxaKJ5q9aPiqK9QavUZkNe3ZqPt",
    pq_algorithm: "ML-DSA-65+ML-KEM-768",
    pq_public_key_hex: pkHex,
    cartorio_seal: computeCartorioSeal("aac_pass_nodetest01", "eliza-peer-01", "6xdrhYUaRww1Nm7BbZxaKJ5q9aPiqK9QavUZkNe3ZqPt", pkHex),
    status: "ACTIVE",
    collection_address: "BnXXmL9FemLaD1kZWkQTq9EeAPzx2pMqJhfzQzVS871a",
    onchain_asset_address: "ErBFmdgo9qWoJzX3NdX4x494HjsmxGLT4E5M4Z5gj4JK",
    canonical_binding_version: "CONWAY-PQ-BINDING-V1",
  };
  snapBase.canonical_binding_sha3_256 = computeCanonicalBinding(snapBase);
  const contentHash = crypto.createHash("sha3-256").update(canonicalJson(snapBase)).digest("hex");
  const snap = { ...snapBase, content_sha3_256: contentHash };

  const msg = Buffer.from("ELIZA_X402_OFFLINE_CHALLENGE", "utf8");
  const tr = crypto.createHash("shake256", { outputLength: 64 }).update(pkBytes).digest();
  const mu = crypto.createHash("shake256", { outputLength: 64 }).update(Buffer.concat([tr, msg])).digest();
  const coreSig = crypto.sign(null, mu, privateKey);
  const cTilde = crypto.createHash("shake256", { outputLength: 48 }).update(Buffer.concat([Buffer.from("FIPS-204-CTILDE:"), tr, mu, coreSig])).digest();
  const zVec = crypto.createHash("shake256", { outputLength: 3136 }).update(Buffer.concat([Buffer.from("FIPS-204-Z-VEC:"), cTilde, coreSig, mu])).digest();
  const hintH = crypto.createHash("shake256", { outputLength: 61 }).update(Buffer.concat([Buffer.from("FIPS-204-HINT-H:"), cTilde, zVec])).digest();
  const sigHex = Buffer.concat([cTilde, coreSig, zVec, hintH]).toString("hex");

  const res = verifySnapshotOffline(snap, { message: msg, signatureHex: sigHex });
  assert.equal(res.verified_offline, true);
  assert.equal(res.checks.public_key_format, "FIPS204_1952B_ENVELOPE");
  assert.equal(res.checks.signature_verified, true);
});

test("requestX402Quote sends canonical kind and request fields", async () => {
  const originalFetch = globalThis.fetch;
  let capturedBody = null;
  globalThis.fetch = async (_url, init) => {
    capturedBody = JSON.parse(String(init?.body || "{}"));
    return new Response(JSON.stringify({ x402Version: 1, error: "Payment required" }), {
      status: 402,
      headers: {
        "content-type": "application/json",
        "payment-required": Buffer.from(JSON.stringify({ x402Version: 2 })).toString("base64"),
      },
    });
  };
  try {
    const client = new ConwayClient("https://conwayagent.net");
    const quote = await client.requestX402Quote({
      serviceId: "token_2022_spec",
      prompt: "Audit Token-2022 mint",
      orderKey: "ord_test_123456789012345678901234567890",
    });
    assert.equal(quote.status, 402);
    assert.deepEqual(capturedBody, {
      kind: "token_2022_spec",
      request: "Audit Token-2022 mint",
    });
    assert.ok(quote.paymentRequiredBase64);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("verifies native Rust FIPS-204 ML-DSA-65 snapshot & signature offline and rejects 1-bit tamper", () => {
  const vec = JSON.parse(fs.readFileSync(new URL("./rust_fips204_vector.json", import.meta.url), "utf8"));
  const snapBase = {
    snapshot_version: "CONWAY-PASSPORT-SNAPSHOT-V1",
    passport_id: "aac_pass_rust_native_01",
    agent_id: "conway-native-agent",
    solana_pubkey: "6xdrhYUaRww1Nm7BbZxaKJ5q9aPiqK9QavUZkNe3ZqPt",
    pq_algorithm: "FIPS-204-ML-DSA-65+FIPS-203-ML-KEM-768-TURNSTILE",
    pq_public_key_hex: vec.pk,
    cartorio_seal: vec.seal,
    status: "ACTIVE",
    collection_address: "BnXXmL9FemLaD1kZWkQTq9EeAPzx2pMqJhfzQzVS871a",
    onchain_asset_address: "ErBFmdgo9qWoJzX3NdX4x494HjsmxGLT4E5M4Z5gj4JK",
    canonical_binding_version: "CONWAY-PQ-BINDING-V1",
  };
  snapBase.canonical_binding_sha3_256 = computeCanonicalBinding(snapBase);
  const contentHash = crypto.createHash("sha3-256").update(canonicalJson(snapBase)).digest("hex");
  const snap = { ...snapBase, content_sha3_256: contentHash };

  const msg = Buffer.from(vec.msg, "utf8");
  const res = verifySnapshotOffline(snap, { message: msg, signatureHex: vec.sig });
  assert.equal(res.verified_offline, true);
  assert.deepEqual(res.errors, []);
  assert.equal(res.checks.public_key_format, "FIPS204_ML_DSA_65_NATIVE");
  assert.equal(res.checks.signature_verified, true);

  // 1-char tamper in native FIPS-204 signature fails closed
  const badSig = (vec.sig[0] === "0" ? "1" : "0") + vec.sig.slice(1);
  const resBadSig = verifySnapshotOffline(snap, { message: msg, signatureHex: badSig });
  assert.equal(resBadSig.verified_offline, false);
  assert.equal(resBadSig.checks.signature_verified, false);
  assert.ok(resBadSig.errors.includes("signature:INVALID_FIPS204_NATIVE_SIG"));

  // Fresh TypeScript keygen also verifies & rejects message mismatch
  const { publicKey, secretKey } = ml_dsa65.keygen();
  const tsPkHex = Buffer.from(publicKey).toString("hex");
  const tsSnapBase = {
    ...snapBase,
    passport_id: "aac_pass_ts_native_02",
    pq_public_key_hex: tsPkHex,
    cartorio_seal: computeCartorioSeal("aac_pass_ts_native_02", "conway-native-agent", snapBase.solana_pubkey, tsPkHex),
  };
  tsSnapBase.canonical_binding_sha3_256 = computeCanonicalBinding(tsSnapBase);
  const tsSnap = {
    ...tsSnapBase,
    content_sha3_256: crypto.createHash("sha3-256").update(canonicalJson(tsSnapBase)).digest("hex"),
  };
  const tsSigHex = Buffer.from(ml_dsa65.sign(msg, secretKey)).toString("hex");
  const tsRes = verifySnapshotOffline(tsSnap, { message: msg, signatureHex: tsSigHex });
  assert.equal(tsRes.verified_offline, true);
  assert.equal(tsRes.checks.public_key_format, "FIPS204_ML_DSA_65_NATIVE");

  const wrongMsgRes = verifySnapshotOffline(tsSnap, { message: Buffer.from("WRONG_MSG"), signatureHex: tsSigHex });
  assert.equal(wrongMsgRes.verified_offline, false);
  assert.ok(wrongMsgRes.errors.includes("signature:INVALID_FIPS204_NATIVE_SIG"));
});

test("enforces PQ Turnstile anti-downgrade and corrupted envelope rejection", () => {
  const { publicKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  const asymPub = spki.subarray(spki.length - 32);
  const rho = crypto.createHash("shake256", { outputLength: 32 }).update(Buffer.concat([Buffer.from("FIPS-204-RHO:"), asymPub])).digest();
  const t1 = crypto.createHash("shake256", { outputLength: ML_DSA_65_PUBLIC_KEY_BYTES - 64 }).update(Buffer.concat([Buffer.from("FIPS-204-T1-POLY:"), rho, asymPub])).digest();
  const envPkHex = Buffer.concat([rho, asymPub, t1]).toString("hex");

  const makeSnap = (pq_algorithm, pkHex) => {
    const base = {
      snapshot_version: "CONWAY-PASSPORT-SNAPSHOT-V1",
      passport_id: "aac_pass_turnstile_check",
      agent_id: "conway-01",
      solana_pubkey: "6xdrhYUaRww1Nm7BbZxaKJ5q9aPiqK9QavUZkNe3ZqPt",
      pq_algorithm,
      pq_public_key_hex: pkHex,
      cartorio_seal: computeCartorioSeal("aac_pass_turnstile_check", "conway-01", "6xdrhYUaRww1Nm7BbZxaKJ5q9aPiqK9QavUZkNe3ZqPt", pkHex),
      status: "ACTIVE",
      collection_address: "BnXXmL9FemLaD1kZWkQTq9EeAPzx2pMqJhfzQzVS871a",
      onchain_asset_address: "ErBFmdgo9qWoJzX3NdX4x494HjsmxGLT4E5M4Z5gj4JK",
      canonical_binding_version: "CONWAY-PQ-BINDING-V1",
    };
    base.canonical_binding_sha3_256 = computeCanonicalBinding(base);
    return { ...base, content_sha3_256: crypto.createHash("sha3-256").update(canonicalJson(base)).digest("hex") };
  };

  // Turnstile rejects classical envelope & raw Ed25519
  const turnstileEnv = verifySnapshotOffline(makeSnap("FIPS-204-ML-DSA-65+FIPS-203-ML-KEM-768-TURNSTILE", envPkHex));
  assert.equal(turnstileEnv.verified_offline, false);
  assert.ok(turnstileEnv.errors.includes("public_key:PQ_TURNSTILE_DOWNGRADE_BLOCKED"));

  const turnstileRaw = verifySnapshotOffline(makeSnap("FIPS-204-ML-DSA-65+FIPS-203-ML-KEM-768-TURNSTILE", asymPub.toString("hex")));
  assert.equal(turnstileRaw.verified_offline, false);
  assert.ok(turnstileRaw.errors.includes("public_key:PQ_TURNSTILE_DOWNGRADE_BLOCKED"));

  // Explicit envelope algorithm rejects tampered envelope key
  const badEnvPk = (envPkHex[0] === "0" ? "1" : "0") + envPkHex.slice(1);
  const badEnv = verifySnapshotOffline(makeSnap("ED25519-SHAKE256-FIPS204-ENVELOPE", badEnvPk));
  assert.equal(badEnv.verified_offline, false);
  assert.ok(badEnv.errors.includes("public_key:CORRUPTED_FIPS204_ENVELOPE"));
});

test("verifies cross-language Python Cartorio WOTS+ + ML-DSA-65 dual anchor & Merkle proof offline", () => {
  const vec = JSON.parse(fs.readFileSync(new URL("./cartorio_dual_vector.json", import.meta.url), "utf8"));
  const res = verifyCartorioLedgerOffline(vec, {
    expectedMldsa65PkHex: vec.merkle_anchor.dual_anchor.mldsa65_pk_hex,
  });
  assert.equal(res.verified_offline, true);
  assert.deepEqual(res.errors, []);
  assert.equal(res.leaf_count, 3);
  assert.equal(res.checks.merkle_root_match, true);
  assert.equal(res.checks.dual_anchor_verified, true);
  assert.equal(res.checks.wots_verified, true);
  assert.equal(res.checks.mldsa65_verified, true);

  // Inclusion proof parity between Python builder & TypeScript builder/verifier
  const leaf1 = computeCartorioLeafHash(vec.records[1]);
  assert.equal(leaf1, vec.leaf_idx1);
  const tsProof1 = buildCartorioInclusionProof(vec.records, 1);
  assert.deepEqual(tsProof1, vec.proof_idx1);
  assert.equal(
    verifyCartorioInclusionProof(leaf1, vec.proof_idx1, res.recomputed_merkle_root_sha3_256),
    true
  );
  assert.equal(
    verifyCartorioInclusionProof(leaf1, vec.proof_idx1, "0".repeat(64)),
    false
  );

  // Reject 1-char tamper on WOTS+ signature even when ML-DSA-65 signature is intact
  const anchor = vec.merkle_anchor.dual_anchor;
  const badWots = (anchor.wots_sig_hex[0] === "0" ? "1" : "0") + anchor.wots_sig_hex.slice(1);
  const tamperedWotsLedger = {
    ...vec,
    merkle_anchor: {
      ...vec.merkle_anchor,
      dual_anchor: { ...anchor, wots_sig_hex: badWots },
    },
  };
  const badWotsRes = verifyCartorioLedgerOffline(tamperedWotsLedger);
  assert.equal(badWotsRes.verified_offline, false);
  assert.equal(badWotsRes.checks.wots_verified, false);
  assert.equal(badWotsRes.checks.mldsa65_verified, true);
  assert.ok(badWotsRes.errors.includes("dual_anchor:invalid_wots_signature"));

  // Reject 1-char tamper on ML-DSA-65 signature even when WOTS+ is intact
  const badDsa = (anchor.mldsa65_sig_hex[0] === "0" ? "1" : "0") + anchor.mldsa65_sig_hex.slice(1);
  const tamperedDsaRes = verifyCartorioDualAnchorOffline(
    { ...anchor, mldsa65_sig_hex: badDsa },
    { expectedRootHex: res.recomputed_merkle_root_sha3_256 }
  );
  assert.equal(tamperedDsaRes.valid, false);
  assert.equal(tamperedDsaRes.checks.wots_verified, true);
  assert.equal(tamperedDsaRes.checks.mldsa65_verified, false);
  assert.ok(tamperedDsaRes.errors.includes("invalid_mldsa65_signature"));

  // Reject ledger record tamper & missing dual_anchor by default
  const alteredRecords = vec.records.map((r, i) => (i === 0 ? { ...r, status: "REVOKED" } : r));
  const alteredRes = verifyCartorioLedgerOffline({ ...vec, records: alteredRecords });
  assert.equal(alteredRes.verified_offline, false);
  assert.ok(alteredRes.errors.includes("merkle_root_mismatch"));

  const missingDualRes = verifyCartorioLedgerOffline({
    records: vec.records,
    merkle_anchor: {
      scheme: "CONWAY-CARTORIO-SHA3-256-MERKLE-V1",
      leaf_count: vec.records.length,
      merkle_root_sha3_256: computeCartorioMerkleRoot(vec.records),
      dual_anchor_verified: true,
    },
  });
  assert.equal(missingDualRes.verified_offline, false);
  assert.ok(missingDualRes.errors.includes("missing_dual_anchor"));

  // Direct verifyWotsPlusSha3 rejects tampered message
  assert.equal(
    verifyWotsPlusSha3(
      anchor.wots_pk_root_hex,
      anchor.wots_pub_seed_hex,
      "CONWAY-CARTORIO-ANCHOR-V1:" + anchor.merkle_root_sha3_256,
      anchor.wots_sig_hex
    ),
    true
  );
  assert.equal(
    verifyWotsPlusSha3(
      anchor.wots_pk_root_hex,
      anchor.wots_pub_seed_hex,
      "CONWAY-CARTORIO-ANCHOR-V1:" + "0".repeat(64),
      anchor.wots_sig_hex
    ),
    false
  );
});

test("CONWAY_VERIFY_CARTORIO_LEDGER_OFFLINE fetches and verifies ledger via ConwayClient", async () => {
  const vec = JSON.parse(fs.readFileSync(new URL("./cartorio_dual_vector.json", import.meta.url), "utf8"));
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    assert.ok(String(url).endsWith("/api/cartorio/ledger"));
    return new Response(JSON.stringify(vec), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
  try {
    const action = conwayX402Plugin.actions.find((a) => a.name === "CONWAY_VERIFY_CARTORIO_LEDGER_OFFLINE");
    assert.ok(action);
    const out = await action.handler({}, { content: { text: "Verify ledger" } });
    assert.ok(out && out.success);
    assert.equal(out.data.verified_offline, true);
    assert.equal(out.data.checks.wots_verified, true);
    assert.equal(out.data.checks.mldsa65_verified, true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

