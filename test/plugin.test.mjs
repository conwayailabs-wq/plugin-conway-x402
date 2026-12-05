import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  conwayX402Plugin,
  ConwayClient,
  verifySnapshotOffline,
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
  assert.equal(conwayX402Plugin.actions.length, 3);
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

