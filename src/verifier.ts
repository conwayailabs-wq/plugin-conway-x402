import crypto from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import type { OfflineVerificationResult, PassportSnapshot } from "./types.js";

export const CANONICAL_BINDING_VERSION = "CONWAY-PQ-BINDING-V1";
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;

// ASN.1 SPKI prefix for 32-byte raw Ed25519 public key (RFC 8410)
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function escapeAsciiJsonString(value: string): string {
  const json = JSON.stringify(value);
  return json.replace(/[\u007f-\uffff]/g, (ch) => {
    const code = ch.charCodeAt(0).toString(16).padStart(4, "0");
    return `\\u${code}`;
  });
}

/**
 * Canonical JSON matching Python's `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return escapeAsciiJsonString(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    const parts: string[] = [];
    for (const k of keys) {
      if (record[k] === undefined) continue;
      parts.push(`${escapeAsciiJsonString(k)}:${canonicalJson(record[k])}`);
    }
    return `{${parts.join(",")}}`;
  }
  return "null";
}

function sha3_256Hex(input: Buffer | string): string {
  return crypto.createHash("sha3-256").update(input).digest("hex");
}

function shake256(input: Buffer, outputLength: number): Buffer {
  return crypto.createHash("shake256", { outputLength }).update(input).digest();
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const left = Buffer.from(a.toLowerCase(), "utf8");
  const right = Buffer.from(b.toLowerCase(), "utf8");
  if (left.length === 0 || left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

function constantTimeBufferEqual(a: Buffer, b: Buffer): boolean {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function ed25519KeyFromRaw(raw32: Buffer): crypto.KeyObject {
  const der = Buffer.concat([ED25519_SPKI_PREFIX, raw32]);
  return crypto.createPublicKey({ key: der, format: "der", type: "spki" });
}

export function computeCartorioSeal(
  passportId: string,
  agentId: string,
  solanaPubkey: string,
  pqPublicKeyHex: string
): string {
  const manifest = `CARTORIO:FIPS204:${passportId}:${agentId}:${solanaPubkey}:${pqPublicKeyHex}`;
  return sha3_256Hex(Buffer.from(manifest, "utf8"));
}

export function computeCanonicalBinding(snapshot: PassportSnapshot): string {
  const canonicalObj = {
    agent_id: String(snapshot.agent_id ?? "").trim(),
    collection_address: String(snapshot.collection_address ?? "").trim(),
    onchain_asset_address: String(snapshot.onchain_asset_address ?? "").trim(),
    passport_id: String(snapshot.passport_id ?? "").trim(),
    pq_public_key_hex: String(snapshot.pq_public_key_hex ?? "").trim().toLowerCase(),
    solana_pubkey: String(snapshot.solana_pubkey ?? "").trim(),
    version: String(snapshot.canonical_binding_version ?? CANONICAL_BINDING_VERSION).trim(),
  };
  return sha3_256Hex(canonicalJson(canonicalObj));
}

function isEnvelopeMldsa65Pubkey(pkBytes: Buffer): boolean {
  if (pkBytes.length !== ML_DSA_65_PUBLIC_KEY_BYTES) return false;
  const rho = pkBytes.subarray(0, 32);
  const asymPub = pkBytes.subarray(32, 64);
  const t1Poly = pkBytes.subarray(64);
  const expectedRho = shake256(Buffer.concat([Buffer.from("FIPS-204-RHO:", "utf8"), asymPub]), 32);
  const expectedT1 = shake256(
    Buffer.concat([Buffer.from("FIPS-204-T1-POLY:", "utf8"), expectedRho, asymPub]),
    ML_DSA_65_PUBLIC_KEY_BYTES - 64
  );
  if (!constantTimeBufferEqual(rho, expectedRho) || !constantTimeBufferEqual(t1Poly, expectedT1)) {
    return false;
  }
  try {
    ed25519KeyFromRaw(asymPub);
    return true;
  } catch {
    return false;
  }
}

function isEnvelopeAlgorithm(pqAlgorithm?: string): boolean {
  return (pqAlgorithm || "").trim().toUpperCase().includes("ENVELOPE");
}

function isTurnstileAlgorithm(pqAlgorithm?: string): boolean {
  const algo = (pqAlgorithm || "").trim().toUpperCase();
  return Boolean(algo) && !algo.includes("ENVELOPE") && algo.includes("TURNSTILE") && (algo.includes("FIPS-204") || algo.includes("ML-DSA-65"));
}

function verifyPublicKey(pkHex: string, pqAlgorithm?: string): { ok: boolean; format: string; bytes: Buffer | null } {
  const cleaned = (pkHex || "").trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(cleaned) || cleaned.length % 2 !== 0) {
    return { ok: false, format: "INVALID_HEX", bytes: null };
  }
  const pkBytes = Buffer.from(cleaned, "hex");
  const turnstile = isTurnstileAlgorithm(pqAlgorithm);
  const envelopeOnly = isEnvelopeAlgorithm(pqAlgorithm);

  if (pkBytes.length === ML_DSA_65_PUBLIC_KEY_BYTES) {
    if (isEnvelopeMldsa65Pubkey(pkBytes)) {
      if (turnstile) {
        return { ok: false, format: "PQ_TURNSTILE_DOWNGRADE_BLOCKED", bytes: null };
      }
      return { ok: true, format: "FIPS204_1952B_ENVELOPE", bytes: pkBytes };
    }
    if (envelopeOnly) {
      return { ok: false, format: "CORRUPTED_FIPS204_ENVELOPE", bytes: null };
    }
    if (pkBytes.length !== ml_dsa65.lengths.publicKey) {
      return { ok: false, format: `UNSUPPORTED_MLDSA65_LEN_${pkBytes.length}`, bytes: null };
    }
    return { ok: true, format: "FIPS204_ML_DSA_65_NATIVE", bytes: pkBytes };
  }

  if (pkBytes.length === 32) {
    if (turnstile) {
      return { ok: false, format: "PQ_TURNSTILE_DOWNGRADE_BLOCKED", bytes: null };
    }
    try {
      ed25519KeyFromRaw(pkBytes);
    } catch {
      return { ok: false, format: "INVALID_ED25519_32B_KEY", bytes: null };
    }
    return { ok: true, format: "ED25519_32B_RAW", bytes: pkBytes };
  }

  return { ok: false, format: `UNSUPPORTED_KEY_LEN_${pkBytes.length}`, bytes: null };
}

function verifySignatureOffline(
  pkBytes: Buffer,
  pkFormat: string,
  message: Buffer,
  sigHex: string
): { ok: boolean; reason: string } {
  const cleaned = (sigHex || "").trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(cleaned) || cleaned.length % 2 !== 0) {
    return { ok: false, reason: "INVALID_SIGNATURE_HEX" };
  }
  const sigBytes = Buffer.from(cleaned, "hex");

  if (pkFormat === "FIPS204_1952B_ENVELOPE") {
    if (sigBytes.length !== ML_DSA_65_SIGNATURE_BYTES) {
      return { ok: false, reason: `INVALID_SIG_LEN_${sigBytes.length}` };
    }
    const asymPub = pkBytes.subarray(32, 64);
    const cTilde = sigBytes.subarray(0, 48);
    const coreSig = sigBytes.subarray(48, 112);
    const zVec = sigBytes.subarray(112, 3248);
    const hintH = sigBytes.subarray(3248);

    const tr = shake256(pkBytes, 64);
    const mu = shake256(Buffer.concat([tr, message]), 64);

    try {
      const keyObj = ed25519KeyFromRaw(asymPub);
      if (!crypto.verify(null, mu, keyObj, coreSig)) {
        return { ok: false, reason: "INVALID_ED25519_SIG" };
      }
    } catch {
      return { ok: false, reason: "INVALID_ED25519_SIG" };
    }

    const expectedCTilde = shake256(Buffer.concat([Buffer.from("FIPS-204-CTILDE:", "utf8"), tr, mu, coreSig]), 48);
    const expectedZVec = shake256(Buffer.concat([Buffer.from("FIPS-204-Z-VEC:", "utf8"), expectedCTilde, coreSig, mu]), 3136);
    const expectedHintH = shake256(Buffer.concat([Buffer.from("FIPS-204-HINT-H:", "utf8"), expectedCTilde, expectedZVec]), 61);

    const ok =
      constantTimeBufferEqual(cTilde, expectedCTilde) &&
      constantTimeBufferEqual(zVec, expectedZVec) &&
      constantTimeBufferEqual(hintH, expectedHintH);
    return { ok, reason: ok ? "OK" : "CORRUPTED_FIPS204_SIG_ENVELOPE" };
  }

  if (pkFormat === "FIPS204_ML_DSA_65_NATIVE") {
    if (sigBytes.length !== ML_DSA_65_SIGNATURE_BYTES) {
      return { ok: false, reason: `INVALID_SIG_LEN_${sigBytes.length}` };
    }
    try {
      const ok = ml_dsa65.verify(sigBytes, message, pkBytes);
      return { ok, reason: ok ? "OK" : "INVALID_FIPS204_NATIVE_SIG" };
    } catch {
      return { ok: false, reason: "INVALID_FIPS204_NATIVE_SIG" };
    }
  }

  if (pkFormat === "ED25519_32B_RAW") {
    if (sigBytes.length !== 64) {
      return { ok: false, reason: `INVALID_RAW_SIG_LEN_${sigBytes.length}` };
    }
    try {
      const keyObj = ed25519KeyFromRaw(pkBytes);
      const ok = crypto.verify(null, message, keyObj, sigBytes);
      return { ok, reason: ok ? "OK" : "INVALID_ED25519_SIG" };
    } catch {
      return { ok: false, reason: "INVALID_ED25519_SIG" };
    }
  }

  return { ok: false, reason: "UNSUPPORTED_PK_FORMAT" };
}

export function verifySnapshotOffline(
  snapshot: PassportSnapshot,
  opts: {
    message?: Buffer;
    signatureHex?: string;
    expectedSeal?: string;
    expectedAsset?: string;
  } = {}
): OfflineVerificationResult {
  const errors: string[] = [];
  const statusActive = String(snapshot.status ?? "").trim().toUpperCase() === "ACTIVE";
  if (!statusActive) errors.push("status_not_active");

  const claimedContent = String(snapshot.content_sha3_256 ?? "").trim().toLowerCase();
  const payloadNoHash: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(snapshot)) {
    if (k !== "content_sha3_256") payloadNoHash[k] = v;
  }
  const recomputedContent = sha3_256Hex(canonicalJson(payloadNoHash));
  const contentOk = Boolean(claimedContent) && constantTimeHexEqual(claimedContent, recomputedContent);
  if (!contentOk) errors.push("content_sha3_256_mismatch");

  const pkHex = String(snapshot.pq_public_key_hex ?? "").trim().toLowerCase();
  const pqAlgorithm = String(snapshot.pq_algorithm ?? "").trim();
  const pkCheck = verifyPublicKey(pkHex, pqAlgorithm);
  if (!pkCheck.ok) errors.push(`public_key:${pkCheck.format}`);

  const passportId = String(snapshot.passport_id ?? "").trim();
  const agentId = String(snapshot.agent_id ?? "").trim();
  const solanaPubkey = String(snapshot.solana_pubkey ?? "").trim();

  const claimedSeal = String(snapshot.cartorio_seal ?? "").trim().toLowerCase();
  const recomputedSeal = computeCartorioSeal(passportId, agentId, solanaPubkey, pkHex);
  let sealOk = Boolean(claimedSeal) && constantTimeHexEqual(claimedSeal, recomputedSeal);
  if (opts.expectedSeal !== undefined) {
    sealOk = sealOk && constantTimeHexEqual(recomputedSeal, opts.expectedSeal.trim());
  }
  if (!sealOk) errors.push("cartorio_seal_mismatch");

  const claimedBinding = String(snapshot.canonical_binding_sha3_256 ?? "").trim().toLowerCase();
  const recomputedBinding = computeCanonicalBinding(snapshot);
  let bindingOk = Boolean(claimedBinding) && constantTimeHexEqual(claimedBinding, recomputedBinding);
  if (opts.expectedAsset !== undefined) {
    const assetAddr = String(snapshot.onchain_asset_address ?? "").trim();
    bindingOk = bindingOk && assetAddr.length > 0 && assetAddr === opts.expectedAsset.trim();
  }
  if (!bindingOk) errors.push("canonical_binding_mismatch");

  const checks: OfflineVerificationResult["checks"] = {
    status_active: statusActive,
    content_sha3_256: contentOk,
    public_key_valid: pkCheck.ok,
    public_key_format: pkCheck.format,
    cartorio_seal: sealOk,
    canonical_binding_sha3_256: bindingOk,
  };

  if (opts.signatureHex !== undefined || opts.message !== undefined) {
    if (!opts.signatureHex || !opts.message || !pkCheck.bytes) {
      checks.signature_verified = false;
      errors.push("missing_message_or_signature");
    } else {
      const sigRes = verifySignatureOffline(pkCheck.bytes, pkCheck.format, opts.message, opts.signatureHex);
      checks.signature_verified = sigRes.ok;
      checks.signature_detail = sigRes.reason;
      if (!sigRes.ok) errors.push(`signature:${sigRes.reason}`);
    }
  }

  return {
    verified_offline: errors.length === 0,
    passport_id: passportId,
    agent_id: agentId,
    solana_pubkey: solanaPubkey,
    onchain_asset_address: String(snapshot.onchain_asset_address ?? ""),
    collection_address: String(snapshot.collection_address ?? ""),
    recomputed_cartorio_seal: recomputedSeal,
    recomputed_canonical_binding_sha3_256: recomputedBinding,
    checks,
    errors,
  };
}

