import crypto from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import type {
  CartorioDualAnchor,
  CartorioDualAnchorVerificationResult,
  CartorioLedgerEntry,
  CartorioLedgerResponse,
  CartorioLedgerVerificationResult,
  CartorioMerkleProofStep,
  OfflineVerificationResult,
  PassportSnapshot,
} from "./types.js";

export const CANONICAL_BINDING_VERSION = "CONWAY-PQ-BINDING-V1";
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;
export const CARTORIO_MERKLE_SCHEME = "CONWAY-CARTORIO-SHA3-256-MERKLE-V1";
export const CARTORIO_DUAL_ANCHOR_SCHEME = "CONWAY-WOTSPLUS-SHA3-256+FIPS204-MLDSA65-V1";

const WOTS_W = 16;
const WOTS_LEN1 = 64;
const WOTS_LEN2 = 3;
const WOTS_CHAINS = WOTS_LEN1 + WOTS_LEN2;
const WOTS_HASH_BYTES = 32;
const WOTS_STEP_PREFIX = Buffer.from("CONWAY-WOTS-STEP-V1:", "utf8");
const WOTS_MSG_PREFIX = Buffer.from("CONWAY-WOTS-MSG-V1:", "utf8");
const WOTS_PK_PREFIX = Buffer.from("CONWAY-WOTS-PK-V1:", "utf8");
const CARTORIO_NODE_PREFIX = Buffer.from("CONWAY-CARTORIO-NODE-V1:", "utf8");
const CARTORIO_EMPTY_TREE = Buffer.from("CONWAY-CARTORIO-EMPTY-TREE-V1", "utf8");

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

function sha3_256(input: Buffer | string): Buffer {
  return crypto.createHash("sha3-256").update(input).digest();
}

function sha3_256Hex(input: Buffer | string): string {
  return sha3_256(input).toString("hex");
}

function parseHexBytes(hexStr: string | undefined, expectedBytes?: number): Buffer | null {
  const cleaned = String(hexStr ?? "").trim().toLowerCase();
  if (!cleaned || cleaned.length % 2 !== 0 || !/^[0-9a-f]+$/.test(cleaned)) {
    return null;
  }
  const buf = Buffer.from(cleaned, "hex");
  if (expectedBytes !== undefined && buf.length !== expectedBytes) {
    return null;
  }
  return buf;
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

function wotsChainStep(value: Buffer, start: number, steps: number, pubSeed: Buffer, chainIdx: number): Buffer {
  if (start < 0 || steps < 0 || start + steps > WOTS_W - 1) {
    throw new Error("Invalid WOTS+ chain bounds");
  }
  let cur = value;
  const idxBuf = Buffer.allocUnsafe(2);
  idxBuf.writeUInt16BE(chainIdx, 0);
  for (let step = start; step < start + steps; step++) {
    cur = sha3_256(Buffer.concat([WOTS_STEP_PREFIX, pubSeed, idxBuf, Buffer.from([step]), cur]));
  }
  return cur;
}

function wotsBaseW16WithChecksum(digest32: Buffer): number[] {
  const nibbles: number[] = [];
  for (const b of digest32) {
    nibbles.push((b >> 4) & 0x0f);
    nibbles.push(b & 0x0f);
  }
  let csum = 0;
  for (const x of nibbles) {
    csum += (WOTS_W - 1) - x;
  }
  return [...nibbles, (csum >> 8) & 0x0f, (csum >> 4) & 0x0f, csum & 0x0f];
}

export function verifyWotsPlusSha3(
  pkRootHex: string,
  pubSeedHex: string,
  message: Buffer | string,
  signatureHex: string
): boolean {
  const expectedRoot = parseHexBytes(pkRootHex, WOTS_HASH_BYTES);
  const pubSeed = parseHexBytes(pubSeedHex, WOTS_HASH_BYTES);
  const sigBytes = parseHexBytes(signatureHex, WOTS_CHAINS * WOTS_HASH_BYTES);
  if (!expectedRoot || !pubSeed || !sigBytes) {
    return false;
  }
  const msgBuf = typeof message === "string" ? Buffer.from(message, "utf8") : message;
  const digest = sha3_256(Buffer.concat([WOTS_MSG_PREFIX, msgBuf]));
  const digits = wotsBaseW16WithChecksum(digest);

  const pkParts: Buffer[] = [];
  for (let i = 0; i < digits.length; i++) {
    const val = digits[i];
    const chunk = sigBytes.subarray(i * WOTS_HASH_BYTES, (i + 1) * WOTS_HASH_BYTES);
    pkParts.push(wotsChainStep(chunk, val, (WOTS_W - 1) - val, pubSeed, i));
  }
  const computedRoot = sha3_256(Buffer.concat([WOTS_PK_PREFIX, pubSeed, ...pkParts]));
  return constantTimeBufferEqual(computedRoot, expectedRoot);
}

export function computeCartorioLeafHash(entry: CartorioLedgerEntry): string {
  const pid = String(entry.id ?? "").trim();
  const seal = String(entry.hash ?? entry.cartorio_seal ?? "").trim().toLowerCase();
  const status = String(entry.status ?? "").trim().toUpperCase();
  return sha3_256Hex(Buffer.from(`CONWAY-CARTORIO-LEAF-V1:${pid}:${seal}:${status}`, "utf8"));
}

function buildCartorioMerkleLevels(entries: readonly CartorioLedgerEntry[]): Buffer[][] {
  if (!entries.length) {
    return [[sha3_256(CARTORIO_EMPTY_TREE)]];
  }
  const leaves: Buffer[] = entries.map((entry) => Buffer.from(computeCartorioLeafHash(entry), "hex"));
  const levels: Buffer[][] = [leaves];
  let cur: Buffer[] = leaves;
  while (cur.length > 1) {
    const padded = [...cur];
    if (padded.length % 2 === 1) {
      padded.push(padded[padded.length - 1]);
    }
    const next: Buffer[] = [];
    for (let i = 0; i < padded.length; i += 2) {
      next.push(sha3_256(Buffer.concat([CARTORIO_NODE_PREFIX, padded[i], padded[i + 1]])));
    }
    levels.push(next);
    cur = next;
  }
  return levels;
}

export function computeCartorioMerkleRoot(entries: readonly CartorioLedgerEntry[]): string {
  const levels = buildCartorioMerkleLevels(entries);
  return levels[levels.length - 1][0].toString("hex");
}

export function buildCartorioInclusionProof(
  entries: readonly CartorioLedgerEntry[],
  index: number
): CartorioMerkleProofStep[] {
  if (!entries.length || index < 0 || index >= entries.length) {
    throw new RangeError("Cartorio entry index out of range");
  }
  const levels = buildCartorioMerkleLevels(entries);
  const proof: CartorioMerkleProofStep[] = [];
  let idx = index;
  for (let lvl = 0; lvl < levels.length - 1; lvl++) {
    const work = [...levels[lvl]];
    if (work.length % 2 === 1) {
      work.push(work[work.length - 1]);
    }
    if (idx % 2 === 0) {
      proof.push({ position: "right", hash: work[idx + 1].toString("hex") });
    } else {
      proof.push({ position: "left", hash: work[idx - 1].toString("hex") });
    }
    idx = Math.floor(idx / 2);
  }
  return proof;
}

export function verifyCartorioInclusionProof(
  leafHashHex: string,
  proof: readonly CartorioMerkleProofStep[],
  merkleRootHex: string
): boolean {
  let cur = parseHexBytes(leafHashHex, 32);
  const expected = parseHexBytes(merkleRootHex, 32);
  if (!cur || !expected) {
    return false;
  }
  for (const step of proof) {
    const pos = String(step.position ?? "").trim().toLowerCase();
    const sib = parseHexBytes(step.hash, 32);
    if (!sib || (pos !== "left" && pos !== "right")) {
      return false;
    }
    cur =
      pos === "right"
        ? sha3_256(Buffer.concat([CARTORIO_NODE_PREFIX, cur, sib]))
        : sha3_256(Buffer.concat([CARTORIO_NODE_PREFIX, sib, cur]));
  }
  return constantTimeBufferEqual(cur, expected);
}

export function verifyCartorioDualAnchorOffline(
  anchor: CartorioDualAnchor,
  opts: {
    expectedRootHex?: string;
    expectedMldsa65PkHex?: string;
  } = {}
): CartorioDualAnchorVerificationResult {
  const errors: string[] = [];
  const scheme = String(anchor.scheme ?? "").trim();
  const schemeValid = scheme === CARTORIO_DUAL_ANCHOR_SCHEME;
  if (!schemeValid) errors.push("unsupported_anchor_scheme");

  const rootBytes = parseHexBytes(anchor.merkle_root_sha3_256, 32);
  const cleanRoot = rootBytes ? rootBytes.toString("hex") : "";
  let rootMatch = Boolean(rootBytes);
  if (!rootBytes) {
    errors.push("invalid_merkle_root");
  } else if (opts.expectedRootHex !== undefined) {
    rootMatch = constantTimeHexEqual(cleanRoot, opts.expectedRootHex.trim());
    if (!rootMatch) errors.push("anchor_merkle_root_mismatch");
  }

  let pkMatch = true;
  if (opts.expectedMldsa65PkHex !== undefined) {
    pkMatch = constantTimeHexEqual(
      String(anchor.mldsa65_pk_hex ?? "").trim(),
      opts.expectedMldsa65PkHex.trim()
    );
    if (!pkMatch) errors.push("unexpected_mldsa65_public_key");
  }

  const msg = Buffer.from(`CONWAY-CARTORIO-ANCHOR-V1:${cleanRoot}`, "utf8");
  const wotsVerified =
    Boolean(rootBytes) &&
    verifyWotsPlusSha3(
      anchor.wots_pk_root_hex,
      anchor.wots_pub_seed_hex,
      msg,
      anchor.wots_sig_hex
    );
  if (!wotsVerified) errors.push("invalid_wots_signature");

  const pkBytes = parseHexBytes(anchor.mldsa65_pk_hex, ML_DSA_65_PUBLIC_KEY_BYTES);
  const sigBytes = parseHexBytes(anchor.mldsa65_sig_hex, ML_DSA_65_SIGNATURE_BYTES);
  let mldsa65Verified = false;
  if (!pkBytes || !sigBytes) {
    errors.push(!pkBytes ? "invalid_mldsa65_public_key" : "invalid_mldsa65_signature_len");
  } else {
    try {
      mldsa65Verified = Boolean(rootBytes) && ml_dsa65.verify(sigBytes, msg, pkBytes);
    } catch {
      mldsa65Verified = false;
    }
    if (!mldsa65Verified) errors.push("invalid_mldsa65_signature");
  }

  return {
    valid: errors.length === 0,
    scheme,
    merkle_root_sha3_256: cleanRoot,
    checks: {
      scheme_valid: schemeValid,
      root_match: rootMatch,
      pk_match: pkMatch,
      wots_verified: wotsVerified,
      mldsa65_verified: mldsa65Verified,
    },
    errors,
  };
}

export function verifyCartorioLedgerOffline(
  ledger: CartorioLedgerResponse,
  opts: {
    requireDualAnchor?: boolean;
    expectedMldsa65PkHex?: string;
  } = {}
): CartorioLedgerVerificationResult {
  const errors: string[] = [];
  const records = Array.isArray(ledger.records) ? ledger.records : [];
  const recomputedRoot = computeCartorioMerkleRoot(records);
  const anchorMeta = ledger.merkle_anchor;
  const claimedRoot = String(anchorMeta?.merkle_root_sha3_256 ?? "").trim().toLowerCase();

  const merkleSchemeValid = anchorMeta?.scheme === CARTORIO_MERKLE_SCHEME;
  if (!merkleSchemeValid) errors.push("invalid_merkle_anchor_scheme");

  const leafCountMatch = Boolean(anchorMeta) && Number(anchorMeta?.leaf_count) === records.length;
  if (!leafCountMatch) errors.push("leaf_count_mismatch");

  const merkleRootMatch = Boolean(claimedRoot) && constantTimeHexEqual(recomputedRoot, claimedRoot);
  if (!merkleRootMatch) errors.push("merkle_root_mismatch");

  const dualAnchor = anchorMeta?.dual_anchor;
  const dualAnchorPresent = Boolean(dualAnchor);
  let dualAnchorVerified = false;
  let wotsVerified = false;
  let mldsa65Verified = false;

  if (dualAnchor) {
    const dualRes = verifyCartorioDualAnchorOffline(dualAnchor, {
      expectedRootHex: recomputedRoot,
      expectedMldsa65PkHex: opts.expectedMldsa65PkHex,
    });
    dualAnchorVerified = dualRes.valid;
    wotsVerified = dualRes.checks.wots_verified;
    mldsa65Verified = dualRes.checks.mldsa65_verified;
    for (const err of dualRes.errors) {
      errors.push(`dual_anchor:${err}`);
    }
  } else if (opts.requireDualAnchor !== false) {
    errors.push("missing_dual_anchor");
  }

  return {
    verified_offline: errors.length === 0,
    leaf_count: records.length,
    recomputed_merkle_root_sha3_256: recomputedRoot,
    claimed_merkle_root_sha3_256: claimedRoot,
    dual_anchor_present: dualAnchorPresent,
    checks: {
      merkle_scheme_valid: merkleSchemeValid,
      leaf_count_match: leafCountMatch,
      merkle_root_match: merkleRootMatch,
      dual_anchor_verified: dualAnchorVerified,
      wots_verified: wotsVerified,
      mldsa65_verified: mldsa65Verified,
    },
    errors,
  };
}

