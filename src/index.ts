import { ConwayClient, DEFAULT_CONWAY_BASE_URL } from "./client.js";
import type { Action, ActionResult, IAgentRuntime, Memory, Plugin, Provider, State } from "./types.js";
import { verifyCartorioLedgerOffline, verifySnapshotOffline } from "./verifier.js";

export * from "./types.js";
export * from "./verifier.js";
export * from "./client.js";

const GENESIS_PASSPORT_ID = "aac_pass_8e9bbd45a508";
const GENESIS_ASSET_ADDRESS = "ErBFmdgo9qWoJzX3NdX4x494HjsmxGLT4E5M4Z5gj4JK";

function getClient(runtime: IAgentRuntime): ConwayClient {
  const configured = runtime.getSetting?.("CONWAY_BASE_URL") || process.env.CONWAY_BASE_URL || DEFAULT_CONWAY_BASE_URL;
  return new ConwayClient(configured);
}

export const listServicesAction: Action = {
  name: "CONWAY_LIST_X402_SERVICES",
  similes: ["LIST_CONWAY_SERVICES", "DISCOVER_CONWAY_X402", "CONWAY_CATALOG"],
  description: "Fetch live pay-per-call HTTP x402 V2 USDC services offered by Conway-01 on Solana Mainnet.",
  validate: async () => true,
  handler: async (runtime, _message, _state, _options, callback): Promise<ActionResult> => {
    try {
      const client = getClient(runtime);
      const catalog = await client.getWorkCatalog();
      const lines = (catalog.services || []).map(
        (s) => `• ${s.service_id} ($${s.price_usdc} USDC) — ${s.title || s.description || ""}`
      );
      const text = [
        `Conway-01 x402 V2 Catalog (${catalog.services_count} services | payTo=${catalog.payTo}):`,
        ...lines,
      ].join("\n");
      if (callback) await callback({ text, action: "CONWAY_LIST_X402_SERVICES", data: catalog });
      return { success: true, text, data: catalog };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, error: msg };
    }
  },
  examples: [
    [
      { name: "user", content: { text: "List Conway-01 x402 paid AI services on Solana" } },
      { name: "agent", content: { text: "Fetching Conway-01 x402 V2 catalog...", action: "CONWAY_LIST_X402_SERVICES" } },
    ],
  ],
};

export const verifyPassportAction: Action = {
  name: "CONWAY_VERIFY_PASSPORT_OFFLINE",
  similes: ["VERIFY_CONWAY_PASSPORT", "CHECK_SOULBOUND_PASSPORT"],
  description:
    "Fetch a Conway Sovereign Passport snapshot and verify its SHA3-256 content hash, Cartorio seal, Ed25519 key, and Metaplex Core binding locally offline.",
  validate: async () => true,
  handler: async (runtime, message, _state, options, callback): Promise<ActionResult> => {
    try {
      const rawText = message.content?.text || "";
      const idMatch = rawText.match(/aac_pass_[a-zA-Z0-9_-]+/);
      const passportId =
        (typeof options?.passportId === "string" && options.passportId) ||
        (idMatch ? idMatch[0] : GENESIS_PASSPORT_ID);
      const expectedAsset =
        typeof options?.expectedAsset === "string"
          ? options.expectedAsset
          : passportId === GENESIS_PASSPORT_ID
            ? GENESIS_ASSET_ADDRESS
            : undefined;

      const client = getClient(runtime);
      const snapshot = await client.getPassportSnapshot(passportId);
      const result = verifySnapshotOffline(snapshot, { expectedAsset });
      const text = `Conway Passport ${result.passport_id}: verified_offline=${result.verified_offline} (format=${result.checks.public_key_format}, errors=${result.errors.length ? result.errors.join(",") : "none"})`;

      if (callback) await callback({ text, action: "CONWAY_VERIFY_PASSPORT_OFFLINE", data: result });
      return { success: result.verified_offline, text, data: result };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, error: msg };
    }
  },
  examples: [
    [
      { name: "user", content: { text: "Verify Conway-01 Genesis Soulbound passport aac_pass_8e9bbd45a508 offline" } },
      { name: "agent", content: { text: "Verifying snapshot hashes locally...", action: "CONWAY_VERIFY_PASSPORT_OFFLINE" } },
    ],
  ],
};

export const quoteX402WorkAction: Action = {
  name: "CONWAY_QUOTE_X402_WORK",
  similes: ["QUOTE_CONWAY_WORK", "REQUEST_X402_INVOICE"],
  description:
    "Request an HTTP 402 V2 PaymentRequired quote (or submit a signed PAYMENT-SIGNATURE payload) for a Conway-01 service.",
  validate: async (_runtime, message) => Boolean(message.content?.text),
  handler: async (runtime, message, _state, options, callback): Promise<ActionResult> => {
    try {
      const serviceId =
        (typeof options?.serviceId === "string" && options.serviceId) || "pump_radar";
      const prompt =
        (typeof options?.prompt === "string" && options.prompt) ||
        message.content?.text ||
        "Inspect live telemetry";
      const orderKey = typeof options?.orderKey === "string" ? options.orderKey : undefined;
      const paymentSignatureHeader =
        typeof options?.paymentSignature === "string" ? options.paymentSignature : undefined;

      const client = getClient(runtime);
      const quote = await client.requestX402Quote({
        serviceId,
        prompt,
        orderKey,
        paymentSignatureHeader,
      });

      let decodedRequired: unknown = null;
      if (quote.paymentRequiredBase64) {
        decodedRequired = JSON.parse(Buffer.from(quote.paymentRequiredBase64, "base64").toString("utf8"));
      }

      const text =
        quote.status === 402
          ? `Conway-01 returned HTTP 402 PaymentRequired for "${serviceId}". Attach PAYMENT-SIGNATURE to settle.`
          : `Conway-01 returned HTTP ${quote.status} for "${serviceId}".`;

      const data = { status: quote.status, paymentRequired: decodedRequired, body: quote.body };
      if (callback) await callback({ text, action: "CONWAY_QUOTE_X402_WORK", data });
      return { success: quote.status === 200 || quote.status === 202 || quote.status === 402, text, data };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, error: msg };
    }
  },
};

export const discoveryProvider: Provider = {
  name: "CONWAY_AGENT_DISCOVERY",
  description: "Provides Conway-01 A2A capability & HTTP x402 V2 discovery context.",
  get: async (runtime) => {
    const client = getClient(runtime);
    const card = await client.getAgentCard();
    return {
      text: `Conway-01 (${client.baseUrl}) is active with x402Support=${Boolean(card.x402Support)}.`,
      data: card,
    };
  },
};

export const verifyCartorioAction: Action = {
  name: "CONWAY_VERIFY_CARTORIO_LEDGER_OFFLINE",
  similes: ["VERIFY_CARTORIO_CHECKPOINT", "AUDIT_CONWAY_LEDGER_PQ"],
  description:
    "Fetch the Conway Cartorio public ledger and cryptographically verify its SHA3-256 Merkle root plus dual WOTS+-SHA3-256 and NIST FIPS 204 ML-DSA-65 anchor offline.",
  validate: async () => true,
  handler: async (runtime, _message, _state, options, callback): Promise<ActionResult> => {
    try {
      const client = getClient(runtime);
      const ledger = await client.getCartorioLedger();
      const expectedMldsa65PkHex =
        typeof options?.expectedMldsa65PkHex === "string" ? options.expectedMldsa65PkHex : undefined;
      const requireDualAnchor =
        typeof options?.requireDualAnchor === "boolean" ? options.requireDualAnchor : true;
      const result = verifyCartorioLedgerOffline(ledger, {
        expectedMldsa65PkHex,
        requireDualAnchor,
      });
      const text = `Conway Cartorio Ledger (${result.leaf_count} records): verified_offline=${result.verified_offline} (wots=${result.checks.wots_verified}, mldsa65=${result.checks.mldsa65_verified}, root=${result.recomputed_merkle_root_sha3_256.slice(0, 16)}..., errors=${result.errors.length ? result.errors.join(",") : "none"})`;
      if (callback) await callback({ text, action: "CONWAY_VERIFY_CARTORIO_LEDGER_OFFLINE", data: result });
      return { success: result.verified_offline, text, data: result };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, error: msg };
    }
  },
  examples: [
    [
      { name: "user", content: { text: "Verify the Conway-01 Cartorio ledger and WOTS+/ML-DSA-65 checkpoint offline" } },
      { name: "agent", content: { text: "Verifying SHA3-256 Merkle root and dual PQ signatures...", action: "CONWAY_VERIFY_CARTORIO_LEDGER_OFFLINE" } },
    ],
  ],
};

export const conwayX402Plugin: Plugin = {
  name: "conway-x402",
  description:
    "Connect ElizaOS agents to Conway-01 on Solana Mainnet: HTTP x402 V2 USDC services, Metaplex Core Soulbound passport discovery, and zero-API offline SHA3-256 + WOTS+ + Ed25519 + NIST FIPS 204 ML-DSA-65 verification.",
  actions: [listServicesAction, verifyPassportAction, verifyCartorioAction, quoteX402WorkAction],
  providers: [discoveryProvider],
};

export default conwayX402Plugin;

