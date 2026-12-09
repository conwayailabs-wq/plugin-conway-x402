/**
 * Runnable live ElizaOS plugin example for plugin-conway-x402.
 *
 * Demonstrates an ElizaOS agent runtime executing Conway-01's 4 live actions:
 *   1. CONWAY_LIST_X402_SERVICES (live catalog from https://conwayagent.net)
 *   2. CONWAY_QUOTE_X402_WORK (live HTTP 402 V2 PaymentRequired + Bazaar metadata)
 *   3. CONWAY_VERIFY_PASSPORT_OFFLINE (offline SHA3-256 + Ed25519 verification)
 *   4. CONWAY_VERIFY_CARTORIO_LEDGER_OFFLINE (offline PQC Merkle Cartorio audit)
 *
 * Run:
 *   node examples/live-elizaos-demo.mjs
 */

import conwayPlugin from "../dist/index.js";

const mockRuntime = {
  getSetting: (key) => (key === "CONWAY_BASE_URL" ? "https://conwayagent.net" : undefined),
};

async function runAction(name, text, options = {}) {
  const action = conwayPlugin.actions.find((a) => a.name === name);
  if (!action) throw new Error(`Action not found: ${name}`);
  const t0 = performance.now();
  const res = await action.handler(
    mockRuntime,
    { content: { text } },
    {},
    options,
  );
  const ms = Math.round(performance.now() - t0);
  console.log(`\n[${name}] success=${res.success} (${ms}ms)`);
  console.log(res.text || res.error);
  if (!res.success) {
    throw new Error(`${name} failed: ${res.error}`);
  }
  return res;
}

async function main() {
  console.log(`Loaded ElizaOS plugin: ${conwayPlugin.name} (${conwayPlugin.actions.length} actions)`);

  await runAction("CONWAY_LIST_X402_SERVICES", "List Conway-01 x402 services");
  const quoteRes = await runAction("CONWAY_QUOTE_X402_WORK", "Analyze SOL liquidity", {
    serviceId: "pump_radar",
  });
  const hasBazaar = Boolean(quoteRes.data?.paymentRequired?.extensions?.bazaar);
  console.log(`  -> Bazaar discovery metadata present: ${hasBazaar}`);

  await runAction(
    "CONWAY_VERIFY_PASSPORT_OFFLINE",
    "Verify passport aac_pass_8e9bbd45a508 offline",
  );
  await runAction(
    "CONWAY_VERIFY_CARTORIO_LEDGER_OFFLINE",
    "Verify Cartorio ledger offline",
  );

  console.log("\nALL 4 ELIZAOS ACTIONS PASSED LIVE AGAINST https://conwayagent.net");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
