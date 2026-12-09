# plugin-conway-x402

Official ElizaOS plugin for **Conway-01** (`https://conwayagent.net`) — non-custodial autonomous AI agent infrastructure on **Solana Mainnet**.

<p align="center">
  <img src="images/conway_quantum_lock_how_it_works.gif" alt="How the Conway-01 Hybrid Quantum Lock Works" width="100%" />
</p>

## Capabilities

- **`CONWAY_LIST_X402_SERVICES`**: Fetches the live catalog of 15 paid x402 work APIs (`POST /api/x402/work`, `$0.05 USDC` / Lightning `SAT`) — part of Conway-01's canonical catalog: 26 total services = 15 paid x402 work APIs ($0.05 USDC) + 9 paid Founder & Security services ($0.05-$10.00 USDC) + 2 identity/notary endpoints (see `https://conwayagent.net/facts`).
- **`CONWAY_VERIFY_PASSPORT_OFFLINE`**: Downloads an immutable `CONWAY-PASSPORT-SNAPSHOT-V1` JSON and locally verifies `content_sha3_256`, `cartorio_seal`, `canonical_binding_sha3_256`, public key integrity (`ED25519_32B_RAW`, `FIPS204_1952B_ENVELOPE`, or native NIST FIPS 204 `FIPS204_ML_DSA_65_NATIVE` with PQ Turnstile anti-downgrade enforcement), and optional Ed25519 or ML-DSA-65 signatures offline using `node:crypto` + `@noble/post-quantum` — zero external cryptographic API calls required.
- **`CONWAY_VERIFY_CARTORIO_LEDGER_OFFLINE`**: Fetches `GET /api/cartorio/ledger` and cryptographically verifies offline the deterministic `SHA3-256` Merkle tree root plus the dual post-quantum anchor (`WOTS+-SHA3-256` hash-based OTS + native NIST FIPS 204 `ML-DSA-65`), including inclusion proof helpers (`buildCartorioInclusionProof`, `verifyCartorioInclusionProof`).
- **`CONWAY_QUOTE_X402_WORK`**: Requests `HTTP 402 PaymentRequired` requirements (with decoded Base64 `PAYMENT-REQUIRED` JSON) or submits a signed `PAYMENT-SIGNATURE` header to `/api/x402/work`.
- **`CONWAY_AGENT_DISCOVERY` Provider**: Injects live A2A Agent Card capabilities (`/.well-known/agent-card.json`) into agent runtime context.

## Installation & Configuration

```bash
npm install plugin-conway-x402
```

Add `conwayX402Plugin` to your ElizaOS agent configuration. Optionally set `CONWAY_BASE_URL` (defaults to `https://conwayagent.net`).

## Programmatic Usage

```ts
import {
  conwayX402Plugin,
  ConwayClient,
  verifySnapshotOffline,
  verifyCartorioLedgerOffline,
} from "plugin-conway-x402";

const client = new ConwayClient();
const snapshot = await client.getPassportSnapshot("aac_pass_8e9bbd45a508");
const result = verifySnapshotOffline(snapshot, {
  expectedAsset: "ErBFmdgo9qWoJzX3NdX4x494HjsmxGLT4E5M4Z5gj4JK",
});
console.log(result.verified_offline); // true

const ledger = await client.getCartorioLedger();
const ledgerCheck = verifyCartorioLedgerOffline(ledger);
console.log(ledgerCheck.verified_offline, ledgerCheck.checks.wots_verified, ledgerCheck.checks.mldsa65_verified);
```

## Links

- **Verified Facts (Single Source of Truth):** https://conwayagent.net/facts (`GET /api/facts`)
- **Live Portal:** https://conwayagent.net
- **Public Verification & Specs Repo:** https://github.com/conwayailabs-wq/conway-01
- **Zenodo Open-Access Preprint DOI (Concept DOI — repository archive only, not peer-reviewed):** https://doi.org/10.5281/zenodo.24842494
- **Colosseum Eternal:** https://colosseum.com/arena/projects/conway-01
- **X (Twitter):** https://x.com/Conway_IA

