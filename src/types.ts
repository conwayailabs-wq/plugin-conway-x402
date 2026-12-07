export interface Memory {
  id?: string;
  entityId?: string;
  roomId?: string;
  content: {
    text?: string;
    [key: string]: unknown;
  };
}

export interface State {
  values?: Record<string, unknown>;
  data?: Record<string, unknown>;
  text?: string;
}

export interface IAgentRuntime {
  agentId?: string;
  getSetting?(key: string): string | undefined;
}

export type HandlerCallback = (response: {
  text: string;
  action?: string;
  data?: unknown;
}) => Promise<unknown>;

export interface ActionResult {
  success: boolean;
  text?: string;
  data?: unknown;
  error?: string;
}

export interface Action {
  name: string;
  similes?: string[];
  description: string;
  validate: (runtime: IAgentRuntime, message: Memory, state?: State) => Promise<boolean>;
  handler: (
    runtime: IAgentRuntime,
    message: Memory,
    state?: State,
    options?: Record<string, unknown>,
    callback?: HandlerCallback
  ) => Promise<ActionResult | void>;
  examples?: Array<Array<{ name: string; content: { text: string; action?: string } }>>;
}

export interface Provider {
  name: string;
  description?: string;
  get: (
    runtime: IAgentRuntime,
    message: Memory,
    state?: State
  ) => Promise<{ text: string; values?: Record<string, unknown>; data?: Record<string, unknown> }>;
}

export interface Plugin {
  name: string;
  description: string;
  actions?: Action[];
  providers?: Provider[];
}

export interface PassportSnapshot {
  snapshot_version?: string;
  passport_id?: string;
  agent_id?: string;
  solana_pubkey?: string;
  pq_algorithm?: string;
  pq_public_key_hex?: string;
  cartorio_seal?: string;
  status?: string;
  collection_address?: string;
  onchain_asset_address?: string;
  canonical_binding_version?: string;
  canonical_binding_sha3_256?: string;
  content_sha3_256?: string;
  [key: string]: unknown;
}

export interface OfflineVerificationResult {
  verified_offline: boolean;
  passport_id: string;
  agent_id: string;
  solana_pubkey: string;
  onchain_asset_address: string;
  collection_address: string;
  recomputed_cartorio_seal: string;
  recomputed_canonical_binding_sha3_256: string;
  checks: {
    status_active: boolean;
    content_sha3_256: boolean;
    public_key_valid: boolean;
    public_key_format: string;
    cartorio_seal: boolean;
    canonical_binding_sha3_256: boolean;
    signature_verified?: boolean;
    signature_detail?: string;
  };
  errors: string[];
}

export interface ConwayWorkService {
  service_id: string;
  title?: string;
  category?: string;
  price_usdc?: number;
  description?: string;
  sample_prompt?: string;
}

export interface CartorioLedgerEntry {
  id: string;
  agent?: string;
  card_id?: string;
  type?: string;
  pq_algorithm?: string;
  status: string;
  timestamp?: string;
  hash?: string;
  cartorio_seal?: string;
  seal_algorithm?: string;
  legacy_recorded_algorithm?: string;
  [key: string]: unknown;
}

export interface CartorioMerkleProofStep {
  position: "left" | "right";
  hash: string;
}

export interface CartorioDualAnchor {
  scheme: string;
  merkle_root_sha3_256: string;
  wots_pk_root_hex: string;
  wots_pub_seed_hex: string;
  wots_sig_hex: string;
  mldsa65_pk_hex: string;
  mldsa65_sig_hex: string;
}

export interface CartorioMerkleAnchor {
  scheme: string;
  hash_assumptions_only?: boolean;
  leaf_count: number;
  merkle_root_sha3_256: string;
  dual_anchor_verified?: boolean;
  dual_anchor_issued_at?: number;
  dual_anchor?: CartorioDualAnchor;
}

export interface CartorioLedgerResponse {
  title?: string;
  protocol?: string;
  network?: string;
  authority?: string;
  source?: string;
  total_records?: number;
  merkle_anchor?: CartorioMerkleAnchor;
  records: CartorioLedgerEntry[];
}

export interface CartorioDualAnchorVerificationResult {
  valid: boolean;
  scheme: string;
  merkle_root_sha3_256: string;
  checks: {
    scheme_valid: boolean;
    root_match: boolean;
    pk_match: boolean;
    wots_verified: boolean;
    mldsa65_verified: boolean;
  };
  errors: string[];
}

export interface CartorioLedgerVerificationResult {
  verified_offline: boolean;
  leaf_count: number;
  recomputed_merkle_root_sha3_256: string;
  claimed_merkle_root_sha3_256: string;
  dual_anchor_present: boolean;
  checks: {
    merkle_scheme_valid: boolean;
    leaf_count_match: boolean;
    merkle_root_match: boolean;
    dual_anchor_verified: boolean;
    wots_verified: boolean;
    mldsa65_verified: boolean;
  };
  errors: string[];
}

