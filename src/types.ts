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

