import type {
  CartorioLedgerResponse,
  ConwayWorkService,
  PassportSnapshot,
} from "./types.js";

export const DEFAULT_CONWAY_BASE_URL = "https://conwayagent.net";
const SAFE_ID_RE = /^[A-Za-z0-9_-]{3,128}$/;

export function normalizeBaseUrl(raw?: string): string {
  const candidate = (raw || DEFAULT_CONWAY_BASE_URL).trim().replace(/\/+$/, "");
  const parsed = new URL(candidate);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported Conway base URL protocol: ${parsed.protocol}`);
  }
  return parsed.toString().replace(/\/+$/, "");
}

export class ConwayClient {
  public readonly baseUrl: string;
  private readonly timeoutMs: number;

  constructor(baseUrl?: string, timeoutMs = 15000) {
    this.baseUrl = normalizeBaseUrl(baseUrl);
    this.timeoutMs = timeoutMs;
  }

  private async fetchJson<T>(path: string, init: RequestInit = {}): Promise<{ status: number; headers: Headers; data: T }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        ...init,
        signal: controller.signal,
        headers: {
          Accept: "application/json",
          "User-Agent": "elizaos-plugin-conway-x402/1.2.0",
          ...(init.headers || {}),
        },
      });
      const text = await res.text();
      const data = text ? (JSON.parse(text) as T) : ({} as T);
      return { status: res.status, headers: res.headers, data };
    } finally {
      clearTimeout(timer);
    }
  }

  async getAgentCard(): Promise<Record<string, unknown>> {
    const { status, data } = await this.fetchJson<Record<string, unknown>>("/.well-known/agent-card.json");
    if (status !== 200) throw new Error(`Agent card returned HTTP ${status}`);
    return data;
  }

  async getWorkCatalog(): Promise<{
    payTo: string;
    caip2_mainnet: string;
    services_count: number;
    services: ConwayWorkService[];
  }> {
    const { status, data } = await this.fetchJson<{
      payTo: string;
      caip2_mainnet: string;
      services_count: number;
      services: ConwayWorkService[];
    }>("/api/x402/work");
    if (status !== 200) throw new Error(`x402 work catalog returned HTTP ${status}`);
    return data;
  }

  async getPassportSnapshot(passportId: string): Promise<PassportSnapshot> {
    const id = passportId.trim();
    if (!SAFE_ID_RE.test(id)) {
      throw new Error("Invalid passport_id format");
    }
    const { status, data } = await this.fetchJson<PassportSnapshot>(
      `/api/metaplex/passport/${encodeURIComponent(id)}/snapshot.json`
    );
    if (status !== 200) throw new Error(`Passport snapshot returned HTTP ${status}`);
    return data;
  }

  async getCartorioLedger(): Promise<CartorioLedgerResponse> {
    const { status, data } = await this.fetchJson<CartorioLedgerResponse>("/api/cartorio/ledger");
    if (status !== 200) throw new Error(`Cartorio ledger returned HTTP ${status}`);
    return data;
  }

  async requestX402Quote(params: {
    serviceId: string;
    prompt: string;
    orderKey?: string;
    paymentSignatureHeader?: string;
  }): Promise<{
    status: number;
    paymentRequiredBase64: string | null;
    paymentResponseBase64: string | null;
    body: Record<string, unknown>;
  }> {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (params.orderKey) headers["X-Order-Key"] = params.orderKey;
    if (params.paymentSignatureHeader) headers["PAYMENT-SIGNATURE"] = params.paymentSignatureHeader;

    const { status, headers: respHeaders, data } = await this.fetchJson<Record<string, unknown>>(
      "/api/x402/work",
      {
        method: "POST",
        headers,
        body: JSON.stringify({
          kind: params.serviceId,
          request: params.prompt,
        }),
      }
    );

    return {
      status,
      paymentRequiredBase64: respHeaders.get("payment-required"),
      paymentResponseBase64: respHeaders.get("payment-response"),
      body: data,
    };
  }
}

