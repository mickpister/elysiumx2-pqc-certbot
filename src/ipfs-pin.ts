/**
 * Phase 4 — Temporary outbound-only HTTPS IPFS pinning & independent gateway read-back.
 *
 *  - Pinata: POST https://api.pinata.cloud/pinning/pinFileToIPFS (multipart, cidVersion 1, raw CID)
 *  - Filebase: IPFS Pinning Service API POST https://api.filebase.io/v1/ipfs/pins (Bearer token)
 *  - Read-back: 2-3 independent public gateways; verify CIDv1 SHA-256 match + ECDSA + ML-DSA-65 signatures.
 *  - Tokens are held in mutable Buffers and zeroized immediately after Phase 4 (before Gate 2).
 *
 * No local IPFS daemon, no inbound ports.
 */
import { cidMatchesBytes, computeCidV1Raw, verifySignedIpfsAnchor } from "./ipfs-anchor.js";

export const PINATA_PIN_FILE_URL = "https://api.pinata.cloud/pinning/pinFileToIPFS";
export const FILEBASE_PINS_URL = "https://api.filebase.io/v1/ipfs/pins";
export const PUBLIC_IPFS_GATEWAYS = [
  "https://dweb.link/ipfs/",
  "https://ipfs.io/ipfs/",
  "https://gateway.pinata.cloud/ipfs/",
] as const;
export const ANCHOR_DOWNLOAD_FILENAME = "elysiumx2-ipfs-anchor.json";

export const PINNER_FREE_TIER_INFO = [
  {
    name: "Pinata Free",
    price: "$0/mo",
    quota: "1 GB storage / 500 pinned files / 10 GB monthly bandwidth",
    api: "REST upload API (POST https://api.pinata.cloud/pinning/pinFileToIPFS), Authorization: Bearer <JWT>",
  },
  {
    name: "Filebase Free",
    price: "$0/mo",
    quota: "5 GB storage / 500 pinned files",
    api: "IPFS Pinning Service API (POST https://api.filebase.io/v1/ipfs/pins), Authorization: Bearer <token>",
  },
  {
    name: "Manual Upload fallback",
    price: "$0",
    quota: "Download the ~2 KB canonical anchor file, pin it with any IPFS provider (raw CIDv1), paste the CID to verify",
    api: "No API token required",
  },
] as const;

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

/** Mutable in-memory secret that can be overwritten with zeros. */
export class ZeroizableSecret {
  private buf: Buffer | null;
  constructor(value: string) {
    this.buf = Buffer.from(value, "utf8");
  }
  reveal(): string {
    if (!this.buf) throw new Error("Secret has been zeroized");
    return this.buf.toString("utf8");
  }
  isZeroized(): boolean {
    return this.buf === null || this.buf.every((b) => b === 0);
  }
  zeroize(): void {
    if (this.buf) this.buf.fill(0);
    this.buf = null;
  }
}

export interface PinStepResult {
  provider: string;
  ok: boolean;
  cid?: string;
  status?: string;
  detail?: string;
}

export interface GatewayReadbackResult {
  gateway: string;
  ok: boolean;
  cidMatch: boolean;
  signaturesValid: boolean;
  detail?: string;
}

export interface PinningOutcome {
  cidExpected: string;
  pinata: PinStepResult | null;
  filebase: PinStepResult | null;
  gateways: GatewayReadbackResult[];
  gatewaysVerified: number;
  verified: boolean;
  tokensZeroized: boolean;
}

async function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      p,
      new Promise<T>((_, reject) => {
        timer = setTimeout(() => reject(new Error("timeout after " + ms + "ms")), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function pinataUploadAnchor(
  anchorBytes: Uint8Array,
  jwt: ZeroizableSecret,
  fetchFn: FetchLike,
  options: { url?: string; timeoutMs?: number; name?: string } = {},
): Promise<PinStepResult> {
  const expected = computeCidV1Raw(anchorBytes);
  try {
    const form = new FormData();
    form.append("file", new Blob([Buffer.from(anchorBytes)], { type: "application/json" }), ANCHOR_DOWNLOAD_FILENAME);
    form.append("pinataOptions", JSON.stringify({ cidVersion: 1 }));
    form.append("pinataMetadata", JSON.stringify({ name: options.name ?? ANCHOR_DOWNLOAD_FILENAME }));
    const resp = await withTimeout(
      fetchFn(options.url ?? PINATA_PIN_FILE_URL, {
        method: "POST",
        headers: { authorization: "Bearer " + jwt.reveal() },
        body: form,
      }),
      options.timeoutMs ?? 30_000,
    );
    if (!resp.ok) return { provider: "pinata", ok: false, detail: "HTTP " + resp.status };
    const body = (await resp.json()) as { IpfsHash?: string };
    const cid = String(body.IpfsHash ?? "");
    if (cid !== expected) {
      return { provider: "pinata", ok: false, cid, detail: "Pinata returned CID " + cid + " which differs from locally computed CID_expected " + expected + " (ensure raw CIDv1)" };
    }
    return { provider: "pinata", ok: true, cid };
  } catch (err) {
    return { provider: "pinata", ok: false, detail: err instanceof Error ? err.message : String(err) };
  }
}

export async function filebaseRepinCid(
  cidExpected: string,
  token: ZeroizableSecret,
  fetchFn: FetchLike,
  options: { url?: string; timeoutMs?: number; name?: string; pollAttempts?: number; pollDelayMs?: number } = {},
): Promise<PinStepResult> {
  const headers = () => ({ authorization: "Bearer " + token.reveal(), "content-type": "application/json" });
  const base = options.url ?? FILEBASE_PINS_URL;
  try {
    const resp = await withTimeout(
      fetchFn(base, {
        method: "POST",
        headers: headers(),
        body: JSON.stringify({ cid: cidExpected, name: options.name ?? ANCHOR_DOWNLOAD_FILENAME }),
      }),
      options.timeoutMs ?? 30_000,
    );
    if (!resp.ok) return { provider: "filebase", ok: false, detail: "HTTP " + resp.status };
    let body = (await resp.json()) as { requestid?: string; status?: string; pin?: { cid?: string } };
    const attempts = options.pollAttempts ?? 10;
    for (let i = 0; i < attempts && body.status !== "pinned" && body.status !== "failed" && body.requestid; i++) {
      if (options.pollDelayMs !== 0) await new Promise((r) => setTimeout(r, options.pollDelayMs ?? 1500));
      const poll = await withTimeout(
        fetchFn(base.replace(/\/$/, "") + "/" + encodeURIComponent(body.requestid), { method: "GET", headers: headers() }),
        options.timeoutMs ?? 30_000,
      );
      if (!poll.ok) break;
      body = (await poll.json()) as typeof body;
    }
    const cid = String(body.pin?.cid ?? "");
    if (cid !== cidExpected) return { provider: "filebase", ok: false, cid, status: body.status, detail: "Filebase pin CID mismatch" };
    if (body.status !== "pinned") return { provider: "filebase", ok: false, cid, status: body.status, detail: "Filebase pin status " + String(body.status) };
    return { provider: "filebase", ok: true, cid, status: body.status };
  } catch (err) {
    return { provider: "filebase", ok: false, detail: err instanceof Error ? err.message : String(err) };
  }
}

export async function gatewayReadback(
  cidExpected: string,
  fetchFn: FetchLike,
  options: { gateways?: readonly string[]; timeoutMs?: number; nowMs?: number } = {},
): Promise<GatewayReadbackResult[]> {
  const gateways = options.gateways ?? PUBLIC_IPFS_GATEWAYS;
  return Promise.all(
    gateways.map(async (gw): Promise<GatewayReadbackResult> => {
      try {
        const resp = await withTimeout(fetchFn(gw + cidExpected, { method: "GET", redirect: "follow" }), options.timeoutMs ?? 20_000);
        if (!resp.ok) return { gateway: gw, ok: false, cidMatch: false, signaturesValid: false, detail: "HTTP " + resp.status };
        const bytes = new Uint8Array(await resp.arrayBuffer());
        if (bytes.length > 1024 * 1024) return { gateway: gw, ok: false, cidMatch: false, signaturesValid: false, detail: "response exceeds 1 MB" };
        const cidMatch = cidMatchesBytes(cidExpected, bytes);
        const v = verifySignedIpfsAnchor(bytes, { expectedCid: cidExpected, nowMs: options.nowMs });
        const signaturesValid = Boolean(v.ecdsaValid && v.mldsaValid) && v.valid;
        return {
          gateway: gw,
          ok: cidMatch && signaturesValid,
          cidMatch,
          signaturesValid,
          detail: cidMatch && signaturesValid ? undefined : v.reason ?? "CID hash mismatch",
        };
      } catch (err) {
        return { gateway: gw, ok: false, cidMatch: false, signaturesValid: false, detail: err instanceof Error ? err.message : String(err) };
      }
    }),
  );
}

/**
 * Run Phase 4 end-to-end. Tokens are ALWAYS zeroized before returning (success or failure).
 * Requires Pinata pin OK, Filebase re-pin OK (when tokens supplied), and >= 2 independent gateways verifying bit-for-bit.
 */
export async function runPhase4Pinning(input: {
  anchorBytes: Uint8Array;
  pinataJwt?: string;
  filebaseToken?: string;
  fetchFn?: FetchLike;
  gateways?: readonly string[];
  minGateways?: number;
  nowMs?: number;
  pollDelayMs?: number;
}): Promise<PinningOutcome> {
  const fetchFn: FetchLike = input.fetchFn ?? ((u, i) => fetch(u, i));
  const cidExpected = computeCidV1Raw(input.anchorBytes);
  const jwt = input.pinataJwt ? new ZeroizableSecret(input.pinataJwt) : null;
  const fb = input.filebaseToken ? new ZeroizableSecret(input.filebaseToken) : null;
  let pinata: PinStepResult | null = null;
  let filebase: PinStepResult | null = null;
  let gateways: GatewayReadbackResult[] = [];
  try {
    if (jwt) pinata = await pinataUploadAnchor(input.anchorBytes, jwt, fetchFn);
    if (fb && (!jwt || pinata?.ok)) {
      filebase = await filebaseRepinCid(cidExpected, fb, fetchFn, { pollDelayMs: input.pollDelayMs });
    }
    gateways = await gatewayReadback(cidExpected, fetchFn, { gateways: input.gateways, nowMs: input.nowMs });
  } finally {
    jwt?.zeroize();
    fb?.zeroize();
  }
  const gatewaysVerified = gateways.filter((g) => g.ok).length;
  const providersOk = Boolean(jwt) && Boolean(fb) && Boolean(pinata?.ok) && Boolean(filebase?.ok);
  const verified = providersOk && gatewaysVerified >= (input.minGateways ?? 2);
  return {
    cidExpected,
    pinata,
    filebase,
    gateways,
    gatewaysVerified,
    verified,
    tokensZeroized: (!jwt || jwt.isZeroized()) && (!fb || fb.isZeroized()),
  };
}

/** Manual upload fallback: verify a user-pasted CID by independent gateway read-back. */
export async function verifyManualPin(input: {
  anchorBytes: Uint8Array;
  pastedCid: string;
  fetchFn?: FetchLike;
  gateways?: readonly string[];
  minGateways?: number;
  nowMs?: number;
}): Promise<PinningOutcome & { pastedCidMatches: boolean }> {
  const fetchFn: FetchLike = input.fetchFn ?? ((u, i) => fetch(u, i));
  const cidExpected = computeCidV1Raw(input.anchorBytes);
  const pastedCidMatches = input.pastedCid.trim() === cidExpected;
  const gateways = pastedCidMatches
    ? await gatewayReadback(cidExpected, fetchFn, { gateways: input.gateways, nowMs: input.nowMs })
    : [];
  const gatewaysVerified = gateways.filter((g) => g.ok).length;
  return {
    cidExpected,
    pinata: null,
    filebase: null,
    gateways,
    gatewaysVerified,
    verified: pastedCidMatches && gatewaysVerified >= (input.minGateways ?? 2),
    tokensZeroized: true,
    pastedCidMatches,
  };
}
