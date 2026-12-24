/**
 * 8-Phase Ephemeral Wizard Hierarchy — Hybrid PQC + optional IPFS Cybersecurity Lock.
 *
 *  Phase 0  Bootstrap & local audit (handled by wizard.ts: port 9598 / modify 9599-9699, discovery, IPv6 gate, TPM)
 *  Phase 1  Policy & security profile (before any keygen): firewall scope, validity lifetime, IPFS lock toggle
 *  Phase 2  Gate 1 — pre-keygen domain ownership proof (_elysiumx2-verify)
 *  Phase 3  In-memory keygen & canonical anchor assembly
 *  Phase 4  Temporary outbound-only IPFS pinning & read-back (only when IPFS lock enabled)
 *  Phase 5  Gate 2 — atomic DNS anchor publication (locked 2-hour window)
 *  Phase 6  Offline custody handover (parental_root_private_key.py, 450 s auto-scrub)
 *  Phase 7  Activation, zeroization & zero-port runtime
 */
import fs from "node:fs";
import path from "node:path";
import { hex, randomBytes, sha3, toBase64 } from "../bytes.js";
import { generateServerKeyring, loadOrCreateServerKeyring, type KemSuite, type ServerKeyring } from "../crypto.js";
import {
  endpointFirewallHash,
  formatDnsAnchorRecord,
  formatIpv6DnsAnchorRecord,
  formatVerifyChallengeRecord,
  normalizeEndpointFirewallPolicy,
  type ChildDelegation,
  type EndpointFirewallPolicy,
} from "../delegation.js";
import { buildThirdPartyDnsLinks, checkDnsTxtQuorum, type TxtLookupFn } from "../dns-verify.js";
import {
  ANCHOR_PROTOCOL_VERSION,
  ANCHOR_SIG_ALG,
  ANCHOR_STATE_FILENAME,
  DAY_MS,
  PARENT_HYBRID_STATE_FILENAME,
  appendIpfsBindingToDnsRecord,
  computeCidV1Raw,
  encodeAnchorBytes,
  generateHybridParentRoot,
  generatePrivatePortsSalt,
  parentPubFingerprint,
  privatePortsSaltedHash,
  resolveValidityDays,
  signIpfsAnchor,
  verifySignedIpfsAnchor,
  zeroizeHybridParentRoot,
  type HybridParentRoot,
  type IpfsAnchorPayload,
  type SignedIpfsAnchor,
} from "../ipfs-anchor.js";
import {
  PINNER_FREE_TIER_INFO,
  runPhase4Pinning,
  verifyManualPin,
  type FetchLike,
  type PinningOutcome,
} from "../ipfs-pin.js";
import { generateParentalRootBundle, PARENTAL_ROOT_FILENAME, type ParentalRootBundleResult } from "../parental-root.js";
import { zeroizeParentBundle } from "../parent-bundle.js";
import { IPFS_LOCK_WARNING_TEXT, IPFS_LOCK_WARNING_TITLE, IPFS_LOCK_WARNING_BODY, printIpfsLockWarningToStdout } from "./disclaimer.js";

export class PhaseError extends Error {
  status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

export interface PhasePolicyInput {
  rootDomain: string;
  allowedHosts?: string[];
  boundIps?: string[];
  boundPorts?: number[];
  boundIpv6?: string[];
  boundTcp6Ports?: number[];
  /** Ports that must not appear in plaintext anywhere public; committed via salted hash in the anchor. */
  privatePorts?: number[];
  validity?: string | number;
  ipfsLockEnabled?: boolean;
  ipfsWarningAcknowledged?: boolean;
  kemSuite?: KemSuite;
  mode?: "wrap" | "standalone" | "dual";
  transport?: "unix" | "tcp";
  transportValue?: string;
  useTpm?: boolean;
}

export interface PhaseEngineOptions {
  stateDir: string;
  workDir: string;
  dnsLookupFn?: TxtLookupFn;
  dnsQuorumRequired?: number;
  fetchFn?: FetchLike;
  gateways?: readonly string[];
  stdout?: (line: string) => void;
  now?: () => number;
}

interface Policy {
  rootDomain: string;
  endpointFirewall: EndpointFirewallPolicy;
  epSha3: string;
  privatePorts: number[];
  validityDays: number;
  ipfsLockEnabled: boolean;
  kemSuite: KemSuite;
  mode: "wrap" | "standalone" | "dual";
  transport: "unix" | "tcp";
  transportValue: string | null;
  useTpm: boolean;
}

export interface SuccessorResult {
  cid: string;
  prevCid: string | null;
  epoch: number;
  expiresAt: string;
  domain: string;
  epSha3: string | null;
  childPubFp: string;
  staged: boolean;
  gate2Record: string;
  anchorBytes: Uint8Array;
}

export class PhaseEngine {
  phase = 0;
  policy: Policy | null = null;
  verifyToken: string | null = null;
  gate1Passed = false;
  parent: HybridParentRoot | null = null;
  childKeyring: ServerKeyring | null = null;
  anchor: SignedIpfsAnchor | null = null;
  anchorBytes: Uint8Array | null = null;
  cid: string | null = null;
  issuedAt: string | null = null;
  expiresAt: string | null = null;
  epoch = 1;
  prevCid: string | null = null;
  privatePortsSalt: Uint8Array | null = null;
  privatePortsHash: string | null = null;
  pinning: PinningOutcome | null = null;
  pinVerified = false;
  gate2Record: string | null = null;
  gate2Ipv6Record: string | null = null;
  gate2Passed = false;
  bundle: ParentalRootBundleResult | null = null;
  activated = false;
  keygenCount = 0;
  private opts: PhaseEngineOptions;

  constructor(opts: PhaseEngineOptions) {
    this.opts = opts;
  }

  get policyView(): Policy | null {
    return this.policy;
  }

  private now(): number {
    return this.opts.now ? this.opts.now() : Date.now();
  }

  status(): Record<string, unknown> {
    return {
      phase: this.phase,
      rootDomain: this.policy?.rootDomain ?? null,
      validityDays: this.policy?.validityDays ?? null,
      ipfsLockEnabled: this.policy?.ipfsLockEnabled ?? false,
      gate1Passed: this.gate1Passed,
      keysGenerated: Boolean(this.parent),
      cid: this.cid,
      issuedAt: this.issuedAt,
      expiresAt: this.expiresAt,
      epoch: this.epoch,
      prevCid: this.prevCid,
      pinVerified: this.pinVerified,
      gate2Record: this.gate2Record,
      gate2Passed: this.gate2Passed,
      bundleFilename: this.bundle?.filename ?? null,
      activated: this.activated,
      keygenCount: this.keygenCount,
    };
  }

  // ---------------- Phase 1 ----------------
  setPolicy(input: PhasePolicyInput, ipv6?: { bound_ipv6: string[]; bound_tcp6_ports: number[] } | null): Record<string, unknown> {
    if (this.phase >= 3) throw new PhaseError("Policy is locked after key generation; restart the wizard to change it", 409);
    const rootDomain = String(input.rootDomain ?? "").trim().toLowerCase().replace(/^\*\./, "");
    if (!rootDomain || !/^[a-z0-9.-]+$/.test(rootDomain)) throw new PhaseError("rootDomain is required");
    let validityDays: number;
    try {
      validityDays = resolveValidityDays(input.validity);
    } catch (err) {
      throw new PhaseError(err instanceof Error ? err.message : String(err), 422);
    }
    const ipfsLockEnabled = input.ipfsLockEnabled === true;
    if (ipfsLockEnabled && input.ipfsWarningAcknowledged !== true) {
      throw new PhaseError("Enabling the IPFS Cybersecurity Lock requires acknowledging the experimental protocol & key-custody warning checkbox", 422);
    }
    if (ipfsLockEnabled) printIpfsLockWarningToStdout(this.opts.stdout);
    const privatePorts = Array.from(new Set((input.privatePorts ?? []).map(Number).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535))).sort((a, b) => a - b);
    const boundPorts = (input.boundPorts ?? [80, 443]).map(Number);
    const endpointFirewall = normalizeEndpointFirewallPolicy({
      root_domain: rootDomain,
      allowed_hosts: input.allowedHosts?.length ? input.allowedHosts : [rootDomain],
      bound_ips: input.boundIps ?? [],
      bound_ports: boundPorts,
      scope: "SESSION_AUTH_ONLY",
      ...(ipv6 && ipv6.bound_ipv6.length ? { bound_ipv6: ipv6.bound_ipv6, bound_tcp6_ports: ipv6.bound_tcp6_ports } : {}),
    });
    this.policy = {
      rootDomain,
      endpointFirewall,
      epSha3: endpointFirewallHash(endpointFirewall),
      privatePorts,
      validityDays,
      ipfsLockEnabled,
      kemSuite: input.kemSuite === "ML-KEM-768" ? "ML-KEM-768" : "ML-KEM-1024",
      mode: input.mode === "standalone" || input.mode === "dual" ? input.mode : "wrap",
      transport: input.transport === "tcp" ? "tcp" : "unix",
      transportValue: input.transportValue ?? null,
      useTpm: Boolean(input.useTpm),
    };
    this.verifyToken = hex(randomBytes(16));
    this.gate1Passed = false;
    this.phase = 1;
    const gate1Host = "_elysiumx2-verify." + rootDomain;
    return {
      phase: 1,
      rootDomain,
      validityDays,
      maxValidityDays: 730,
      ipfsLockEnabled,
      endpointFirewall,
      epSha3: this.policy.epSha3,
      privatePortsCommitted: privatePorts.length,
      gate1Host,
      gate1Record: formatVerifyChallengeRecord(rootDomain, this.verifyToken),
      gate1Links: buildThirdPartyDnsLinks(gate1Host),
      ...(ipfsLockEnabled
        ? {
            warning: { title: IPFS_LOCK_WARNING_TITLE, body: IPFS_LOCK_WARNING_BODY, text: IPFS_LOCK_WARNING_TEXT, acknowledged: true },
            pinners: PINNER_FREE_TIER_INFO,
          }
        : {}),
    };
  }

  // ---------------- Phase 2 ----------------
  async checkGate1(): Promise<Record<string, unknown>> {
    if (!this.policy || !this.verifyToken) throw new PhaseError("Complete Phase 1 (policy) first", 409);
    const gate1 = await checkDnsTxtQuorum({
      recordHost: "_elysiumx2-verify." + this.policy.rootDomain,
      expectedSubstring: "token=" + this.verifyToken,
      quorumRequired: this.opts.dnsQuorumRequired,
      lookupFn: this.opts.dnsLookupFn,
    });
    if (gate1.passed) {
      this.gate1Passed = true;
      if (this.phase < 2) this.phase = 2;
    }
    return { phase: this.phase, gate1, gate1Passed: this.gate1Passed, keysGenerated: Boolean(this.parent) };
  }

  private requireGate1(action: string): void {
    if (!this.policy) throw new PhaseError("Complete Phase 1 (policy) first", 409);
    if (!this.gate1Passed) {
      throw new PhaseError("Gate 1 domain ownership proof (_elysiumx2-verify) must pass before " + action, 403);
    }
  }

  // ---------------- Phase 3 ----------------
  keygen(): Record<string, unknown> {
    this.requireGate1("generating the Tier-1 Parent Root key, Tier-2 child key, or IPFS anchor");
    const pol = this.policy!;
    if (this.parent) throw new PhaseError("Keys have already been generated for this session", 409);
    this.parent = generateHybridParentRoot();
    // F14: If Phase 0 bootstrapped a Taproot-merged leaf cert against an existing stateDir keyring,
    // reuse that keyring when the KEM suite matches so taproot-merge.json PQC hashes never drift.
    const taprootMetaPath = path.join(this.opts.stateDir, "taproot-merge.json");
    const existingKeyringPath = path.join(this.opts.stateDir, "server-keyring.json");
    if (fs.existsSync(taprootMetaPath) && fs.existsSync(existingKeyringPath)) {
      try {
        const { keyring: existing } = loadOrCreateServerKeyring(this.opts.stateDir, pol.kemSuite);
        this.childKeyring = existing;
      } catch (err) {
        throw new PhaseError(err instanceof Error ? err.message : String(err), 409);
      }
    } else {
      this.childKeyring = generateServerKeyring(pol.kemSuite);
    }
    this.keygenCount++;
    const nowMs = this.now();
    this.issuedAt = new Date(nowMs).toISOString();
    this.expiresAt = new Date(nowMs + pol.validityDays * DAY_MS).toISOString();
    this.epoch = 1;
    this.prevCid = null;
    const childPubFp = hex(sha3(this.childKeyring.mlDsaPublic));
    if (pol.privatePorts.length) {
      this.privatePortsSalt = generatePrivatePortsSalt();
      this.privatePortsHash = privatePortsSaltedHash(pol.privatePorts, this.privatePortsSalt);
    }
    if (pol.ipfsLockEnabled) {
      const payload: IpfsAnchorPayload = {
        alg_suite: ANCHOR_SIG_ALG,
        child_pub_fp: childPubFp,
        domain: pol.rootDomain,
        ep_sha3: pol.epSha3,
        ep_v6_sha3: pol.endpointFirewall.ep_v6_sha3 ?? null,
        epoch: this.epoch,
        expires_at: this.expiresAt,
        issued_at: this.issuedAt,
        parent_mldsa65_pub_b64: toBase64(this.parent.mldsaPublic),
        parent_pub_b64: toBase64(this.parent.ecdsaPublic),
        parent_pub_fp: parentPubFingerprint(this.parent.ecdsaPublic),
        prev_cid: null,
        private_ports_salted_hash: this.privatePortsHash,
        protocol_version: ANCHOR_PROTOCOL_VERSION,
        subdomains: pol.endpointFirewall.allowed_hosts.filter((h) => h !== pol.rootDomain),
      };
      this.anchor = signIpfsAnchor(payload, this.parent);
      this.anchorBytes = encodeAnchorBytes(this.anchor);
      const selfCheck = verifySignedIpfsAnchor(this.anchorBytes, { nowMs });
      if (!selfCheck.valid) throw new PhaseError("Anchor self-verification failed: " + selfCheck.reason, 500);
      this.cid = computeCidV1Raw(this.anchorBytes);
    }
    this.phase = 3;
    return {
      phase: 3,
      childPubFp,
      parentPubFp: parentPubFingerprint(this.parent.ecdsaPublic),
      issuedAt: this.issuedAt,
      expiresAt: this.expiresAt,
      validityDays: pol.validityDays,
      ipfsLockEnabled: pol.ipfsLockEnabled,
      cidExpected: this.cid,
      anchorBytes: this.anchorBytes?.length ?? 0,
      anchor: this.anchor,
      privatePortsSaltedHash: this.privatePortsHash,
      nextPhase: pol.ipfsLockEnabled ? 4 : 5,
    };
  }

  anchorDownload(): { bytes: Uint8Array; cid: string } {
    this.requireGate1("downloading the IPFS anchor");
    if (!this.anchorBytes || !this.cid) throw new PhaseError("No IPFS anchor assembled (IPFS Lock disabled or Phase 3 not run)", 404);
    return { bytes: this.anchorBytes, cid: this.cid };
  }

  // ---------------- Phase 4 ----------------
  async pin(input: { pinataJwt?: string; filebaseToken?: string; manualCid?: string }): Promise<Record<string, unknown>> {
    this.requireGate1("pinning to IPFS");
    if (!this.policy?.ipfsLockEnabled) throw new PhaseError("IPFS Cybersecurity Lock is not enabled", 409);
    if (this.phase < 3 || !this.anchorBytes) throw new PhaseError("Run Phase 3 (keygen & anchor assembly) first", 409);
    let outcome: PinningOutcome;
    if (input.manualCid) {
      outcome = await verifyManualPin({ anchorBytes: this.anchorBytes, pastedCid: input.manualCid, fetchFn: this.opts.fetchFn, gateways: this.opts.gateways });
    } else {
      if (!input.pinataJwt || !input.filebaseToken) {
        throw new PhaseError("Provide both Pinata and Filebase tokens, or use the manual upload fallback (manualCid)", 422);
      }
      outcome = await runPhase4Pinning({
        anchorBytes: this.anchorBytes,
        pinataJwt: input.pinataJwt,
        filebaseToken: input.filebaseToken,
        fetchFn: this.opts.fetchFn,
        gateways: this.opts.gateways,
        pollDelayMs: 1500,
      });
    }
    this.pinning = outcome;
    this.pinVerified = outcome.verified && outcome.cidExpected === this.cid;
    if (this.pinVerified) {
      this.phase = 4;
      // Persist the active IPFS Cybersecurity Lock state now (public material only) so Modify Mode
      // successor chaining (applySuccessorAnchor) works without a separate persistRuntimeState() call.
      this.persistRuntimeState();
    }
    return { phase: this.phase, ...outcome, pinVerified: this.pinVerified, cid: this.cid };
  }

  // ---------------- Phase 5 ----------------
  prepareGate2(): Record<string, unknown> {
    this.requireGate1("publishing the Gate 2 DNS anchor");
    const pol = this.policy!;
    if (this.phase < 3 || !this.childKeyring) throw new PhaseError("Run Phase 3 (keygen) first", 409);
    if (pol.ipfsLockEnabled && !this.pinVerified) {
      throw new PhaseError("Phase 4 IPFS pinning & gateway read-back must be verified before Gate 2 publication", 409);
    }
    const childPubFp = hex(sha3(this.childKeyring.mlDsaPublic));
    const binding = pol.ipfsLockEnabled && this.cid ? { cid: this.cid, expiresAt: this.expiresAt!, epoch: this.epoch } : null;
    this.gate2Record = appendIpfsBindingToDnsRecord(formatDnsAnchorRecord(pol.rootDomain, childPubFp, pol.epSha3), binding);
    const fw = pol.endpointFirewall;
    this.gate2Ipv6Record =
      fw.ep_v6_sha3 && fw.bound_ipv6?.length
        ? appendIpfsBindingToDnsRecord(formatIpv6DnsAnchorRecord(pol.rootDomain, fw.ep_v6_sha3, fw.bound_tcp6_ports ?? [], childPubFp), binding)
        : null;
    this.gate2Passed = false;
    if (this.phase < 5) this.phase = 5;
    const gate2Host = "_elysiumx2-pqc." + pol.rootDomain;
    return {
      phase: 5,
      gate2Host,
      gate2Record: this.gate2Record,
      gate2Links: buildThirdPartyDnsLinks(gate2Host),
      gate2Ipv6Host: this.gate2Ipv6Record ? "_elysiumx2-pqc-v6." + pol.rootDomain : null,
      gate2Ipv6Record: this.gate2Ipv6Record,
      gate2Ipv6Links: this.gate2Ipv6Record ? buildThirdPartyDnsLinks("_elysiumx2-pqc-v6." + pol.rootDomain) : null,
      dnsWindowSeconds: 7200,
    };
  }

  async checkGate2(): Promise<Record<string, unknown>> {
    if (!this.gate2Record || !this.policy || !this.childKeyring) throw new PhaseError("Prepare Gate 2 first", 409);
    const childPubFp = hex(sha3(this.childKeyring.mlDsaPublic));
    const gate2 = await checkDnsTxtQuorum({
      recordHost: "_elysiumx2-pqc." + this.policy.rootDomain,
      expectedSubstring: "child_dsa_sha3=" + childPubFp,
      quorumRequired: this.opts.dnsQuorumRequired,
      lookupFn: this.opts.dnsLookupFn,
    });
    const quorum = gate2.quorumRequired;
    const count = (needle: string) => gate2.resolvers.filter((r) => r.records.some((rec) => rec.includes(needle))).length;
    const epOk = count("ep_sha3=" + this.policy.epSha3) >= quorum;
    let ipfsOk = true;
    if (this.policy.ipfsLockEnabled && this.cid) {
      ipfsOk =
        count("ipfs_cid=" + this.cid) >= quorum &&
        count("ipfs_exp=" + this.expiresAt) >= quorum &&
        count("ipfs_epoch=" + this.epoch) >= quorum;
    }
    let v6Ok = true;
    let v6 = null;
    if (this.gate2Ipv6Record) {
      v6 = await checkDnsTxtQuorum({
        recordHost: "_elysiumx2-pqc-v6." + this.policy.rootDomain,
        expectedSubstring: "ipv6_sha3=" + this.policy.endpointFirewall.ep_v6_sha3,
        quorumRequired: this.opts.dnsQuorumRequired,
        lookupFn: this.opts.dnsLookupFn,
      });
      v6Ok = v6.passed && (!this.policy.ipfsLockEnabled || !this.cid || v6.resolvers.filter((r) => r.records.some((rec) => rec.includes("ipfs_cid=" + this.cid))).length >= v6.quorumRequired);
    }
    this.gate2Passed = this.gate1Passed && gate2.passed && epOk && ipfsOk && v6Ok;
    return { phase: this.phase, gate2, endpointFirewallMatched: epOk, ipfsBindingMatched: ipfsOk, ipv6: v6, gate2Passed: this.gate2Passed };
  }

  // ---------------- Phase 6 ----------------
  exportParent(exportOpts?: { inMemory?: boolean }): ParentalRootBundleResult {
    if (!this.gate2Passed) throw new PhaseError("Gate 2 DNS anchor must be verified before exporting parental_root_private_key.py", 403);
    if (!this.parent || !this.policy) throw new PhaseError("Keys not generated", 409);
    if (this.bundle && (exportOpts?.inMemory ? Boolean(this.bundle.contentBuffer?.length) : Boolean(this.bundle.filePath && fs.existsSync(this.bundle.filePath)))) {
      return this.bundle;
    }
    this.bundle = generateParentalRootBundle({
      rootDomain: this.policy.rootDomain,
      endpointFirewall: this.policy.endpointFirewall,
      outputDir: this.opts.workDir,
      hybridParent: this.parent,
      inMemory: exportOpts?.inMemory,
      custody: {
        ipfsLockEnabled: this.policy.ipfsLockEnabled,
        currentCid: this.cid,
        epoch: this.epoch,
        issuedAt: this.issuedAt!,
        expiresAt: this.expiresAt!,
        validityDays: this.policy.validityDays,
        privatePortsSaltHex: this.privatePortsSalt ? hex(this.privatePortsSalt) : null,
      },
    });
    if (this.bundle.filename !== PARENTAL_ROOT_FILENAME) throw new PhaseError("Parent bundle filename mismatch", 500);
    this.phase = 6;
    return this.bundle;
  }

  // ---------------- Phase 7 ----------------
  markActivated(): void {
    this.activated = true;
    this.phase = 7;
    // Phase 7 completion persists public runtime state (hybrid parent public keys + IPFS lock state).
    if (this.policy && this.parent) this.persistRuntimeState();
  }

  /** Persist public runtime state: anchor mirror + public hybrid parent keys / lock metadata (never parent secrets). */
  persistRuntimeState(): void {
    const pol = this.policy!;
    fs.mkdirSync(this.opts.stateDir, { recursive: true, mode: 0o700 });
    if (this.parent) {
      // Public hybrid Tier-1 Parent Root keys (never secrets) so /.well-known/elysiumx2-pqc can advertise them.
      fs.writeFileSync(
        path.join(this.opts.stateDir, "hybrid-parent-pub.json"),
        JSON.stringify(
          {
            alg_suite: ANCHOR_SIG_ALG,
            domain: pol.rootDomain,
            parent_pub_b64: toBase64(this.parent.ecdsaPublic),
            parent_mldsa65_pub_b64: toBase64(this.parent.mldsaPublic),
          },
          null,
          2,
        ) + "\n",
        { mode: 0o644 },
      );
    }
    if (pol.ipfsLockEnabled && this.anchorBytes && this.parent) {
      fs.writeFileSync(path.join(this.opts.stateDir, ANCHOR_STATE_FILENAME), Buffer.from(this.anchorBytes), { mode: 0o644 });
      fs.writeFileSync(
        path.join(this.opts.stateDir, PARENT_HYBRID_STATE_FILENAME),
        JSON.stringify(
          {
            alg_suite: ANCHOR_SIG_ALG,
            protocol_version: ANCHOR_PROTOCOL_VERSION,
            domain: pol.rootDomain,
            cid: this.cid,
            epoch: this.epoch,
            issued_at: this.issuedAt,
            expires_at: this.expiresAt,
            validity_days: pol.validityDays,
            parent_pub_b64: toBase64(this.parent.ecdsaPublic),
            parent_mldsa65_pub_b64: toBase64(this.parent.mldsaPublic),
            private_ports: pol.privatePorts,
            private_ports_salt_hex: this.privatePortsSalt ? hex(this.privatePortsSalt) : null,
          },
          null,
          2,
        ) + "\n",
        { mode: 0o600 },
      );
    }
  }

  zeroizeSecrets(): void {
    zeroizeHybridParentRoot(this.parent);
    this.parent = null;
    if (this.childKeyring) {
      this.childKeyring.mlKemSecret.fill(0);
      this.childKeyring.mlDsaSecret.fill(0);
      this.childKeyring.slhDsaSecret.fill(0);
      this.childKeyring.zkSecretScalar.fill(0);
    }
    this.privatePortsSalt?.fill(0);
    zeroizeParentBundle(this.bundle);
    this.bundle = null;
  }
}

// ---------------------------------------------------------------------------
// Modify Mode successor chaining (prev_cid)
// ---------------------------------------------------------------------------

export interface StoredLockState {
  alg_suite: string;
  domain: string;
  cid: string | null;
  epoch: number;
  issued_at: string;
  expires_at: string;
  validity_days: number;
  parent_pub_b64: string;
  parent_mldsa65_pub_b64: string;
}

export function readStoredLockState(stateDir: string): StoredLockState | null {
  const f = path.join(stateDir, PARENT_HYBRID_STATE_FILENAME);
  if (!fs.existsSync(f)) return null;
  return JSON.parse(fs.readFileSync(f, "utf8")) as StoredLockState;
}

/**
 * Verify an offline-signed successor anchor and, if valid, atomically advance the stored anchor. Rules:
 *  - canonical bytes, both hybrid signatures valid, same domain
 *  - same Tier-1 Parent Root keys as the current anchor (rogue re-install with a new root is rejected)
 *  - prev_cid equals the current CID and epoch = current epoch + 1
 *  - validity span <= 730 days
 */
/**
 * T6 + T9: Verify that ALL shared fields between a SignedIpfsAnchor payload and a ChildDelegation match:
 * domain, child_pub_fp, ep_sha3, ep_v6_sha3, and normalized subdomains.
 */
export function verifyAnchorMatchesDelegation(
  payload: IpfsAnchorPayload,
  delegation: ChildDelegation,
): void {
  const delDomain = delegation.domain.trim().toLowerCase().replace(/\.$/, "");
  if (payload.domain.toLowerCase() !== delDomain) {
    throw new PhaseError(`Successor anchor domain (${payload.domain}) does not match staged delegation domain (${delDomain})`, 422);
  }
  if (
    delegation.pk_child_dsa_sha3_256 &&
    payload.child_pub_fp.toLowerCase() !== delegation.pk_child_dsa_sha3_256.toLowerCase()
  ) {
    throw new PhaseError("Successor anchor child_pub_fp does not match staged delegation pk_child_dsa_sha3_256", 422);
  }
  if (delegation.ep_sha3 && payload.ep_sha3.toLowerCase() !== delegation.ep_sha3.toLowerCase()) {
    throw new PhaseError("Successor anchor ep_sha3 does not match staged delegation ep_sha3", 422);
  }
  const delV6 = delegation.endpoint_firewall?.ep_v6_sha3
    ? delegation.endpoint_firewall.ep_v6_sha3.toLowerCase()
    : null;
  const ancV6 = payload.ep_v6_sha3 ? payload.ep_v6_sha3.toLowerCase() : null;
  if (ancV6 !== delV6) {
    throw new PhaseError(`Successor anchor ep_v6_sha3 (${ancV6 ?? "null"}) does not match staged delegation ep_v6_sha3 (${delV6 ?? "null"})`, 422);
  }
  const delSubs = Array.from(
    new Set(
      (delegation.endpoint_firewall?.allowed_hosts ?? [])
        .map((h) => h.trim().toLowerCase().replace(/\.$/, ""))
        .filter((h) => h && h !== delDomain),
    ),
  ).sort();
  const ancSubs = Array.from(
    new Set((payload.subdomains ?? []).map((s) => s.trim().toLowerCase().replace(/\.$/, "")).filter(Boolean)),
  ).sort();
  if (JSON.stringify(ancSubs) !== JSON.stringify(delSubs)) {
    throw new PhaseError(
      `Successor anchor subdomains [${ancSubs.join(", ")}] do not match staged delegation subdomains [${delSubs.join(", ")}]`,
      422,
    );
  }
}

export function applySuccessorAnchor(
  stateDir: string,
  successorBytes: Uint8Array,
  nowMs = Date.now(),
  opts?: {
    stageOnly?: boolean;
    expectedEpSha3?: string | null;
    expectedChildPubFp?: string | null;
    expectedDelegation?: ChildDelegation | null;
  },
): SuccessorResult {
  const state = readStoredLockState(stateDir);
  const currentFile = path.join(stateDir, ANCHOR_STATE_FILENAME);
  if (!state || !state.cid || !fs.existsSync(currentFile)) throw new PhaseError("No active IPFS Cybersecurity Lock anchor on this server", 409);
  const currentBytes = new Uint8Array(fs.readFileSync(currentFile));
  const currentCid = computeCidV1Raw(currentBytes);
  if (currentCid !== state.cid) throw new PhaseError("Stored anchor does not match stored CID (state tampered)", 409);
  const current = JSON.parse(Buffer.from(currentBytes).toString("utf8")) as SignedIpfsAnchor;
  const v = verifySignedIpfsAnchor(successorBytes, { nowMs });
  if (!v.valid) throw new PhaseError("Successor anchor rejected: " + v.reason, 422);
  const succ = JSON.parse(Buffer.from(successorBytes).toString("utf8")) as SignedIpfsAnchor;
  const p = succ.payload;
  if (p.domain !== current.payload.domain) throw new PhaseError("Successor anchor domain mismatch", 422);
  if (p.parent_pub_b64 !== current.payload.parent_pub_b64 || p.parent_mldsa65_pub_b64 !== current.payload.parent_mldsa65_pub_b64) {
    throw new PhaseError("Successor anchor is signed by a different Tier-1 Parent Root (possible unauthorized re-install)", 403);
  }
  if (opts?.expectedDelegation) {
    verifyAnchorMatchesDelegation(p, opts.expectedDelegation);
  } else {
    if (opts?.expectedEpSha3 && p.ep_sha3 && p.ep_sha3.toLowerCase() !== opts.expectedEpSha3.toLowerCase()) {
      throw new PhaseError("Successor anchor ep_sha3 does not match staged delegation ep_sha3", 422);
    }
    if (opts?.expectedChildPubFp && p.child_pub_fp && p.child_pub_fp.toLowerCase() !== opts.expectedChildPubFp.toLowerCase()) {
      throw new PhaseError("Successor anchor child_pub_fp does not match staged delegation pk_child_dsa_sha3_256", 422);
    }
  }
  const currentExpired = nowMs > Date.parse(current.payload.expires_at);
  if (!currentExpired) {
    if (p.prev_cid !== currentCid) throw new PhaseError("Successor anchor prev_cid does not point to the current anchor CID", 422);
    if (p.epoch !== current.payload.epoch + 1) throw new PhaseError("Successor anchor epoch must be current epoch + 1", 422);
  } else if (p.prev_cid !== null && p.prev_cid !== currentCid) {
    throw new PhaseError("Post-expiry successor prev_cid must be null (fresh genesis) or the expired CID", 422);
  }
  if (Date.parse(p.issued_at) < Date.parse(current.payload.issued_at)) throw new PhaseError("Successor issued_at precedes current anchor", 422);
  const cid = computeCidV1Raw(successorBytes);
  const next: StoredLockState = { ...state, cid, epoch: p.epoch, issued_at: p.issued_at, expires_at: p.expires_at };
  if (opts?.stageOnly) {
    fs.writeFileSync(path.join(stateDir, "staged-ipfs-anchor.json"), Buffer.from(successorBytes), { mode: 0o644 });
    fs.writeFileSync(path.join(stateDir, "staged-ipfs-anchor-meta.json"), JSON.stringify(next, null, 2) + "\n", { mode: 0o600 });
  } else {
    fs.writeFileSync(currentFile, Buffer.from(successorBytes), { mode: 0o644 });
    fs.writeFileSync(path.join(stateDir, PARENT_HYBRID_STATE_FILENAME), JSON.stringify(next, null, 2) + "\n", { mode: 0o600 });
  }
  return {
    cid,
    prevCid: p.prev_cid,
    epoch: p.epoch,
    expiresAt: p.expires_at,
    domain: p.domain,
    epSha3: p.ep_sha3 ?? null,
    childPubFp: p.child_pub_fp,
    staged: Boolean(opts?.stageOnly),
    gate2Record: "",
    anchorBytes: successorBytes,
  };
}

export const PROMOTION_JOURNAL_FILENAME = "promotion-journal.json";

export interface PromotionJournal {
  version: 1;
  createdAt: string;
  steps: Array<{ src: string; dst: string }>;
  cleanup?: string[];
}

export type PromotionRecoveryStatus = "none" | "recovered" | "rejected" | "failed";

export interface PromotionRecoveryResult {
  status: PromotionRecoveryStatus;
  recovered: boolean;
  reason?: string;
}

/** Exact runtime filenames a promotion journal may reference (plus `.promoting-*` temp files). */
export const PROMOTION_JOURNAL_ALLOWED_FILES = [
  "wrapper.json",
  "child-delegation.json",
  "ipfs-anchor.json",
  "ipfs-lock-state.json",
  "hybrid-parent-pub.json",
  "staged-child-delegation.json",
  "staged-ipfs-anchor.json",
  "staged-ipfs-anchor-meta.json",
  PROMOTION_JOURNAL_FILENAME,
] as const;

export class PromotionJournalError extends Error {}

function isAllowedJournalFilename(name: string): boolean {
  if ((PROMOTION_JOURNAL_ALLOWED_FILES as readonly string[]).includes(name)) return true;
  return /^\.promoting-[A-Za-z0-9._-]+$/.test(name) && !name.includes("..");
}

/**
 * Confine a journal path to a direct child of stateDir: no `..`, no symlinks, no subdirectories,
 * and basename must be on the explicit runtime allowlist. Returns the safe absolute path.
 */
export function confinePromotionJournalPath(stateDir: string, raw: unknown, label: string): string {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new PromotionJournalError(label + " must be a non-empty string");
  }
  if (raw.includes("\0")) throw new PromotionJournalError(label + " contains a NUL byte");
  const segments = raw.split(/[\\/]+/);
  if (segments.includes("..")) throw new PromotionJournalError(label + " contains '..': " + raw);
  const stateReal = fs.realpathSync(path.resolve(stateDir));
  const abs = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(stateReal, raw);
  const base = path.basename(abs);
  if (!isAllowedJournalFilename(base)) {
    throw new PromotionJournalError(label + " filename is not an allowed promotion runtime file: " + base);
  }
  // Parent directory must be stateDir itself (compare canonical paths).
  const parent = path.dirname(abs);
  let parentReal: string;
  try {
    parentReal = fs.realpathSync(parent);
  } catch {
    throw new PromotionJournalError(label + " parent directory does not exist: " + parent);
  }
  if (parentReal !== stateReal) {
    throw new PromotionJournalError(label + " is outside stateDir: " + raw);
  }
  // Refuse a symlinked parent directory (e.g. a symlinked stateDir path component is fine only if canonical).
  const parentLiteral = path.isAbsolute(raw) ? path.resolve(parent) : path.resolve(path.resolve(stateDir), path.dirname(raw));
  try {
    if (fs.lstatSync(parentLiteral).isSymbolicLink() && path.resolve(stateDir) !== stateReal && parentLiteral !== path.resolve(stateDir)) {
      throw new PromotionJournalError(label + " parent is a symlink (refused): " + raw);
    }
  } catch (err) {
    if (err instanceof PromotionJournalError) throw err;
  }
  const safe = path.join(stateReal, base);
  let st: fs.Stats | null = null;
  try {
    st = fs.lstatSync(safe);
  } catch {
    st = null;
  }
  if (st?.isSymbolicLink()) throw new PromotionJournalError(label + " is a symlink (refused): " + raw);
  if (st && !st.isFile()) throw new PromotionJournalError(label + " is not a regular file: " + raw);
  // Also refuse if the literal path (pre-realpath parent) is itself a symlink.
  if (path.resolve(parent) !== parentReal && fs.lstatSync(path.resolve(parent)).isSymbolicLink()) {
    throw new PromotionJournalError(label + " parent is a symlink (refused): " + raw);
  }
  return safe;
}

function validatePromotionJournal(
  stateDir: string,
  journal: PromotionJournal,
): { steps: Array<{ src: string; dst: string }>; cleanup: string[] } {
  if (!journal || typeof journal !== "object" || !Array.isArray(journal.steps)) {
    throw new PromotionJournalError("promotion journal is malformed (missing steps array)");
  }
  const steps = journal.steps.map((step, i) => {
    if (!step || typeof step !== "object") throw new PromotionJournalError("journal step " + i + " is malformed");
    return {
      src: confinePromotionJournalPath(stateDir, step.src, "steps[" + i + "].src"),
      dst: confinePromotionJournalPath(stateDir, step.dst, "steps[" + i + "].dst"),
    };
  });
  const cleanupRaw = journal.cleanup ?? [];
  if (!Array.isArray(cleanupRaw)) throw new PromotionJournalError("journal cleanup must be an array");
  const cleanup = cleanupRaw.map((f, i) => confinePromotionJournalPath(stateDir, f, "cleanup[" + i + "]"));
  return { steps, cleanup };
}

/**
 * T9: Crash-recovery on startup. If a previous promotion was interrupted mid-rename while
 * promotion-journal.json existed, finish every remaining (src -> dst) rename idempotently.
 *
 * SECURITY: promotion-journal.json lives in the service-user-owned stateDir, so every src/dst/cleanup
 * path is treated as untrusted: it must resolve to a direct, non-symlink child of stateDir whose
 * basename is on the explicit runtime allowlist. Invalid journals are NOT executed; they are moved
 * aside to promotion-journal.rejected.json (root-only) and reported so callers can refuse to serve a
 * half-promoted state.
 */
export function recoverInterruptedPromotionDetailed(
  stateDir: string,
  options: { log?: (msg: string) => void } = {},
): PromotionRecoveryResult {
  const log = options.log ?? ((m: string) => console.error(m));
  const journalPath = path.join(stateDir, PROMOTION_JOURNAL_FILENAME);
  let journalSt: fs.Stats;
  try {
    journalSt = fs.lstatSync(journalPath);
  } catch {
    return { status: "none", recovered: false };
  }
  const reject = (reason: string): PromotionRecoveryResult => {
    log("[ElysiumX2 promotion journal] REFUSED recovery in " + stateDir + ": " + reason);
    try {
      if (!journalSt.isSymbolicLink()) {
        fs.renameSync(journalPath, path.join(stateDir, "promotion-journal.rejected.json"));
        fs.chmodSync(path.join(stateDir, "promotion-journal.rejected.json"), 0o600);
      } else {
        fs.unlinkSync(journalPath);
      }
    } catch (err) {
      log("[ElysiumX2 promotion journal] could not quarantine journal: " + (err instanceof Error ? err.message : String(err)));
    }
    return { status: "rejected", recovered: false, reason };
  };
  if (journalSt.isSymbolicLink() || !journalSt.isFile()) return reject("promotion-journal.json is a symlink or not a regular file");
  let validated: { steps: Array<{ src: string; dst: string }>; cleanup: string[] };
  try {
    const journal = JSON.parse(fs.readFileSync(journalPath, "utf8")) as PromotionJournal;
    validated = validatePromotionJournal(stateDir, journal);
  } catch (err) {
    return reject(err instanceof Error ? err.message : String(err));
  }
  try {
    for (const step of validated.steps) {
      if (fs.existsSync(step.src)) {
        fs.renameSync(step.src, step.dst);
      }
    }
    for (const f of validated.cleanup) {
      if (fs.existsSync(f)) {
        try {
          fs.unlinkSync(f);
        } catch (err) {
          log("[ElysiumX2 promotion journal] cleanup unlink failed for " + f + ": " + (err instanceof Error ? err.message : String(err)));
        }
      }
    }
    fs.unlinkSync(journalPath);
    return { status: "recovered", recovered: true };
  } catch (err) {
    const reason = "promotion recovery I/O failure: " + (err instanceof Error ? err.message : String(err));
    log("[ElysiumX2 promotion journal] " + reason + " (journal kept for retry)");
    return { status: "failed", recovered: false, reason };
  }
}

/** Back-compat boolean wrapper: true only when an interrupted promotion was recovered. */
export function recoverInterruptedPromotion(stateDir: string): boolean {
  return recoverInterruptedPromotionDetailed(stateDir).recovered;
}

/** List `.promoting-*` staged promotion files left in stateDir (evidence of an unfinished promotion). */
export function listLeftoverPromotingFiles(stateDir: string): string[] {
  let names: string[] = [];
  try {
    names = fs.readdirSync(stateDir);
  } catch {
    return [];
  }
  return names.filter((n) => n.startsWith(".promoting-")).sort();
}

/**
 * Startup guard for `serve` / wizard: recover an interrupted promotion, and throw if the state is
 * half-promoted or the journal was rejected, so the wrapper never serves a half-promoted state.
 */
export function recoverPromotionOrRefuse(stateDir: string, context: string): PromotionRecoveryResult {
  const res = recoverInterruptedPromotionDetailed(stateDir);
  if (res.status === "rejected" || res.status === "failed" || fs.existsSync(path.join(stateDir, PROMOTION_JOURNAL_FILENAME))) {
    throw new Error(
      "FAIL_CLOSED: " + context + " refused to start with an incomplete/rejected staged promotion in " + stateDir +
        (res.reason ? ": " + res.reason : "") +
        ". Inspect promotion-journal.rejected.json / promotion-journal.json as root, restore a consistent state, then restart.",
    );
  }
  // Deletion-tamper guard: promotion-journal.json lives in the service-user-writable stateDir, so the
  // service user could delete it to hide a half-promoted state. The staged `.promoting-*` files are the
  // evidence of an in-progress promotion: if any remain while NO valid journal exists, refuse to serve.
  if (res.status === "none") {
    const leftovers = listLeftoverPromotingFiles(stateDir);
    if (leftovers.length > 0) {
      throw new Error(
        "FAIL_CLOSED: " + context + " refused to start: leftover staged promotion files (" + leftovers.join(", ") +
          ") exist in " + stateDir + " but promotion-journal.json is missing (it may have been deleted to hide a half-promoted state). " +
          "Inspect the live runtime files and the .promoting-* files as root, restore a consistent state, remove the leftovers, then restart.",
      );
    }
  }
  const rejectedPath = path.join(stateDir, "promotion-journal.rejected.json");
  if (res.status === "none" && fs.existsSync(rejectedPath)) {
    throw new Error(
      "FAIL_CLOSED: " + context + " refused to start: a rejected promotion journal is present at " + rejectedPath +
        ". Inspect it as root, restore a consistent state, remove it, then restart.",
    );
  }
  return res;
}

/**
 * T9: Re-verify the staged delegation + staged IPFS anchor pair immediately before promotion,
 * prepare all temp files, write a crash-recovery promotion journal, and execute the rename sequence.
 */
export function promoteStagedCutoverWithJournal(options: {
  stateDir: string;
  liveDelegationPath: string;
  wrapperConfig?: Record<string, unknown> | null;
  nowMs?: number;
}): { delegation: ChildDelegation; promotedAnchor: StoredLockState | null } {
  const { stateDir, liveDelegationPath } = options;
  const nowMs = options.nowMs ?? Date.now();
  const stagedDelPath = path.join(stateDir, "staged-child-delegation.json");
  if (!fs.existsSync(stagedDelPath)) {
    throw new PhaseError("No staged-child-delegation.json found to promote", 409);
  }
  const stagedDel = JSON.parse(fs.readFileSync(stagedDelPath, "utf8")) as ChildDelegation;

  const stagedAnchorPath = path.join(stateDir, "staged-ipfs-anchor.json");
  const stagedMetaPath = path.join(stateDir, "staged-ipfs-anchor-meta.json");
  const ipfsLockActive = fs.existsSync(path.join(stateDir, PARENT_HYBRID_STATE_FILENAME));
  let promotedAnchor: StoredLockState | null = null;

  if (ipfsLockActive) {
    if (!fs.existsSync(stagedAnchorPath) || !fs.existsSync(stagedMetaPath)) {
      throw new PhaseError(
        "Gate A incomplete: IPFS Cybersecurity Lock is active, so a verified successor anchor must be staged before promoting.",
        409,
      );
    }
    const anchorBytes = new Uint8Array(fs.readFileSync(stagedAnchorPath));
    const v = verifySignedIpfsAnchor(anchorBytes, { nowMs });
    if (!v.valid) {
      throw new PhaseError("Staged IPFS anchor failed pre-promotion re-verification: " + v.reason, 422);
    }
    const anchorObj = JSON.parse(Buffer.from(anchorBytes).toString("utf8")) as SignedIpfsAnchor;
    verifyAnchorMatchesDelegation(anchorObj.payload, stagedDel);
    promotedAnchor = JSON.parse(fs.readFileSync(stagedMetaPath, "utf8")) as StoredLockState;
    const actualCid = computeCidV1Raw(anchorBytes);
    if (promotedAnchor.cid !== actualCid) {
      throw new PhaseError("Staged IPFS anchor metadata CID mismatch at promotion time", 422);
    }
  }

  const steps: Array<{ src: string; dst: string }> = [];
  const cleanup: string[] = [];

  const tmpDel = path.join(stateDir, ".promoting-child-delegation.json");
  fs.writeFileSync(tmpDel, JSON.stringify(stagedDel, null, 2) + "\n", { mode: 0o644 });
  steps.push({ src: tmpDel, dst: liveDelegationPath });
  cleanup.push(stagedDelPath);

  if (options.wrapperConfig && stagedDel.endpoint_firewall) {
    const nextCfg = { ...options.wrapperConfig, endpointFirewall: stagedDel.endpoint_firewall };
    const tmpCfg = path.join(stateDir, ".promoting-wrapper.json");
    fs.writeFileSync(tmpCfg, JSON.stringify(nextCfg, null, 2) + "\n", { mode: 0o600 });
    steps.push({ src: tmpCfg, dst: path.join(stateDir, "wrapper.json") });
  }

  if (ipfsLockActive && promotedAnchor) {
    const tmpAnc = path.join(stateDir, ".promoting-ipfs-anchor.json");
    fs.copyFileSync(stagedAnchorPath, tmpAnc);
    fs.chmodSync(tmpAnc, 0o644);
    steps.push({ src: tmpAnc, dst: path.join(stateDir, ANCHOR_STATE_FILENAME) });

    const tmpMeta = path.join(stateDir, ".promoting-ipfs-lock-state.json");
    fs.writeFileSync(tmpMeta, JSON.stringify(promotedAnchor, null, 2) + "\n", { mode: 0o600 });
    steps.push({ src: tmpMeta, dst: path.join(stateDir, PARENT_HYBRID_STATE_FILENAME) });

    cleanup.push(stagedAnchorPath, stagedMetaPath);
  }

  const journalPath = path.join(stateDir, PROMOTION_JOURNAL_FILENAME);
  const journal: PromotionJournal = {
    version: 1,
    createdAt: new Date(nowMs).toISOString(),
    steps,
    cleanup,
  };
  fs.writeFileSync(journalPath, JSON.stringify(journal, null, 2) + "\n", { mode: 0o600 });

  recoverInterruptedPromotion(stateDir);

  return { delegation: stagedDel, promotedAnchor };
}
