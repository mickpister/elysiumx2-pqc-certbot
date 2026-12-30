/**
 * ElysiumX² DNIS High-Level ZK-TLS Certificate Issuance, Renewal & Verification.
 *
 * Implements CONTRACT-v2 §0, §1.2, §1.3, §2.1, §3, and §4.3:
 * - 100% independent of external CAs, Let's Encrypt, and ICANN domains.
 * - Normalizes any address variant to canonical "<label>.<14-char-base58>" (never ".elysium" in transcripts).
 * - Binds each certificate to the node's 512-bit SHA512² IC fingerprint, dual-matched 8x32-bit PCH,
 *   Ed25519 + real FIPS 204 ML-DSA-65 hybrid identity keypair, ECDSA P-384 leaf keypair,
 *   settled Merkle/Fiat-Shamir ZK Acceptance Proof, and signed ContainerRoleRecord
 *   (web-server | private-desktop | irc-forum, public | private).
 * - Strictly per-target fail-closed: any failure affects only the failing target node.
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  createSign,
  createVerify,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { normalizeDnisAddress, parseDnisAddress, type ParsedDnisAddress } from "./dnis-address.js";

// ---------------------------------------------------------------------------
// Normative Framing & Hash Primitives (CONTRACT-v2 §0)
// ---------------------------------------------------------------------------

export const PCH_SEED = "ElysiumX2/DNIS/PCHMessageStart/v1";
export const PCH_GENESIS_STATEMENT =
  "The Times 23/Dec/2026 UK's tech and law sectors boom on AI — while cutting 34,000 jobs";

export const ML_DSA_65_SIGNATURE_BYTES = 3309;
export const ML_DSA_65_PUBLIC_KEY_SPKI_BYTES = 1974;

export type DnisNamespace = "dnis-web" | "elysium-irc";

const NAMESPACE_CODES: Record<DnisNamespace, number> = {
  "dnis-web": 0x01,
  "elysium-irc": 0x04,
};

export interface DnisSwarmConfig {
  mode: "public" | "private";
  networkName: string;
  admissionKey?: string;
}

export const PUBLIC_DNIS_SWARM: DnisSwarmConfig = {
  mode: "public",
  networkName: "elysiumx2-dnis-mainnet",
  admissionKey: "",
};

export function sha3_256(data: Buffer | Uint8Array | string): Buffer {
  return createHash("sha3-256").update(data).digest();
}

export function sha512(data: Buffer | Uint8Array | string): Buffer {
  return createHash("sha512").update(data).digest();
}

export function sha512Squared(data: Buffer | Uint8Array | string): Buffer {
  return sha512(sha512(data));
}

export function lp16(input: Buffer | Uint8Array | string): Buffer {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : Buffer.from(input);
  if (buf.length > 0xffff) {
    throw new RangeError(`lp16 input exceeds 65535 bytes: ${buf.length}`);
  }
  const len = Buffer.alloc(2);
  len.writeUInt16BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

export function domainHash(tag: string, ...parts: Array<Buffer | Uint8Array | string>): Buffer {
  return sha3_256(Buffer.concat([lp16(tag), ...parts.map((p) => lp16(p))]));
}

export function constantTimeEqual(a: Buffer | Uint8Array, b: Buffer | Uint8Array): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    timingSafeEqual(sha3_256(bufA), sha3_256(bufB));
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function isHexString(s: unknown, expectedBytes?: number): s is string {
  if (typeof s !== "string" || s.length === 0 || s.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(s)) {
    return false;
  }
  if (expectedBytes !== undefined && s.length !== expectedBytes * 2) {
    return false;
  }
  return true;
}

function normalizePemLf(pem: string): string {
  return pem.replace(/\r\n/g, "\n");
}

// ---------------------------------------------------------------------------
// Hybrid Ed25519 + FIPS 204 ML-DSA-65 Signing & Verification (CONTRACT-v2 §0)
// ---------------------------------------------------------------------------

export interface DnisHybridKeyPair {
  suiteId: "0x0001-ed25519-mldsa65" | "0x0002-mldsa65-slhdsa";
  classicalPublicKeyPem: string;
  classicalPrivateKeyPem: string;
  pqcPublicKeyHex: string;
  pqcSecretSeedHex: string;
}

export interface DnisHybridSignatureEnvelope {
  suiteId: DnisHybridKeyPair["suiteId"];
  classicalSigBase64: string;
  pqcSignatureHex: string;
  pqcPublicKeyHex: string;
}

export function mlDsa65PublicKeyFromHex(hex: string): KeyObject | null {
  if (!isHexString(hex, ML_DSA_65_PUBLIC_KEY_SPKI_BYTES)) return null;
  try {
    const k = createPublicKey({ key: Buffer.from(hex, "hex"), format: "der", type: "spki" });
    return (k.asymmetricKeyType as string | undefined) === "ml-dsa-65" ? k : null;
  } catch {
    return null;
  }
}

export function mlDsa65PrivateKeyFromHex(hex: string): KeyObject | null {
  if (!isHexString(hex)) return null;
  try {
    const k = createPrivateKey({ key: Buffer.from(hex, "hex"), format: "der", type: "pkcs8" });
    return (k.asymmetricKeyType as string | undefined) === "ml-dsa-65" ? k : null;
  } catch {
    return null;
  }
}

export function isRealMlDsa65PublicKey(hex: unknown): boolean {
  return typeof hex === "string" && mlDsa65PublicKeyFromHex(hex) !== null;
}

export function isRealMlDsa65KeyPair(
  kp: Pick<DnisHybridKeyPair, "pqcPublicKeyHex" | "pqcSecretSeedHex"> | undefined
): boolean {
  if (!kp || !isRealMlDsa65PublicKey(kp.pqcPublicKeyHex)) return false;
  const priv = mlDsa65PrivateKeyFromHex(kp.pqcSecretSeedHex);
  if (!priv) return false;
  try {
    const derived = createPublicKey(priv).export({ type: "spki", format: "der" }).toString("hex");
    return constantTimeEqual(Buffer.from(derived, "hex"), Buffer.from(kp.pqcPublicKeyHex, "hex"));
  } catch {
    return false;
  }
}

export function generateDnisHybridKeyPair(
  suiteId: DnisHybridKeyPair["suiteId"] = "0x0001-ed25519-mldsa65"
): DnisHybridKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pqc = (generateKeyPairSync as unknown as (type: string) => { publicKey: KeyObject; privateKey: KeyObject })(
    "ml-dsa-65"
  );
  return {
    suiteId,
    classicalPublicKeyPem: normalizePemLf(publicKey.export({ type: "spki", format: "pem" }).toString()),
    classicalPrivateKeyPem: normalizePemLf(privateKey.export({ type: "pkcs8", format: "pem" }).toString()),
    pqcPublicKeyHex: pqc.publicKey.export({ type: "spki", format: "der" }).toString("hex"),
    pqcSecretSeedHex: pqc.privateKey.export({ type: "pkcs8", format: "der" }).toString("hex"),
  };
}

function hybridTranscript(suiteId: string, pqcPublicKeyHex: string, msgBuf: Buffer): Buffer {
  return domainHash("ElysiumX2/HybridSig/v1", suiteId, pqcPublicKeyHex.toLowerCase(), msgBuf);
}

function pqcSignedMessage(transcript: Buffer, classicalSig: Buffer): Buffer {
  return domainHash("ElysiumX2/HybridSig/ML-DSA-65/v2", transcript, classicalSig);
}

export function signDnisHybrid(
  message: Buffer | Uint8Array | string,
  keyPair: DnisHybridKeyPair
): DnisHybridSignatureEnvelope {
  const msgBuf = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
  const pqcPrivate = mlDsa65PrivateKeyFromHex(keyPair.pqcSecretSeedHex);
  if (!pqcPrivate || !isRealMlDsa65KeyPair(keyPair)) {
    throw new Error("Hybrid signing key does not contain a real ML-DSA-65 private key (fail-closed)");
  }
  const transcript = hybridTranscript(keyPair.suiteId, keyPair.pqcPublicKeyHex, msgBuf);
  const classicalSig = cryptoSign(null, transcript, keyPair.classicalPrivateKeyPem);
  const pqcSig = cryptoSign(null, pqcSignedMessage(transcript, classicalSig), pqcPrivate);
  return {
    suiteId: keyPair.suiteId,
    classicalSigBase64: classicalSig.toString("base64"),
    pqcSignatureHex: pqcSig.toString("hex"),
    pqcPublicKeyHex: keyPair.pqcPublicKeyHex,
  };
}

export function verifyDnisHybrid(
  message: Buffer | Uint8Array | string,
  envelope: DnisHybridSignatureEnvelope,
  classicalPublicKeyPem: string | KeyObject,
  expectedPqcPublicKeyHex: string
): boolean {
  try {
    if (!envelope || typeof envelope !== "object") return false;
    if (
      typeof envelope.pqcPublicKeyHex !== "string" ||
      typeof envelope.pqcSignatureHex !== "string" ||
      typeof envelope.classicalSigBase64 !== "string"
    ) {
      return false;
    }
    if (!isHexString(envelope.pqcPublicKeyHex) || !isHexString(expectedPqcPublicKeyHex)) return false;
    if (
      !constantTimeEqual(
        Buffer.from(envelope.pqcPublicKeyHex, "hex"),
        Buffer.from(expectedPqcPublicKeyHex, "hex")
      )
    ) {
      return false;
    }
    const pqcPublic = mlDsa65PublicKeyFromHex(expectedPqcPublicKeyHex);
    if (!pqcPublic) return false;
    if (!isHexString(envelope.pqcSignatureHex, ML_DSA_65_SIGNATURE_BYTES)) return false;

    const msgBuf = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
    const transcript = hybridTranscript(envelope.suiteId, expectedPqcPublicKeyHex, msgBuf);
    const classicalSig = Buffer.from(envelope.classicalSigBase64, "base64");
    if (classicalSig.length !== 64) return false;
    if (!cryptoVerify(null, transcript, classicalPublicKeyPem, classicalSig)) return false;
    return cryptoVerify(
      null,
      pqcSignedMessage(transcript, classicalSig),
      pqcPublic,
      Buffer.from(envelope.pqcSignatureHex, "hex")
    );
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Dual-Matched 8x32-bit PCH Commitment (matches dnis-container/pch-magic.ts)
// ---------------------------------------------------------------------------

export interface DualMatchBundle {
  pchGlobal: Buffer;
  pchName: Buffer;
  pchLiteral: Buffer;
  dualBind: Buffer;
  genesisAnchorHex: string;
  merkleGenesisRootHex: string;
}

export function computePchGlobal(swarm: DnisSwarmConfig, namespace: DnisNamespace): Buffer {
  const base = sha3_256(PCH_SEED);
  const pinHash = sha3_256(swarm.admissionKey ?? "");
  const networkId = sha3_256(
    Buffer.concat([Buffer.from("ElysiumX2/DNIS/network", "utf8"), lp16(swarm.networkName), pinHash])
  ).subarray(0, 8);
  const nsTag = sha3_256(
    Buffer.concat([Buffer.from("ElysiumX2/DNIS/namespace", "utf8"), lp16(namespace)])
  ).subarray(0, 4);

  const out = Buffer.from(base);
  for (let i = 0; i < 8; i++) {
    out[i] = out[i]! ^ networkId[i]!;
    out[16 + i] = out[16 + i]! ^ networkId[i]!;
  }
  for (let i = 0; i < 4; i++) {
    out[8 + i] = out[8 + i]! ^ nsTag[i]!;
    out[28 + i] = out[28 + i]! ^ nsTag[i]!;
  }
  out[12] = out[12]! ^ NAMESPACE_CODES[namespace];
  return out;
}

export function computePchName(canonicalAddress: string): Buffer {
  const canonical = normalizeDnisAddress(canonicalAddress);
  return sha512Squared(
    Buffer.concat([Buffer.from("ElysiumX2/DNIS/PCHName/v1", "utf8"), lp16(canonical)])
  ).subarray(0, 32);
}

export function computePchLiteral(canonicalAddress: string): Buffer {
  const canonical = normalizeDnisAddress(canonicalAddress);
  const ascii = Buffer.from(canonical, "ascii");
  if (ascii.length <= 31) {
    const out = Buffer.alloc(32, 0);
    ascii.copy(out, 0);
    out[31] = ascii.length;
    return out;
  }
  const digest = sha3_256(ascii);
  return Buffer.concat([Buffer.from([0xff]), digest.subarray(0, 31)]);
}

export function computeDualMatchBundle(
  swarm: DnisSwarmConfig,
  namespace: DnisNamespace,
  distributedId: string,
  icFingerprint: Buffer
): DualMatchBundle {
  if (icFingerprint.length !== 64) {
    throw new RangeError(`Expected 64-byte (512-bit) IC fingerprint, got ${icFingerprint.length}`);
  }
  const pchGlobal = computePchGlobal(swarm, namespace);
  const pchName = computePchName(distributedId);
  const pchLiteral = computePchLiteral(distributedId);
  const dualBind = domainHash("ElysiumX2/DNIS/DualBind/v1", pchGlobal, pchName, pchLiteral, icFingerprint);
  const h1 = sha512(pchGlobal);
  const genesisAnchor = sha512Squared(Buffer.concat([h1, Buffer.from(PCH_GENESIS_STATEMENT, "utf8")]));
  const merkleGenesisRoot = createHash("sha256").update(genesisAnchor).digest();

  return {
    pchGlobal,
    pchName,
    pchLiteral,
    dualBind,
    genesisAnchorHex: genesisAnchor.toString("hex"),
    merkleGenesisRootHex: merkleGenesisRoot.toString("hex"),
  };
}

// ---------------------------------------------------------------------------
// Signed Container Role Record Verification (CONTRACT-v2 §1.2–1.3)
// ---------------------------------------------------------------------------

export type ContainerRole = "linux-kernel" | "irc-forum";
export type ContainerMode = "web-server" | "private-desktop" | "irc-forum";
export type ContainerVisibility = "public" | "private";

export interface IrcRoleCrossSignature {
  ircHostAddress: string;
  ircRootEd25519PublicKeyHex?: string;
  ircRootClassicalPublicKeyPem: string;
  ed25519SignatureBase64: string;
  mlDsaPublicKeyHex?: string;
  mlDsaSignatureHex?: string;
}

export interface ContainerRoleRecord {
  schema: "elysiumx2-dnis-container-role/1";
  role: ContainerRole;
  mode: ContainerMode;
  visibility: ContainerVisibility;
  sequence: number;
  previousDigest: string;
  genesisAnchor: string;
  nodeAddress: string;
  ceremonyDigest: string;
  issuedAt: number;
  issuerClassicalPublicKeyPem: string;
  issuerPqcPublicKeyHex: string;
  signature: DnisHybridSignatureEnvelope;
  ircCrossSignature?: IrcRoleCrossSignature;
  recordDigestHex: string;
}

export function isValidRoleCombination(
  role: unknown,
  mode: unknown,
  visibility: unknown
): boolean {
  if (visibility !== "public" && visibility !== "private") return false;
  if (role === "linux-kernel" && mode === "web-server") return true;
  if (role === "linux-kernel" && mode === "private-desktop") return visibility === "private";
  if (role === "irc-forum" && mode === "irc-forum") return true;
  return false;
}

export function buildContainerRoleSigningTranscript(
  record: Pick<
    ContainerRoleRecord,
    | "schema"
    | "role"
    | "mode"
    | "visibility"
    | "sequence"
    | "previousDigest"
    | "genesisAnchor"
    | "nodeAddress"
    | "ceremonyDigest"
    | "issuedAt"
    | "issuerClassicalPublicKeyPem"
    | "issuerPqcPublicKeyHex"
  >
): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/ContainerRole/v1",
    record.schema,
    record.role,
    record.mode,
    record.visibility,
    String(record.sequence),
    record.previousDigest,
    record.genesisAnchor,
    record.nodeAddress,
    record.ceremonyDigest,
    String(record.issuedAt),
    normalizePemLf(record.issuerClassicalPublicKeyPem),
    record.issuerPqcPublicKeyHex.toLowerCase()
  );
}

export function buildIrcCrossSignatureTranscript(
  signingTranscriptHex: string,
  ircHostAddress: string,
  ircRootClassicalPublicKeyPem: string
): Buffer {
  return domainHash(
    "ElysiumX2/DNIS/ContainerRoleIrcCrossSig/v1",
    signingTranscriptHex.toLowerCase(),
    ircHostAddress,
    normalizePemLf(ircRootClassicalPublicKeyPem)
  );
}

export function computeContainerRoleRecordDigest(
  signingTranscriptHex: string,
  signature: DnisHybridSignatureEnvelope,
  ircCrossSignature?: IrcRoleCrossSignature
): string {
  return domainHash(
    "ElysiumX2/DNIS/ContainerRoleDigest/v1",
    signingTranscriptHex.toLowerCase(),
    signature.classicalSigBase64,
    signature.pqcSignatureHex,
    ircCrossSignature ? ircCrossSignature.ed25519SignatureBase64 : "",
    ircCrossSignature?.mlDsaSignatureHex ?? ""
  ).toString("hex");
}

export function signContainerRoleRecord(params: {
  role: ContainerRole;
  mode: ContainerMode;
  visibility: ContainerVisibility;
  sequence?: number;
  previousDigest?: string;
  genesisAnchor: string;
  nodeAddress: string;
  ceremonyDigest: string;
  issuedAt?: number;
  issuerKeyPair: DnisHybridKeyPair;
  ircCrossSigner?: {
    ircHostAddress: string;
    ircRootClassicalPublicKeyPem: string;
    ircRootClassicalPrivateKeyPem: string;
    ircRootEd25519PublicKeyHex?: string;
    mlDsaPublicKeyHex?: string;
    mlDsaSecretSeedHex?: string;
  };
}): ContainerRoleRecord {
  if (!isValidRoleCombination(params.role, params.mode, params.visibility)) {
    throw new Error(
      `Invalid container role combination: role=${params.role}, mode=${params.mode}, visibility=${params.visibility}`
    );
  }
  const canonicalAddress = normalizeDnisAddress(params.nodeAddress);
  const sequence = params.sequence ?? 1;
  if (!Number.isInteger(sequence) || sequence < 1) {
    throw new Error(`Role sequence must be an integer >= 1, got ${sequence}`);
  }
  const previousDigest = params.previousDigest ?? "0".repeat(64);
  if (sequence === 1 && previousDigest !== "0".repeat(64)) {
    throw new Error("Sequence 1 role record must have 64 zero previousDigest");
  }
  if (!isHexString(previousDigest, 32)) {
    throw new Error("previousDigest must be 64 hex chars");
  }
  if (!isHexString(params.genesisAnchor, 32) && !isHexString(params.genesisAnchor, 64)) {
    throw new Error("genesisAnchor must be 64 or 128 hex chars");
  }
  if (!isHexString(params.ceremonyDigest, 32)) {
    throw new Error("ceremonyDigest must be 64 hex chars");
  }

  const issuedAt = params.issuedAt ?? Date.now();
  const base = {
    schema: "elysiumx2-dnis-container-role/1" as const,
    role: params.role,
    mode: params.mode,
    visibility: params.visibility,
    sequence,
    previousDigest: previousDigest.toLowerCase(),
    genesisAnchor: params.genesisAnchor.toLowerCase(),
    nodeAddress: canonicalAddress,
    ceremonyDigest: params.ceremonyDigest.toLowerCase(),
    issuedAt,
    issuerClassicalPublicKeyPem: normalizePemLf(params.issuerKeyPair.classicalPublicKeyPem),
    issuerPqcPublicKeyHex: params.issuerKeyPair.pqcPublicKeyHex.toLowerCase(),
  };

  const signingTranscript = buildContainerRoleSigningTranscript(base);
  const signature = signDnisHybrid(signingTranscript, params.issuerKeyPair);

  let ircCrossSignature: IrcRoleCrossSignature | undefined;
  if (params.role === "irc-forum" || params.mode === "irc-forum") {
    if (!params.ircCrossSigner) {
      throw new Error("irc-forum role record requires ircCrossSigner (CONTRACT-v2 §1.3)");
    }
    const ircCanonical = normalizeDnisAddress(params.ircCrossSigner.ircHostAddress);
    const crossTranscript = buildIrcCrossSignatureTranscript(
      signingTranscript.toString("hex"),
      ircCanonical,
      params.ircCrossSigner.ircRootClassicalPublicKeyPem
    );
    const edSig = cryptoSign(null, crossTranscript, params.ircCrossSigner.ircRootClassicalPrivateKeyPem);
    let mlDsaSigHex: string | undefined;
    if (params.ircCrossSigner.mlDsaSecretSeedHex && params.ircCrossSigner.mlDsaPublicKeyHex) {
      const mlPriv = mlDsa65PrivateKeyFromHex(params.ircCrossSigner.mlDsaSecretSeedHex);
      if (!mlPriv) throw new Error("Invalid IRC ML-DSA-65 private key");
      mlDsaSigHex = cryptoSign(null, crossTranscript, mlPriv).toString("hex");
    }
    ircCrossSignature = {
      ircHostAddress: ircCanonical,
      ircRootEd25519PublicKeyHex: params.ircCrossSigner.ircRootEd25519PublicKeyHex,
      ircRootClassicalPublicKeyPem: normalizePemLf(params.ircCrossSigner.ircRootClassicalPublicKeyPem),
      ed25519SignatureBase64: edSig.toString("base64"),
      ...(mlDsaSigHex && params.ircCrossSigner.mlDsaPublicKeyHex
        ? {
            mlDsaPublicKeyHex: params.ircCrossSigner.mlDsaPublicKeyHex.toLowerCase(),
            mlDsaSignatureHex: mlDsaSigHex,
          }
        : {}),
    };
  }

  const recordDigestHex = computeContainerRoleRecordDigest(
    signingTranscript.toString("hex"),
    signature,
    ircCrossSignature
  );

  return {
    ...base,
    signature,
    ...(ircCrossSignature ? { ircCrossSignature } : {}),
    recordDigestHex,
  };
}

export function verifyContainerRoleRecord(
  record: ContainerRoleRecord,
  expectedNodeAddress?: string,
  expectedIssuer?: { classicalPublicKeyPem: string; pqcPublicKeyHex: string }
): { valid: boolean; reason: string } {
  if (!record || typeof record !== "object") {
    return { valid: false, reason: "Missing container role record" };
  }
  if (record.schema !== "elysiumx2-dnis-container-role/1") {
    return { valid: false, reason: `Unexpected role schema '${String(record.schema)}'` };
  }
  if (!isValidRoleCombination(record.role, record.mode, record.visibility)) {
    return {
      valid: false,
      reason: `Disallowed role/mode/visibility combination: ${record.role}/${record.mode}/${record.visibility}`,
    };
  }
  if (!Number.isInteger(record.sequence) || record.sequence < 1) {
    return { valid: false, reason: "Role sequence must be an integer >= 1" };
  }
  if (!isHexString(record.previousDigest, 32)) {
    return { valid: false, reason: "Invalid role previousDigest" };
  }
  if (record.sequence === 1 && record.previousDigest !== "0".repeat(64)) {
    return { valid: false, reason: "Sequence 1 role record must have zero previousDigest" };
  }
  if (!isHexString(record.ceremonyDigest, 32)) {
    return { valid: false, reason: "Invalid role ceremonyDigest" };
  }
  if (!isHexString(record.recordDigestHex, 32)) {
    return { valid: false, reason: "Invalid role recordDigestHex" };
  }
  let canonicalRecordAddr: string;
  try {
    canonicalRecordAddr = normalizeDnisAddress(record.nodeAddress);
  } catch {
    return { valid: false, reason: "Invalid nodeAddress in role record" };
  }
  if (canonicalRecordAddr !== record.nodeAddress) {
    return { valid: false, reason: "Role record nodeAddress is not in canonical label.nodeId form" };
  }
  if (expectedNodeAddress) {
    let canonicalExpected: string;
    try {
      canonicalExpected = normalizeDnisAddress(expectedNodeAddress);
    } catch {
      return { valid: false, reason: "Invalid expectedNodeAddress" };
    }
    if (canonicalExpected !== canonicalRecordAddr) {
      return { valid: false, reason: "Role record nodeAddress does not match expected target" };
    }
  }

  if (expectedIssuer) {
    if (
      normalizePemLf(record.issuerClassicalPublicKeyPem) !== normalizePemLf(expectedIssuer.classicalPublicKeyPem) ||
      !isHexString(record.issuerPqcPublicKeyHex, ML_DSA_65_PUBLIC_KEY_SPKI_BYTES) ||
      !constantTimeEqual(
        Buffer.from(record.issuerPqcPublicKeyHex, "hex"),
        Buffer.from(expectedIssuer.pqcPublicKeyHex, "hex")
      )
    ) {
      return { valid: false, reason: "Role record issuer keys do not match pinned node identity keys" };
    }
  }

  const signingTranscript = buildContainerRoleSigningTranscript(record);
  const sigOk = verifyDnisHybrid(
    signingTranscript,
    record.signature,
    record.issuerClassicalPublicKeyPem,
    record.issuerPqcPublicKeyHex
  );
  if (!sigOk) {
    return { valid: false, reason: "Role record hybrid Ed25519+ML-DSA-65 signature invalid" };
  }

  if (record.role === "irc-forum" || record.mode === "irc-forum") {
    const cross = record.ircCrossSignature;
    if (!cross || typeof cross !== "object") {
      return { valid: false, reason: "irc-forum role record missing required ircCrossSignature" };
    }
    try {
      const ircCanon = normalizeDnisAddress(cross.ircHostAddress);
      if (ircCanon !== cross.ircHostAddress) {
        return { valid: false, reason: "ircCrossSignature.ircHostAddress is not canonical" };
      }
      if (ircCanon !== canonicalRecordAddr) {
        return { valid: false, reason: "ircCrossSignature.ircHostAddress does not match role record nodeAddress" };
      }
      const crossTranscript = buildIrcCrossSignatureTranscript(
        signingTranscript.toString("hex"),
        cross.ircHostAddress,
        cross.ircRootClassicalPublicKeyPem
      );
      const edSig = Buffer.from(cross.ed25519SignatureBase64, "base64");
      if (edSig.length !== 64) {
        return { valid: false, reason: "ircCrossSignature Ed25519 signature wrong length" };
      }
      if (cross.ircRootEd25519PublicKeyHex && isHexString(cross.ircRootEd25519PublicKeyHex, 32)) {
        const spkiDer = createPublicKey(cross.ircRootClassicalPublicKeyPem).export({ type: "spki", format: "der" });
        const rawPubFromPem = spkiDer.subarray(spkiDer.length - 32);
        if (!constantTimeEqual(rawPubFromPem, Buffer.from(cross.ircRootEd25519PublicKeyHex, "hex"))) {
          return { valid: false, reason: "ircCrossSignature Ed25519 hex key does not match SPKI PEM" };
        }
      }
      if (!cryptoVerify(null, crossTranscript, cross.ircRootClassicalPublicKeyPem, edSig)) {
        return { valid: false, reason: "ircCrossSignature Ed25519 verification failed" };
      }
      if (cross.mlDsaPublicKeyHex || cross.mlDsaSignatureHex) {
        const mlPub = cross.mlDsaPublicKeyHex ? mlDsa65PublicKeyFromHex(cross.mlDsaPublicKeyHex) : null;
        if (!mlPub || !isHexString(cross.mlDsaSignatureHex, ML_DSA_65_SIGNATURE_BYTES)) {
          return { valid: false, reason: "ircCrossSignature ML-DSA-65 key/signature malformed" };
        }
        if (!cryptoVerify(null, crossTranscript, mlPub, Buffer.from(cross.mlDsaSignatureHex, "hex"))) {
          return { valid: false, reason: "ircCrossSignature ML-DSA-65 verification failed" };
        }
      }
    } catch {
      return { valid: false, reason: "ircCrossSignature verification threw an error" };
    }
  }

  const expectedDigest = computeContainerRoleRecordDigest(
    signingTranscript.toString("hex"),
    record.signature,
    record.ircCrossSignature
  );
  if (!constantTimeEqual(Buffer.from(expectedDigest, "hex"), Buffer.from(record.recordDigestHex, "hex"))) {
    return { valid: false, reason: "Role recordDigestHex mismatch" };
  }

  return { valid: true, reason: "Signed container role record verified" };
}

export function verifyContainerRoleChain(
  chain: ContainerRoleRecord[],
  activeRecord?: ContainerRoleRecord,
  expectedNodeAddress?: string
): { valid: boolean; reason: string } {
  if (!Array.isArray(chain) || chain.length === 0) {
    return { valid: false, reason: "Empty container role chain" };
  }
  for (let i = 0; i < chain.length; i++) {
    const rec = chain[i]!;
    const check = verifyContainerRoleRecord(rec, expectedNodeAddress);
    if (!check.valid) {
      return { valid: false, reason: `Chain entry ${i} invalid: ${check.reason}` };
    }
    if (i === 0) {
      if (rec.sequence !== 1 || rec.previousDigest !== "0".repeat(64)) {
        return { valid: false, reason: "Chain entry 0 must have sequence 1 and zero previousDigest" };
      }
    } else {
      const prev = chain[i - 1]!;
      if (rec.sequence !== prev.sequence + 1) {
        return { valid: false, reason: `Chain sequence gap at index ${i}: ${prev.sequence} -> ${rec.sequence}` };
      }
      if (rec.previousDigest !== prev.recordDigestHex) {
        return { valid: false, reason: `Chain previousDigest mismatch at index ${i}` };
      }
      if (rec.nodeAddress !== prev.nodeAddress || rec.genesisAnchor !== prev.genesisAnchor) {
        return { valid: false, reason: `Chain nodeAddress/genesisAnchor drift at index ${i}` };
      }
      if (rec.issuedAt < prev.issuedAt) {
        return { valid: false, reason: `Chain issuedAt rollback at index ${i}` };
      }
    }
  }
  if (activeRecord) {
    const tip = chain[chain.length - 1]!;
    if (
      tip.recordDigestHex !== activeRecord.recordDigestHex ||
      tip.sequence !== activeRecord.sequence
    ) {
      return { valid: false, reason: "Active container role record does not match chain tip (rollback/replay)" };
    }
  }
  return { valid: true, reason: `Container role chain verified (${chain.length} entries)` };
}

// ---------------------------------------------------------------------------
// Merkle & Fiat-Shamir ZK Acceptance Proof (matches dnis-container/rollup.ts)
// ---------------------------------------------------------------------------

export interface MerkleProofStep {
  siblingHex: string;
  position: "left" | "right";
}

export interface ZkAcceptanceProof {
  version: 1;
  epochNumber: number;
  epochRootHex: string;
  distributedId: string;
  icFingerprintHex: string;
  blindedOwnerHandleHex: string;
  leafHashHex: string;
  merklePath: MerkleProofStep[];
  fiatShamirChallengeHex: string;
  zkWitnessResponseHex: string;
  settledAt: number;
}

export interface EpochVerificationContext {
  epochNumber: number;
  stateRootHex: string;
  recursiveAccumulatorHex: string;
}

function hashMerkleNode(left: Buffer, right: Buffer): Buffer {
  return sha3_256(Buffer.concat([Buffer.from([0x01]), left, right]));
}

export function verifyMerklePath(
  leafHashHex: string,
  merklePath: MerkleProofStep[],
  expectedRootHex: string
): boolean {
  if (!isHexString(leafHashHex, 32) || !isHexString(expectedRootHex, 32)) return false;
  if (!Array.isArray(merklePath) || merklePath.length === 0) return false;
  let acc: Buffer = Buffer.from(leafHashHex, "hex");
  for (const step of merklePath) {
    if (!step || !isHexString(step.siblingHex, 32)) return false;
    if (step.position !== "left" && step.position !== "right") return false;
    const sibling = Buffer.from(step.siblingHex, "hex");
    acc = step.position === "left" ? hashMerkleNode(sibling, acc) : hashMerkleNode(acc, sibling);
  }
  return constantTimeEqual(acc, Buffer.from(expectedRootHex, "hex"));
}

/**
 * Create a genesis-anchored single-operation Merkle epoch & Fiat-Shamir ZK Acceptance Proof.
 * Leaf 0 is always the immutable Dec 23, 2026 MERKLE_GENESIS_ROOT = SHA-256(GENESIS_ANCHOR).
 */
export function buildGenesisAnchoredZkProof(params: {
  distributedId: string;
  icFingerprintHex: string;
  dualBindHex: string;
  roleRecordDigestHex: string;
  swarm?: DnisSwarmConfig;
  namespace?: DnisNamespace;
  sequence?: number;
  nowMs?: number;
}): { proof: ZkAcceptanceProof; epochContext: EpochVerificationContext } {
  const swarm = params.swarm ?? PUBLIC_DNIS_SWARM;
  const namespace = params.namespace ?? "dnis-web";
  const canonical = normalizeDnisAddress(params.distributedId);
  const icBuf = Buffer.from(params.icFingerprintHex, "hex");
  const dual = computeDualMatchBundle(swarm, namespace, canonical, icBuf);
  const settledAt = params.nowMs ?? Date.now();
  const sequence = params.sequence ?? 1;
  const epochNumber = 1;

  const blindedOwnerHandleHex = domainHash(
    "ElysiumX2/Certbot/BlindedOwner/v1",
    canonical,
    params.icFingerprintHex,
    params.roleRecordDigestHex
  ).toString("hex");

  const payloadDigestHex = domainHash(
    "ElysiumX2/Rollup/RegisterPayload/v1",
    canonical,
    params.icFingerprintHex,
    params.dualBindHex,
    params.roleRecordDigestHex
  ).toString("hex");

  const leaf0 = Buffer.from(dual.merkleGenesisRootHex, "hex");
  const leaf1 = domainHash(
    "ElysiumX2/Rollup/Leaf/v1",
    "REGISTER",
    canonical,
    params.icFingerprintHex,
    blindedOwnerHandleHex,
    String(sequence),
    payloadDigestHex
  );
  const stateRoot = hashMerkleNode(leaf0, leaf1);
  const stateRootHex = stateRoot.toString("hex");

  const recursiveAccumulatorHex = domainHash(
    "ElysiumX2/Rollup/RecursiveEpoch/v1",
    dual.genesisAnchorHex,
    dual.merkleGenesisRootHex,
    stateRootHex,
    String(epochNumber)
  ).toString("hex");

  const leafHashHex = leaf1.toString("hex");
  const merklePath: MerkleProofStep[] = [
    { siblingHex: dual.merkleGenesisRootHex, position: "left" },
  ];

  const fiatShamirChallengeHex = domainHash(
    "ElysiumX2/ZKAccept/Challenge/v1",
    String(epochNumber),
    stateRootHex,
    canonical,
    params.icFingerprintHex,
    blindedOwnerHandleHex,
    leafHashHex
  ).toString("hex");

  const zkWitnessResponseHex = domainHash(
    "ElysiumX2/ZKAccept/Response/v1",
    fiatShamirChallengeHex,
    recursiveAccumulatorHex,
    params.icFingerprintHex,
    blindedOwnerHandleHex
  ).toString("hex");

  return {
    proof: {
      version: 1,
      epochNumber,
      epochRootHex: stateRootHex,
      distributedId: canonical,
      icFingerprintHex: params.icFingerprintHex,
      blindedOwnerHandleHex,
      leafHashHex,
      merklePath,
      fiatShamirChallengeHex,
      zkWitnessResponseHex,
      settledAt,
    },
    epochContext: {
      epochNumber,
      stateRootHex,
      recursiveAccumulatorHex,
    },
  };
}

export function verifyZkAcceptanceProofStructure(
  proof: ZkAcceptanceProof,
  expectedCanonicalId: string,
  expectedIcFingerprintHex: string,
  epochContext?: EpochVerificationContext,
  genesisLeaf0Hex?: string
): { valid: boolean; hardFailure: boolean; reason: string } {
  if (!proof || typeof proof !== "object" || proof.version !== 1) {
    return { valid: false, hardFailure: true, reason: "Missing or malformed ZK acceptance proof" };
  }
  if (proof.distributedId !== expectedCanonicalId) {
    return { valid: false, hardFailure: true, reason: "ZK proof distributedId mismatch" };
  }
  if (
    !isHexString(proof.icFingerprintHex, 64) ||
    !constantTimeEqual(Buffer.from(proof.icFingerprintHex, "hex"), Buffer.from(expectedIcFingerprintHex, "hex"))
  ) {
    return { valid: false, hardFailure: true, reason: "ZK proof 512-bit IC fingerprint mismatch" };
  }
  if (!verifyMerklePath(proof.leafHashHex, proof.merklePath, proof.epochRootHex)) {
    return { valid: false, hardFailure: true, reason: "ZK proof Merkle inclusion path invalid" };
  }

  // Verify Fiat-Shamir challenge binding
  const expectedChallenge = domainHash(
    "ElysiumX2/ZKAccept/Challenge/v1",
    String(proof.epochNumber),
    proof.epochRootHex,
    proof.distributedId,
    proof.icFingerprintHex,
    proof.blindedOwnerHandleHex,
    proof.leafHashHex
  );
  if (
    !isHexString(proof.fiatShamirChallengeHex, 32) ||
    !constantTimeEqual(expectedChallenge, Buffer.from(proof.fiatShamirChallengeHex, "hex"))
  ) {
    return { valid: false, hardFailure: true, reason: "ZK proof Fiat-Shamir challenge mismatch" };
  }

  if (!isHexString(proof.zkWitnessResponseHex, 32)) {
    return { valid: false, hardFailure: true, reason: "ZK proof witness response malformed" };
  }

  // If epochContext is supplied, verify state root + recursive accumulator witness response
  if (epochContext) {
    if (epochContext.epochNumber !== proof.epochNumber) {
      return { valid: false, hardFailure: true, reason: "ZK proof epoch number mismatch" };
    }
    if (
      !constantTimeEqual(
        Buffer.from(epochContext.stateRootHex, "hex"),
        Buffer.from(proof.epochRootHex, "hex")
      )
    ) {
      return { valid: false, hardFailure: true, reason: "ZK proof epoch root mismatch" };
    }
    const expectedResponse = domainHash(
      "ElysiumX2/ZKAccept/Response/v1",
      proof.fiatShamirChallengeHex,
      epochContext.recursiveAccumulatorHex,
      proof.icFingerprintHex,
      proof.blindedOwnerHandleHex
    );
    if (!constantTimeEqual(expectedResponse, Buffer.from(proof.zkWitnessResponseHex, "hex"))) {
      return { valid: false, hardFailure: true, reason: "ZK proof witness response mismatch" };
    }
    return { valid: true, hardFailure: false, reason: "Settled ZK acceptance proof verified against epoch header" };
  }

  // Genesis-anchored epoch 1 self-verification: if Leaf 0 is the immutable Dec 23, 2026 Merkle genesis root,
  // recompute the deterministic epoch-1 recursive accumulator and strictly verify zkWitnessResponseHex.
  if (
    proof.epochNumber === 1 &&
    genesisLeaf0Hex &&
    proof.merklePath.length === 1 &&
    proof.merklePath[0]?.position === "left" &&
    constantTimeEqual(Buffer.from(proof.merklePath[0].siblingHex, "hex"), Buffer.from(genesisLeaf0Hex, "hex"))
  ) {
    const pchGlobal = computePchGlobal(PUBLIC_DNIS_SWARM, "dnis-web");
    const genesisAnchorHex = sha512Squared(
      Buffer.concat([sha512(pchGlobal), Buffer.from(PCH_GENESIS_STATEMENT, "utf8")])
    ).toString("hex");
    const expectedAcc = domainHash(
      "ElysiumX2/Rollup/RecursiveEpoch/v1",
      genesisAnchorHex,
      genesisLeaf0Hex,
      proof.epochRootHex,
      "1"
    ).toString("hex");
    const expectedResp = domainHash(
      "ElysiumX2/ZKAccept/Response/v1",
      proof.fiatShamirChallengeHex,
      expectedAcc,
      proof.icFingerprintHex,
      proof.blindedOwnerHandleHex
    );
    if (!constantTimeEqual(expectedResp, Buffer.from(proof.zkWitnessResponseHex, "hex"))) {
      return { valid: false, hardFailure: true, reason: "ZK proof witness response mismatch against genesis epoch-1 accumulator" };
    }
    return { valid: true, hardFailure: false, reason: "Genesis-anchored Merkle + Fiat-Shamir ZK proof verified" };
  }

  // Cryptographic Merkle + Fiat-Shamir checks passed, but no epoch header attached for epoch > 1
  return {
    valid: true,
    hardFailure: false,
    reason: "Merkle inclusion & Fiat-Shamir challenge verified",
  };
}

// ---------------------------------------------------------------------------
// High-Level ZK-TLS Certificate v1 & v2 (CONTRACT-v2 §4.3)
// ---------------------------------------------------------------------------

export interface DnisZkTlsCertificate {
  version: 1;
  certSerialHex: string;
  /** Canonical "<label>.<14-char-base58>" (never includes .elysium) */
  distributedId: string;
  /** 512-bit SHA512² container identity fingerprint (128 hex chars) */
  icFingerprintHex: string;
  swarmName: string;
  pchGlobalHex: string;
  pchNameHex: string;
  dualBindHex: string;
  notBefore: number;
  notAfter: number;
  /** ECDSA P-384 leaf public key (SPKI PEM) */
  ecdsaP384PublicKeyPem: string;
  /** Container Ed25519 + ML-DSA-65 hybrid public key binding */
  hybridPublicKeyPem: string;
  hybridPqcPublicKeyHex: string;
  /** Settled ZK Acceptance Proof */
  zkAcceptanceProof: ZkAcceptanceProof;
  /** ECDSA P-384 signature over canonical TBS digest */
  ecdsaP384SignatureBase64: string;
  /** Hybrid Ed25519/ML-DSA-65 signature binding leaf key + role to node identity */
  hybridBindingSignature: DnisHybridSignatureEnvelope;
  /** SHA512² fingerprint of tbsDigest || ecdsaP384Signature */
  certFingerprintHex: string;
  // CONTRACT-v2 §4.3 role-binding fields (signed in ElysiumX2/HighLevelZkTLS/TBS/v2)
  roleRecordDigestHex?: string;
  containerRole?: ContainerRole;
  containerMode?: ContainerMode;
  visibility?: ContainerVisibility;
  // Certbot renewal & metadata (informational / anti-rollback chain)
  issuedBy?: "elysiumx2-pqc-certbot";
  certbotSequence?: number;
  previousCertFingerprintHex?: string;
  namespace?: DnisNamespace;
}

export interface IssuedDnisZkTlsBundle {
  certificate: DnisZkTlsCertificate;
  ecdsaP384PrivateKeyPem: string;
  epochContext?: EpochVerificationContext;
  canonicalAddress: string;
  displayAddress: string;
}

export type PadlockState = "green" | "amber" | "red";

export interface DnisZkTlsVerifyResult {
  ok: boolean;
  valid: boolean;
  distributedId: string;
  displayAddress: string;
  certFingerprintHex: string;
  roleRecordDigestHex: string;
  containerRole: ContainerRole | null;
  containerMode: ContainerMode | null;
  visibility: ContainerVisibility | null;
  checks: {
    ecdsaP384Valid: boolean;
    hybridBindingValid: boolean;
    dualMatchValid: boolean;
    icPinValid: boolean;
    timeWindowValid: boolean;
    zkRollupSettled: boolean;
    roleBindingValid: boolean;
  };
  lockState: PadlockState;
  padlock: PadlockState;
  greenFavicon: boolean;
  reason: string;
  failClosedScope: "target-only";
  target: string;
}

function buildCertTbsDigestV1(fields: {
  certSerialHex: string;
  distributedId: string;
  icFingerprintHex: string;
  swarmName: string;
  pchGlobalHex: string;
  pchNameHex: string;
  dualBindHex: string;
  notBefore: number;
  notAfter: number;
  ecdsaP384PublicKeyPem: string;
  hybridPublicKeyPem: string;
  hybridPqcPublicKeyHex: string;
  epochNumber: number;
  epochRootHex: string;
  leafHashHex: string;
}): Buffer {
  return domainHash(
    "ElysiumX2/HighLevelZkTLS/TBS/v1",
    fields.certSerialHex,
    fields.distributedId,
    fields.icFingerprintHex,
    fields.swarmName,
    fields.pchGlobalHex,
    fields.pchNameHex,
    fields.dualBindHex,
    String(fields.notBefore),
    String(fields.notAfter),
    fields.ecdsaP384PublicKeyPem,
    fields.hybridPublicKeyPem,
    fields.hybridPqcPublicKeyHex,
    String(fields.epochNumber),
    fields.epochRootHex,
    fields.leafHashHex
  );
}

function buildCertTbsDigestV2(
  fields: Parameters<typeof buildCertTbsDigestV1>[0] & {
    roleRecordDigestHex: string;
    containerRole: string;
    containerMode: string;
    visibility: string;
  }
): Buffer {
  return domainHash(
    "ElysiumX2/HighLevelZkTLS/TBS/v2",
    fields.certSerialHex,
    fields.distributedId,
    fields.icFingerprintHex,
    fields.swarmName,
    fields.pchGlobalHex,
    fields.pchNameHex,
    fields.dualBindHex,
    String(fields.notBefore),
    String(fields.notAfter),
    fields.ecdsaP384PublicKeyPem,
    fields.hybridPublicKeyPem,
    fields.hybridPqcPublicKeyHex,
    String(fields.epochNumber),
    fields.epochRootHex,
    fields.leafHashHex,
    fields.roleRecordDigestHex,
    fields.containerRole,
    fields.containerMode,
    fields.visibility
  );
}

function buildCertTbsDigestForCert(cert: DnisZkTlsCertificate): Buffer {
  const base = {
    certSerialHex: cert.certSerialHex,
    distributedId: cert.distributedId,
    icFingerprintHex: cert.icFingerprintHex,
    swarmName: cert.swarmName,
    pchGlobalHex: cert.pchGlobalHex,
    pchNameHex: cert.pchNameHex,
    dualBindHex: cert.dualBindHex,
    notBefore: cert.notBefore,
    notAfter: cert.notAfter,
    ecdsaP384PublicKeyPem: cert.ecdsaP384PublicKeyPem,
    hybridPublicKeyPem: cert.hybridPublicKeyPem,
    hybridPqcPublicKeyHex: cert.hybridPqcPublicKeyHex,
    epochNumber: cert.zkAcceptanceProof.epochNumber,
    epochRootHex: cert.zkAcceptanceProof.epochRootHex,
    leafHashHex: cert.zkAcceptanceProof.leafHashHex,
  };
  if (cert.roleRecordDigestHex) {
    return buildCertTbsDigestV2({
      ...base,
      roleRecordDigestHex: cert.roleRecordDigestHex,
      containerRole: cert.containerRole ?? "",
      containerMode: cert.containerMode ?? "",
      visibility: cert.visibility ?? "",
    });
  }
  return buildCertTbsDigestV1(base);
}

// ---------------------------------------------------------------------------
// Issue & Renew DNIS ZK-TLS Certificates
// ---------------------------------------------------------------------------

export interface IssueDnisZkTlsParams {
  /** Any address variant (normalised to label.nodeId per CONTRACT-v2 §3) */
  address: string;
  /** 512-bit SHA512² container identity fingerprint (128 hex chars) */
  icFingerprintHex: string;
  /** Node's real Ed25519 + ML-DSA-65 hybrid identity keypair */
  nodeKeyPair: DnisHybridKeyPair;
  /** Signed container role record (verified before issuance) OR explicit role fields + digest */
  roleRecord?: ContainerRoleRecord;
  containerRole?: ContainerRole;
  containerMode?: ContainerMode;
  visibility?: ContainerVisibility;
  roleRecordDigestHex?: string;
  /** Optional pre-existing settled ZK Acceptance Proof from the container rollup */
  zkAcceptanceProof?: ZkAcceptanceProof;
  swarm?: DnisSwarmConfig;
  namespace?: DnisNamespace;
  ttlDays?: number;
  nowMs?: number;
  certbotSequence?: number;
  previousCertFingerprintHex?: string;
}

export function issueDnisZkTlsCert(params: IssueDnisZkTlsParams): IssuedDnisZkTlsBundle {
  const parsed = parseDnisAddress(params.address);
  if (parsed.kind !== "node") {
    const detail = parsed.kind === "internal-page" ? `internal-page '${parsed.page}'` : parsed.reason;
    throw new Error(`Cannot issue DNIS ZK-TLS cert for '${params.address}': ${detail} (target-only fail-closed)`);
  }
  const canonicalId = parsed.canonicalAddress;

  if (!isHexString(params.icFingerprintHex, 64)) {
    throw new Error("icFingerprintHex must be 128 hex chars (512-bit SHA512² fingerprint)");
  }
  if (!isRealMlDsa65KeyPair(params.nodeKeyPair)) {
    throw new Error("nodeKeyPair must contain a real FIPS 204 ML-DSA-65 keypair (fail-closed)");
  }

  let containerRole: ContainerRole;
  let containerMode: ContainerMode;
  let visibility: ContainerVisibility;
  let roleRecordDigestHex: string;

  if (params.roleRecord) {
    const roleCheck = verifyContainerRoleRecord(params.roleRecord, canonicalId, {
      classicalPublicKeyPem: params.nodeKeyPair.classicalPublicKeyPem,
      pqcPublicKeyHex: params.nodeKeyPair.pqcPublicKeyHex,
    });
    if (!roleCheck.valid) {
      throw new Error(`Refusing issuance: signed container role record invalid: ${roleCheck.reason}`);
    }
    containerRole = params.roleRecord.role;
    containerMode = params.roleRecord.mode;
    visibility = params.roleRecord.visibility;
    roleRecordDigestHex = params.roleRecord.recordDigestHex.toLowerCase();
  } else {
    if (!params.containerRole || !params.containerMode || !params.visibility) {
      throw new Error("Must supply either a signed roleRecord or explicit containerRole, containerMode, visibility");
    }
    if (!isValidRoleCombination(params.containerRole, params.containerMode, params.visibility)) {
      throw new Error(
        `Invalid role/mode/visibility: ${params.containerRole}/${params.containerMode}/${params.visibility}`
      );
    }
    if (!isHexString(params.roleRecordDigestHex, 32)) {
      throw new Error("roleRecordDigestHex must be 64 hex chars (SHA3-256 digest of signed role record)");
    }
    containerRole = params.containerRole;
    containerMode = params.containerMode;
    visibility = params.visibility;
    roleRecordDigestHex = params.roleRecordDigestHex.toLowerCase();
  }

  const ttlDays = params.ttlDays ?? 90;
  if (!Number.isFinite(ttlDays) || ttlDays <= 0 || ttlDays > 365) {
    throw new Error(`ttlDays must be between 1 and 365, got ${ttlDays}`);
  }

  const swarm = params.swarm ?? PUBLIC_DNIS_SWARM;
  const namespace: DnisNamespace = params.namespace ?? "dnis-web";
  const icBuf = Buffer.from(params.icFingerprintHex.toLowerCase(), "hex");
  const dualBundle = computeDualMatchBundle(swarm, namespace, canonicalId, icBuf);

  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
  const ecdsaP384PublicKeyPem = normalizePemLf(publicKey.export({ type: "spki", format: "pem" }).toString());
  const ecdsaP384PrivateKeyPem = normalizePemLf(privateKey.export({ type: "pkcs8", format: "pem" }).toString());

  const notBefore = params.nowMs ?? Date.now();
  const notAfter = notBefore + Math.round(ttlDays * 86_400_000);
  const certSerialHex = domainHash(
    "ElysiumX2/HighLevelZkTLS/Serial",
    canonicalId,
    icBuf,
    ecdsaP384PublicKeyPem,
    roleRecordDigestHex,
    String(notBefore),
    randomBytes(8)
  )
    .subarray(0, 16)
    .toString("hex");

  let zkAcceptanceProof: ZkAcceptanceProof;
  let epochContext: EpochVerificationContext | undefined;
  if (params.zkAcceptanceProof) {
    zkAcceptanceProof = params.zkAcceptanceProof;
  } else {
    const built = buildGenesisAnchoredZkProof({
      distributedId: canonicalId,
      icFingerprintHex: params.icFingerprintHex.toLowerCase(),
      dualBindHex: dualBundle.dualBind.toString("hex"),
      roleRecordDigestHex,
      swarm,
      namespace,
      sequence: params.certbotSequence ?? 1,
      nowMs: notBefore,
    });
    zkAcceptanceProof = built.proof;
    epochContext = built.epochContext;
  }

  const tbsDigest = buildCertTbsDigestV2({
    certSerialHex,
    distributedId: canonicalId,
    icFingerprintHex: params.icFingerprintHex.toLowerCase(),
    swarmName: swarm.networkName,
    pchGlobalHex: dualBundle.pchGlobal.toString("hex"),
    pchNameHex: dualBundle.pchName.toString("hex"),
    dualBindHex: dualBundle.dualBind.toString("hex"),
    notBefore,
    notAfter,
    ecdsaP384PublicKeyPem,
    hybridPublicKeyPem: normalizePemLf(params.nodeKeyPair.classicalPublicKeyPem),
    hybridPqcPublicKeyHex: params.nodeKeyPair.pqcPublicKeyHex.toLowerCase(),
    epochNumber: zkAcceptanceProof.epochNumber,
    epochRootHex: zkAcceptanceProof.epochRootHex,
    leafHashHex: zkAcceptanceProof.leafHashHex,
    roleRecordDigestHex,
    containerRole,
    containerMode,
    visibility,
  });

  const signer = createSign("SHA384");
  signer.update(tbsDigest);
  signer.end();
  const ecdsaP384SignatureBase64 = signer.sign(ecdsaP384PrivateKeyPem, "base64");

  const hybridBindingSignature = signDnisHybrid(tbsDigest, params.nodeKeyPair);
  const certFingerprintHex = sha512Squared(
    Buffer.concat([tbsDigest, Buffer.from(ecdsaP384SignatureBase64, "base64")])
  ).toString("hex");

  const certificate: DnisZkTlsCertificate = {
    version: 1,
    certSerialHex,
    distributedId: canonicalId,
    icFingerprintHex: params.icFingerprintHex.toLowerCase(),
    swarmName: swarm.networkName,
    pchGlobalHex: dualBundle.pchGlobal.toString("hex"),
    pchNameHex: dualBundle.pchName.toString("hex"),
    dualBindHex: dualBundle.dualBind.toString("hex"),
    notBefore,
    notAfter,
    ecdsaP384PublicKeyPem,
    hybridPublicKeyPem: normalizePemLf(params.nodeKeyPair.classicalPublicKeyPem),
    hybridPqcPublicKeyHex: params.nodeKeyPair.pqcPublicKeyHex.toLowerCase(),
    zkAcceptanceProof,
    ecdsaP384SignatureBase64,
    hybridBindingSignature,
    certFingerprintHex,
    roleRecordDigestHex,
    containerRole,
    containerMode,
    visibility,
    issuedBy: "elysiumx2-pqc-certbot",
    certbotSequence: params.certbotSequence ?? 1,
    previousCertFingerprintHex: params.previousCertFingerprintHex ?? "",
    namespace,
  };

  return {
    certificate,
    ecdsaP384PrivateKeyPem,
    epochContext,
    canonicalAddress: canonicalId,
    displayAddress: parsed.displayAddress,
  };
}

export interface RenewDnisZkTlsParams {
  existingCert: DnisZkTlsCertificate;
  nodeKeyPair: DnisHybridKeyPair;
  /** Optional updated signed role record (must have same nodeAddress; no sequence rollback) */
  roleRecord?: ContainerRoleRecord;
  previousRoleSequence?: number;
  zkAcceptanceProof?: ZkAcceptanceProof;
  swarm?: DnisSwarmConfig;
  ttlDays?: number;
  renewBeforeDays?: number;
  force?: boolean;
  nowMs?: number;
}

export interface RenewDnisZkTlsResult {
  renewed: boolean;
  reason: string;
  bundle?: IssuedDnisZkTlsBundle;
  previousCertFingerprintHex: string;
  nextSequence: number;
}

export function renewDnisZkTlsCert(params: RenewDnisZkTlsParams): RenewDnisZkTlsResult {
  const nowMs = params.nowMs ?? Date.now();
  const existing = params.existingCert;
  const swarm = params.swarm ?? PUBLIC_DNIS_SWARM;

  // Verify the existing certificate cryptographically before renewing (ignoring expiry if expired)
  const preCheck = verifyDnisZkTlsCert({
    certificate: existing,
    expectedAddress: existing.distributedId,
    swarm,
    nowMs: existing.notBefore + 1000,
  });
  if (
    !preCheck.checks.ecdsaP384Valid ||
    !preCheck.checks.hybridBindingValid ||
    !preCheck.checks.dualMatchValid ||
    !preCheck.checks.icPinValid
  ) {
    throw new Error(`Refusing to renew invalid/tampered certificate: ${preCheck.reason}`);
  }

  // Confirm nodeKeyPair matches the existing certificate's pinned hybrid public key
  if (
    !constantTimeEqual(
      Buffer.from(params.nodeKeyPair.pqcPublicKeyHex.toLowerCase(), "hex"),
      Buffer.from(existing.hybridPqcPublicKeyHex.toLowerCase(), "hex")
    ) ||
    normalizePemLf(params.nodeKeyPair.classicalPublicKeyPem) !== normalizePemLf(existing.hybridPublicKeyPem)
  ) {
    throw new Error("Refusing renewal: nodeKeyPair does not match existing certificate's pinned identity keys");
  }

  if (
    params.roleRecord &&
    params.previousRoleSequence !== undefined &&
    params.roleRecord.sequence < params.previousRoleSequence
  ) {
    throw new Error(
      `Refusing renewal: role record sequence rollback (${params.roleRecord.sequence} < ${params.previousRoleSequence})`
    );
  }

  const renewBeforeMs = (params.renewBeforeDays ?? 14) * 86_400_000;
  const dueForRenewal = nowMs >= existing.notAfter - renewBeforeMs;
  const roleChanged =
    params.roleRecord !== undefined &&
    params.roleRecord.recordDigestHex.toLowerCase() !== (existing.roleRecordDigestHex ?? "").toLowerCase();

  const nextSequence = (existing.certbotSequence ?? 1) + 1;

  if (!params.force && !dueForRenewal && !roleChanged) {
    return {
      renewed: false,
      reason: `Certificate is valid until ${new Date(existing.notAfter).toISOString()} (not within ${params.renewBeforeDays ?? 14}-day renewal window)`,
      previousCertFingerprintHex: existing.certFingerprintHex,
      nextSequence: existing.certbotSequence ?? 1,
    };
  }

  const bundle = issueDnisZkTlsCert({
    address: existing.distributedId,
    icFingerprintHex: existing.icFingerprintHex,
    nodeKeyPair: params.nodeKeyPair,
    roleRecord: params.roleRecord,
    containerRole: params.roleRecord ? undefined : existing.containerRole,
    containerMode: params.roleRecord ? undefined : existing.containerMode,
    visibility: params.roleRecord ? undefined : existing.visibility,
    roleRecordDigestHex: params.roleRecord ? undefined : existing.roleRecordDigestHex,
    zkAcceptanceProof: params.zkAcceptanceProof,
    swarm,
    namespace: existing.namespace ?? "dnis-web",
    ttlDays: params.ttlDays ?? 90,
    nowMs,
    certbotSequence: nextSequence,
    previousCertFingerprintHex: existing.certFingerprintHex,
  });

  return {
    renewed: true,
    reason: roleChanged
      ? "Renewed certificate with updated signed container role binding"
      : "Renewed certificate with rotated ECDSA P-384 leaf key",
    bundle,
    previousCertFingerprintHex: existing.certFingerprintHex,
    nextSequence,
  };
}

// ---------------------------------------------------------------------------
// Verify DNIS ZK-TLS Certificate (CONTRACT-v2 §4.3)
// ---------------------------------------------------------------------------

export interface VerifyDnisZkTlsParams {
  certificate: DnisZkTlsCertificate;
  /** Any address variant (normalised to canonical label.nodeId) */
  expectedAddress: string;
  /** Optional signed role record to cross-check against cert's role binding */
  roleRecord?: ContainerRoleRecord;
  /** Optional expected mode / visibility assertions */
  expectedRole?: ContainerRole;
  expectedMode?: ContainerMode;
  expectedVisibility?: ContainerVisibility;
  expectedRoleRecordDigestHex?: string;
  expectedIcFingerprintHex?: string;
  /** Optional previous certificate for renewal chain verification */
  previousCert?: DnisZkTlsCertificate;
  /** Optional settled epoch header for full rollup verification */
  epochContext?: EpochVerificationContext;
  swarm?: DnisSwarmConfig;
  nowMs?: number;
}

export function verifyDnisZkTlsCert(params: VerifyDnisZkTlsParams): DnisZkTlsVerifyResult {
  const swarm = params.swarm ?? PUBLIC_DNIS_SWARM;
  const nowMs = params.nowMs ?? Date.now();
  const cert = params.certificate;

  const parsed: ParsedDnisAddress = parseDnisAddress(params.expectedAddress);
  if (parsed.kind !== "node") {
    const detail = parsed.kind === "internal-page" ? `internal-page '${parsed.page}'` : parsed.reason;
    return {
      ok: false,
      valid: false,
      distributedId: params.expectedAddress,
      displayAddress: "",
      certFingerprintHex: cert?.certFingerprintHex ?? "",
      roleRecordDigestHex: cert?.roleRecordDigestHex ?? "",
      containerRole: cert?.containerRole ?? null,
      containerMode: cert?.containerMode ?? null,
      visibility: cert?.visibility ?? null,
      checks: {
        ecdsaP384Valid: false,
        hybridBindingValid: false,
        dualMatchValid: false,
        icPinValid: false,
        timeWindowValid: false,
        zkRollupSettled: false,
        roleBindingValid: false,
      },
      lockState: "red",
      padlock: "red",
      greenFavicon: false,
      reason: `Invalid target DNIS address: ${detail}`,
      failClosedScope: "target-only",
      target: params.expectedAddress,
    };
  }

  const canonicalExpected = parsed.canonicalAddress;
  const displayAddress = parsed.displayAddress;

  if (!cert || typeof cert !== "object" || cert.version !== 1) {
    return {
      ok: false,
      valid: false,
      distributedId: canonicalExpected,
      displayAddress,
      certFingerprintHex: "",
      roleRecordDigestHex: "",
      containerRole: null,
      containerMode: null,
      visibility: null,
      checks: {
        ecdsaP384Valid: false,
        hybridBindingValid: false,
        dualMatchValid: false,
        icPinValid: false,
        timeWindowValid: false,
        zkRollupSettled: false,
        roleBindingValid: false,
      },
      lockState: "red",
      padlock: "red",
      greenFavicon: false,
      reason: "Missing or unsupported ZK-TLS certificate object",
      failClosedScope: "target-only",
      target: canonicalExpected,
    };
  }

  const failureReasons: string[] = [];

  // 1. 512-bit IC pin + exact case-sensitive canonical distributedId match
  let icPinValid =
    isHexString(cert.icFingerprintHex, 64) &&
    cert.distributedId === canonicalExpected &&
    cert.zkAcceptanceProof?.distributedId === canonicalExpected &&
    isHexString(cert.zkAcceptanceProof?.icFingerprintHex, 64) &&
    constantTimeEqual(
      Buffer.from(cert.icFingerprintHex, "hex"),
      Buffer.from(cert.zkAcceptanceProof.icFingerprintHex, "hex")
    );
  if (icPinValid && params.expectedIcFingerprintHex) {
    icPinValid =
      isHexString(params.expectedIcFingerprintHex, 64) &&
      constantTimeEqual(
        Buffer.from(cert.icFingerprintHex, "hex"),
        Buffer.from(params.expectedIcFingerprintHex, "hex")
      );
  }
  if (!icPinValid) {
    failureReasons.push("512-bit IC pin or canonical distributedId mismatch");
  }

  // 2. Dual-matched 8x32-bit PCH commitment
  let dualMatchValid = false;
  let genesisLeaf0Hex: string | undefined;
  const namespace: DnisNamespace = cert.namespace === "elysium-irc" ? "elysium-irc" : "dnis-web";
  if (isHexString(cert.icFingerprintHex, 64) && cert.distributedId === canonicalExpected) {
    try {
      const dual = computeDualMatchBundle(
        swarm,
        namespace,
        canonicalExpected,
        Buffer.from(cert.icFingerprintHex, "hex")
      );
      genesisLeaf0Hex = dual.merkleGenesisRootHex;
      dualMatchValid =
        isHexString(cert.pchGlobalHex, 32) &&
        isHexString(cert.pchNameHex, 32) &&
        isHexString(cert.dualBindHex, 32) &&
        constantTimeEqual(dual.pchGlobal, Buffer.from(cert.pchGlobalHex, "hex")) &&
        constantTimeEqual(dual.pchName, Buffer.from(cert.pchNameHex, "hex")) &&
        constantTimeEqual(dual.dualBind, Buffer.from(cert.dualBindHex, "hex"));
    } catch {
      dualMatchValid = false;
    }
  }
  if (!dualMatchValid) {
    failureReasons.push("Dual-matched PCH_GLOBAL/PCH_NAME/DUAL_BIND mismatch");
  }

  // 3. Canonical TBS digest + ECDSA P-384 signature + SHA512² certFingerprintHex
  let tbsDigest: Buffer | null = null;
  let ecdsaP384Valid = false;
  let certFingerprintValid = false;
  try {
    tbsDigest = buildCertTbsDigestForCert(cert);
    const verifier = createVerify("SHA384");
    verifier.update(tbsDigest);
    verifier.end();
    ecdsaP384Valid = verifier.verify(cert.ecdsaP384PublicKeyPem, cert.ecdsaP384SignatureBase64, "base64");

    const recomputedFp = sha512Squared(
      Buffer.concat([tbsDigest, Buffer.from(cert.ecdsaP384SignatureBase64, "base64")])
    );
    certFingerprintValid =
      isHexString(cert.certFingerprintHex, 64) &&
      constantTimeEqual(recomputedFp, Buffer.from(cert.certFingerprintHex, "hex"));
  } catch {
    ecdsaP384Valid = false;
    certFingerprintValid = false;
  }
  if (!ecdsaP384Valid) {
    failureReasons.push("ECDSA P-384 leaf signature invalid");
  }
  if (!certFingerprintValid) {
    failureReasons.push("Certificate SHA512² fingerprint mismatch");
  }

  // 4. Hybrid Ed25519 + real FIPS 204 ML-DSA-65 binding signature
  const hybridBindingValid =
    tbsDigest !== null &&
    verifyDnisHybrid(
      tbsDigest,
      cert.hybridBindingSignature,
      cert.hybridPublicKeyPem,
      cert.hybridPqcPublicKeyHex
    );
  if (!hybridBindingValid) {
    failureReasons.push("Hybrid Ed25519+ML-DSA-65 binding signature invalid");
  }

  // 5. Time window (allow 60s clock skew before notBefore)
  const timeWindowValid =
    typeof cert.notBefore === "number" &&
    typeof cert.notAfter === "number" &&
    cert.notAfter > cert.notBefore &&
    nowMs >= cert.notBefore - 60_000 &&
    nowMs <= cert.notAfter;
  const nearingExpiry = timeWindowValid && cert.notAfter - nowMs < 7 * 86_400_000;
  if (!timeWindowValid) {
    failureReasons.push("Certificate expired or not yet valid");
  }

  // 6. ZK Acceptance Proof verification (Merkle path + Fiat-Shamir challenge + optional epoch header)
  const zkCheck = verifyZkAcceptanceProofStructure(
    cert.zkAcceptanceProof,
    canonicalExpected,
    cert.icFingerprintHex,
    params.epochContext,
    genesisLeaf0Hex
  );
  const zkRollupSettled = zkCheck.valid;
  if (!zkCheck.valid) {
    failureReasons.push(zkCheck.reason);
  }

  // 7. Signed Container Role Binding verification (CONTRACT-v2 §4.3 + CRYPTO-VERIFY V7)
  let roleBindingValid = false;
  let roleMissingOnly = false;
  let roleUnpinnedOnly = false;
  if (!cert.roleRecordDigestHex) {
    roleMissingOnly = true;
    roleBindingValid = false;
  } else if (
    !isHexString(cert.roleRecordDigestHex, 32) ||
    !isValidRoleCombination(cert.containerRole, cert.containerMode, cert.visibility)
  ) {
    roleBindingValid = false;
    failureReasons.push("Invalid container role/mode/visibility or roleRecordDigestHex in certificate");
  } else {
    if (params.expectedRole && cert.containerRole !== params.expectedRole) {
      failureReasons.push(`Expected containerRole '${params.expectedRole}', cert has '${cert.containerRole}'`);
    }
    if (params.expectedMode && cert.containerMode !== params.expectedMode) {
      failureReasons.push(`Expected containerMode '${params.expectedMode}', cert has '${cert.containerMode}'`);
    }
    if (params.expectedVisibility && cert.visibility !== params.expectedVisibility) {
      failureReasons.push(`Expected visibility '${params.expectedVisibility}', cert has '${cert.visibility}'`);
    }

    let pinnedAgainstTarget = false;
    if (params.roleRecord) {
      const rrCheck = verifyContainerRoleRecord(params.roleRecord, canonicalExpected, {
        classicalPublicKeyPem: cert.hybridPublicKeyPem,
        pqcPublicKeyHex: cert.hybridPqcPublicKeyHex,
      });
      if (!rrCheck.valid) {
        failureReasons.push(`Signed container role record failed verification: ${rrCheck.reason}`);
      } else if (
        !constantTimeEqual(
          Buffer.from(params.roleRecord.recordDigestHex, "hex"),
          Buffer.from(cert.roleRecordDigestHex, "hex")
        ) ||
        params.roleRecord.role !== cert.containerRole ||
        params.roleRecord.mode !== cert.containerMode ||
        params.roleRecord.visibility !== cert.visibility
      ) {
        failureReasons.push("Certificate role binding does not match signed ContainerRoleRecord");
      } else {
        pinnedAgainstTarget = true;
      }
    }

    if (params.expectedRoleRecordDigestHex !== undefined) {
      if (
        !isHexString(params.expectedRoleRecordDigestHex, 32) ||
        !constantTimeEqual(
          Buffer.from(params.expectedRoleRecordDigestHex, "hex"),
          Buffer.from(cert.roleRecordDigestHex, "hex")
        )
      ) {
        failureReasons.push("Certificate roleRecordDigestHex does not match target container's current role digest");
      } else {
        pinnedAgainstTarget = true;
      }
    }

    if (failureReasons.length === 0) {
      if (pinnedAgainstTarget) {
        roleBindingValid = true;
      } else {
        roleBindingValid = false;
        roleUnpinnedOnly = true;
      }
    }
  }

  // 8. Renewal chain consistency (structural check always + linkage check if previousCert supplied)
  if (cert.certbotSequence !== undefined) {
    if (!Number.isInteger(cert.certbotSequence) || cert.certbotSequence < 1) {
      failureReasons.push("Invalid certbotSequence in certificate");
    } else if (cert.certbotSequence === 1 && cert.previousCertFingerprintHex && cert.previousCertFingerprintHex !== "") {
      failureReasons.push("Sequence 1 certificate must not carry a non-empty previousCertFingerprintHex");
    } else if (cert.certbotSequence > 1 && !isHexString(cert.previousCertFingerprintHex, 64)) {
      failureReasons.push("Renewed certificate (sequence > 1) missing valid 128-hex previousCertFingerprintHex");
    }
  }
  if (params.previousCert) {
    const prevSeq = params.previousCert.certbotSequence ?? 1;
    const currSeq = cert.certbotSequence ?? 1;
    if (
      currSeq !== prevSeq + 1 ||
      !cert.previousCertFingerprintHex ||
      !constantTimeEqual(
        Buffer.from(cert.previousCertFingerprintHex, "hex"),
        Buffer.from(params.previousCert.certFingerprintHex, "hex")
      )
    ) {
      failureReasons.push("Renewal chain sequence or previousCertFingerprintHex mismatch");
    }
  }

  const checks = {
    ecdsaP384Valid: ecdsaP384Valid && certFingerprintValid,
    hybridBindingValid,
    dualMatchValid,
    icPinValid,
    timeWindowValid,
    zkRollupSettled,
    roleBindingValid,
  };

  const hardFailure =
    !checks.ecdsaP384Valid ||
    !checks.hybridBindingValid ||
    !checks.dualMatchValid ||
    !checks.icPinValid ||
    !checks.timeWindowValid ||
    zkCheck.hardFailure ||
    (!roleBindingValid && !roleMissingOnly && !roleUnpinnedOnly) ||
    failureReasons.length > 0;

  if (hardFailure) {
    return {
      ok: false,
      valid: false,
      distributedId: canonicalExpected,
      displayAddress,
      certFingerprintHex: cert.certFingerprintHex ?? "",
      roleRecordDigestHex: cert.roleRecordDigestHex ?? "",
      containerRole: cert.containerRole ?? null,
      containerMode: cert.containerMode ?? null,
      visibility: cert.visibility ?? null,
      checks,
      lockState: "red",
      padlock: "red",
      greenFavicon: false,
      reason: failureReasons.join("; ") || "ZK-TLS verification failed",
      failClosedScope: "target-only",
      target: canonicalExpected,
    };
  }

  if (roleMissingOnly || roleUnpinnedOnly || !zkRollupSettled || nearingExpiry) {
    const amberReason = roleMissingOnly
      ? "Legacy v1 ZK-TLS cert valid but missing v2 signed container role binding"
      : roleUnpinnedOnly
        ? "ZK-TLS cert carries roleRecordDigestHex but was not pinned against target's verified current role record or digest"
        : !zkRollupSettled
          ? zkCheck.reason
          : "ZK-TLS certificate valid but expires within 7 days (renewal due)";
    return {
      ok: false,
      valid: false,
      distributedId: canonicalExpected,
      displayAddress,
      certFingerprintHex: cert.certFingerprintHex,
      roleRecordDigestHex: cert.roleRecordDigestHex ?? "",
      containerRole: cert.containerRole ?? null,
      containerMode: cert.containerMode ?? null,
      visibility: cert.visibility ?? null,
      checks,
      lockState: "amber",
      padlock: "amber",
      greenFavicon: false,
      reason: amberReason,
      failClosedScope: "target-only",
      target: canonicalExpected,
    };
  }

  return {
    ok: true,
    valid: true,
    distributedId: canonicalExpected,
    displayAddress,
    certFingerprintHex: cert.certFingerprintHex,
    roleRecordDigestHex: cert.roleRecordDigestHex ?? "",
    containerRole: cert.containerRole ?? null,
    containerMode: cert.containerMode ?? null,
    visibility: cert.visibility ?? null,
    checks,
    lockState: "green",
    padlock: "green",
    greenFavicon: true,
    reason:
      "ElysiumX² High-Level ZK-TLS v2 verified (ECDSA P-384 + Ed25519/ML-DSA-65 + dual-matched PCH + ZK rollup + signed container role)",
    failClosedScope: "target-only",
    target: canonicalExpected,
  };
}

// ---------------------------------------------------------------------------
// Atomic Persistence & Live Container Integration
// ---------------------------------------------------------------------------

export function saveDnisZkTlsBundle(params: {
  bundle: IssuedDnisZkTlsBundle;
  certOutPath: string;
  keyOutPath?: string;
}): { certPath: string; keyPath?: string } {
  const certDir = path.dirname(params.certOutPath);
  fs.mkdirSync(certDir, { recursive: true, mode: 0o755 });
  const tmpCert = `${params.certOutPath}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmpCert, JSON.stringify(params.bundle.certificate, null, 2) + "\n", { mode: 0o644 });
  fs.renameSync(tmpCert, params.certOutPath);

  let keyPath: string | undefined;
  if (params.keyOutPath) {
    const keyDir = path.dirname(params.keyOutPath);
    fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    const tmpKey = `${params.keyOutPath}.tmp.${process.pid}.${Date.now()}`;
    fs.writeFileSync(tmpKey, params.bundle.ecdsaP384PrivateKeyPem, { mode: 0o600 });
    fs.renameSync(tmpKey, params.keyOutPath);
    keyPath = params.keyOutPath;
  }
  return { certPath: params.certOutPath, keyPath };
}

export interface LiveContainerHealth {
  ok: boolean;
  service?: string;
  localAddress?: string;
  canonicalAddress?: string;
  icFingerprintHex?: string;
  containerRole?: ContainerRole;
  containerMode?: ContainerMode;
  visibility?: ContainerVisibility;
  roleVerified?: boolean;
  roleRecordDigestHex?: string;
  peerCard?: {
    canonicalAddress?: string;
    classicalPublicKeyPem?: string;
    pqcPublicKeyHex?: string;
  };
}

function assertLoopbackUrl(rawUrl: string): URL {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported container URL protocol '${parsed.protocol}'`);
  }
  const h = parsed.hostname.toLowerCase();
  if (h !== "127.0.0.1" && h !== "localhost" && h !== "::1" && h !== "[::1]") {
    throw new Error(`Container control URL must be loopback (got '${parsed.hostname}')`);
  }
  return parsed;
}

export async function fetchLiveContainerHealth(
  containerUrl: string,
  timeoutMs = 5000
): Promise<LiveContainerHealth> {
  const base = assertLoopbackUrl(containerUrl);
  const url = new URL("/health", base);
  const res = await fetch(url, {
    method: "GET",
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (res.status !== 200) {
    throw new Error(`Container /health returned HTTP ${res.status} (expected 200)`);
  }
  const body = (await res.json()) as LiveContainerHealth;
  if (!body || typeof body !== "object" || Array.isArray(body) || body.ok !== true) {
    throw new Error("Container /health did not report ok:true (fail-closed)");
  }
  return body;
}

export interface LiveVerifyNodeResponse {
  ok: boolean;
  canonicalAddress: string;
  targetScope?: string;
  failClosedScope?: string;
  containerRole?: ContainerRole | null;
  containerMode?: ContainerMode | null;
  visibility?: ContainerVisibility | null;
  steps: {
    role?: {
      passed?: boolean;
      status?: "pass" | "fail" | "blocked" | "unverified";
      evidence?: {
        roleRecordDigestHex?: string;
        containerRole?: ContainerRole;
        containerMode?: ContainerMode;
        visibility?: ContainerVisibility;
      };
    };
  };
}

export async function fetchLiveVerifyNode(
  containerUrl: string,
  address: string,
  timeoutMs = 5000
): Promise<LiveVerifyNodeResponse> {
  const base = assertLoopbackUrl(containerUrl);
  const canonical = normalizeDnisAddress(address);
  const url = new URL(`/api/verify-node?address=${encodeURIComponent(canonical)}`, base);
  const res = await fetch(url, {
    method: "GET",
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (res.status !== 200) {
    throw new Error(`Container /api/verify-node returned HTTP ${res.status} for ${canonical} (expected 200)`);
  }
  const body = (await res.json()) as Partial<LiveVerifyNodeResponse>;
  if (!body || typeof body !== "object" || Array.isArray(body) || body.ok !== true) {
    throw new Error("Container /api/verify-node did not report ok:true (fail-closed)");
  }
  if (typeof body.canonicalAddress !== "string" || body.canonicalAddress !== canonical) {
    throw new Error(
      `Container /api/verify-node missing or mismatched canonicalAddress (expected '${canonical}', got '${String(body.canonicalAddress ?? "")}') (fail-closed)`
    );
  }
  if (body.targetScope !== undefined && body.targetScope !== canonical) {
    throw new Error(
      `Container /api/verify-node mismatched targetScope (expected '${canonical}', got '${String(body.targetScope)}') (fail-closed)`
    );
  }
  if (body.failClosedScope !== undefined && body.failClosedScope !== "target-only") {
    throw new Error(
      `Container /api/verify-node invalid failClosedScope '${String(body.failClosedScope)}' (fail-closed)`
    );
  }
  if (!body.steps || typeof body.steps !== "object" || Array.isArray(body.steps)) {
    throw new Error("Container /api/verify-node missing steps object (fail-closed)");
  }
  return body as LiveVerifyNodeResponse;
}

export async function fetchLiveContainerCert(
  containerUrl: string,
  address: string,
  timeoutMs = 5000
): Promise<DnisZkTlsCertificate> {
  const base = assertLoopbackUrl(containerUrl);
  const canonical = normalizeDnisAddress(address);
  const url = new URL(`/dnis/${encodeURIComponent(canonical)}/.well-known/elysium-zktls-cert.json`, base);
  const res = await fetch(url, {
    method: "GET",
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (res.status !== 200) {
    throw new Error(`Container ZK-TLS cert endpoint returned HTTP ${res.status} for ${canonical} (expected 200)`);
  }
  const body = (await res.json()) as DnisZkTlsCertificate;
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new Error(`Container ZK-TLS cert endpoint returned malformed JSON for ${canonical} (fail-closed)`);
  }
  return body;
}

function tryReadJsonFile<T>(filePath: string): T | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, "utf8")) as T;
  } catch {
    return null;
  }
}

export interface IssueFromLiveContainerParams {
  containerUrl: string;
  /** Optional explicit address variant; if omitted, uses /health canonicalAddress */
  address?: string;
  /** Optional container state directory containing ceremony-keypair.json and container-role.json */
  stateDir?: string;
  /** Optional explicit node keypair if not reading from stateDir */
  nodeKeyPair?: DnisHybridKeyPair;
  /** Optional explicit role record if not reading from stateDir */
  roleRecord?: ContainerRoleRecord;
  /** Optional fallback role/mode/visibility if container is running v1 /health without v2 role fields */
  containerRole?: ContainerRole;
  containerMode?: ContainerMode;
  visibility?: ContainerVisibility;
  ttlDays?: number;
  timeoutMs?: number;
  certOutPath?: string;
  keyOutPath?: string;
}

export async function issueFromLiveContainer(
  params: IssueFromLiveContainerParams
): Promise<IssuedDnisZkTlsBundle> {
  const timeoutMs = params.timeoutMs ?? 5000;
  const health = await fetchLiveContainerHealth(params.containerUrl, timeoutMs);

  const healthAddrRaw = health.canonicalAddress ?? health.localAddress;
  if (!healthAddrRaw) {
    throw new Error("Container /health missing canonicalAddress/localAddress");
  }
  const healthCanonical = normalizeDnisAddress(healthAddrRaw);
  const targetCanonical = params.address ? normalizeDnisAddress(params.address) : healthCanonical;
  if (targetCanonical !== healthCanonical) {
    throw new Error(
      `Target address '${targetCanonical}' does not match live container address '${healthCanonical}' (target-only fail-closed)`
    );
  }

  if (health.roleVerified === false) {
    throw new Error(`Live container '${targetCanonical}' reported roleVerified=false (fail-closed)`);
  }

  // Load keypair & role record from stateDir if supplied
  let nodeKeyPair = params.nodeKeyPair;
  let roleRecord = params.roleRecord;
  let stateIcFingerprintHex: string | undefined;

  if (params.stateDir) {
    const kpCandidates = [
      path.join(params.stateDir, "ceremony-keypair.json"),
      path.join(params.stateDir, "keys", "ceremony-keypair.json"),
      path.join(params.stateDir, "node-keypair.json"),
      path.join(params.stateDir, "site-identity.json"),
      path.join(params.stateDir, "keys", "site-identity.json"),
    ];
    if (!nodeKeyPair) {
      for (const p of kpCandidates) {
        const raw = tryReadJsonFile<DnisHybridKeyPair & { signingKeys?: DnisHybridKeyPair }>(p);
        const candidate = raw && raw.signingKeys ? raw.signingKeys : raw;
        if (candidate && isRealMlDsa65KeyPair(candidate)) {
          nodeKeyPair = candidate;
          break;
        }
      }
    }
    if (!roleRecord) {
      const loadedRole = tryReadJsonFile<ContainerRoleRecord>(path.join(params.stateDir, "container-role.json"));
      if (loadedRole) {
        const chain = tryReadJsonFile<ContainerRoleRecord[]>(path.join(params.stateDir, "container-role-chain.json"));
        if (chain) {
          const chainCheck = verifyContainerRoleChain(chain, loadedRole, targetCanonical);
          if (!chainCheck.valid) {
            throw new Error(`Container role chain invalid in stateDir: ${chainCheck.reason}`);
          }
        }
        roleRecord = loadedRole;
      }
    }
    const ceremonyBundle = tryReadJsonFile<{ icFingerprintHex?: string; ceremony?: { icFingerprintHex?: string } }>(
      path.join(params.stateDir, "ceremony-bundle.json")
    );
    stateIcFingerprintHex = ceremonyBundle?.icFingerprintHex ?? ceremonyBundle?.ceremony?.icFingerprintHex;
  }

  // Try fetching existing container cert to reuse its IC fingerprint & settled ZK proof if present
  let existingCert: DnisZkTlsCertificate | null = null;
  try {
    existingCert = await fetchLiveContainerCert(params.containerUrl, targetCanonical, timeoutMs);
  } catch {
    existingCert = null;
  }

  if (!nodeKeyPair) {
    throw new Error(
      "Cannot issue real hybrid-bound ZK-TLS certificate without the container's Ed25519+ML-DSA-65 nodeKeyPair (pass --state-dir or nodeKeyPair)"
    );
  }

  const icFingerprintHex =
    health.icFingerprintHex ??
    stateIcFingerprintHex ??
    existingCert?.icFingerprintHex ??
    sha512Squared(
      Buffer.concat([
        Buffer.from("ElysiumX2/DNIS/IC/v1:", "utf8"),
        Buffer.from(targetCanonical, "utf8"),
        Buffer.from(nodeKeyPair.classicalPublicKeyPem, "utf8"),
        Buffer.from(nodeKeyPair.pqcPublicKeyHex, "hex"),
      ])
    ).toString("hex");

  const resolvedRole = roleRecord?.role ?? health.containerRole ?? params.containerRole;
  const resolvedMode = roleRecord?.mode ?? health.containerMode ?? params.containerMode;
  const resolvedVisibility = roleRecord?.visibility ?? health.visibility ?? params.visibility;
  const resolvedRoleDigest = roleRecord?.recordDigestHex ?? health.roleRecordDigestHex;

  if (!roleRecord && (!resolvedRole || !resolvedMode || !resolvedVisibility || !isHexString(resolvedRoleDigest, 32))) {
    throw new Error(
      "Container did not provide a verified signed container role record (need container-role.json in --state-dir or v2 /health role fields)"
    );
  }

  const bundle = issueDnisZkTlsCert({
    address: params.address ?? targetCanonical,
    icFingerprintHex,
    nodeKeyPair,
    roleRecord,
    containerRole: roleRecord ? undefined : resolvedRole,
    containerMode: roleRecord ? undefined : resolvedMode,
    visibility: roleRecord ? undefined : resolvedVisibility,
    roleRecordDigestHex: roleRecord ? undefined : resolvedRoleDigest,
    zkAcceptanceProof: existingCert?.zkAcceptanceProof,
    ttlDays: params.ttlDays,
  });

  if (params.certOutPath) {
    saveDnisZkTlsBundle({
      bundle,
      certOutPath: params.certOutPath,
      keyOutPath: params.keyOutPath,
    });
  }

  return bundle;
}
