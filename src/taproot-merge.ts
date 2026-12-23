/**
 * ElysiumX2 PQC Certbot - Taproot-style single-key ECDSA P-384 cryptographic merge (ELYSIUMX2-MERGE-V1).
 *
 * Zero external dependencies: pure JS BigInt elliptic-curve arithmetic on NIST P-384 (secp384r1)
 * plus node:crypto for hashing, randomness and standard key encoding.
 *
 * Idea (elliptic-curve key tweaking, as in Bitcoin Taproot / pay-to-contract):
 *   1. Pick a random base scalar d0, Q0 = d0*G.
 *   2. t = SHA-384("ELYSIUMX2-MERGE-V1|" + Q0 + "|" + domain + "|" + ipv4 + "|" + ipv6 + "|" + port + "|"
 *                  + SHA-256(ML-DSA-65 public key) + "|" + SHA-256(ML-KEM-768 public key)) mod n
 *   3. d_merged = (d0 + t) mod n,  Q_merged = d_merged*G = Q0 + t*G.
 *   4. d0 is zeroized and discarded; only ONE merged private key d_merged remains.
 *   5. Let's Encrypt (or a standalone self-signed leaf) signs Q_merged directly, so the certificate is a
 *      completely standard ECDSA P-384 certificate for Chrome, Safari, Firefox and Edge, while
 *      ElysiumX2 Browser can recompute Q0 + t(actual domain, IP, port, PQC keys)*G and check it equals
 *      the live TLS leaf public key.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { expandIpv6 } from "./delegation.js";

export const TAPROOT_MERGE_SCHEME = "ELYSIUMX2-MERGE-V1" as const;
export const TAPROOT_MERGE_FILENAME = "taproot-merge.json";
export const TAPROOT_MERGE_CURVE = "secp384r1" as const;

// ------------------------------------------------------------------ NIST P-384 (secp384r1) parameters (FIPS 186-4 / SEC 2)

export const P384_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn;
export const P384_A = P384_P - 3n;
export const P384_B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn;
export const P384_N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
export const P384_GX = 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n;
export const P384_GY = 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn;

/** Affine point; null represents the point at infinity. */
export interface AffinePoint {
  x: bigint;
  y: bigint;
}
export type CurvePoint = AffinePoint | null;

interface JacobianPoint {
  X: bigint;
  Y: bigint;
  Z: bigint; // Z === 0n => infinity
}

const JAC_INFINITY: JacobianPoint = { X: 1n, Y: 1n, Z: 0n };
const G_JAC: JacobianPoint = { X: P384_GX, Y: P384_GY, Z: 1n };

/** Euclidean remainder always in [0, m). */
export function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

/** Modular inverse via the extended Euclidean algorithm. */
export function modInv(a: bigint, m: bigint): bigint {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error("modular inverse does not exist");
  return mod(t, m);
}

/** Jacobian point doubling (a = -3). */
export function jacobianDouble(p: JacobianPoint): JacobianPoint {
  if (p.Z === 0n || p.Y === 0n) return JAC_INFINITY;
  const A = mod(p.X * p.X, P384_P);
  const B = mod(p.Y * p.Y, P384_P);
  const C = mod(B * B, P384_P);
  let D = mod(p.X + B, P384_P);
  D = mod(D * D, P384_P);
  D = mod(D - A - C, P384_P);
  D = mod(2n * D, P384_P);
  // a = -3: E = 3*X^2 + a*Z^4 = 3*(X - Z^2)*(X + Z^2)
  const ZZ = mod(p.Z * p.Z, P384_P);
  const E = mod(3n * mod(p.X - ZZ, P384_P) * mod(p.X + ZZ, P384_P), P384_P);
  const F = mod(E * E, P384_P);
  const X3 = mod(F - 2n * D, P384_P);
  const Y3 = mod(E * mod(D - X3, P384_P) - 8n * C, P384_P);
  const Z3 = mod(2n * p.Y * p.Z, P384_P);
  return { X: X3, Y: Y3, Z: Z3 };
}

/** Jacobian point addition (handles doubling, negation and infinity). */
export function jacobianAdd(p: JacobianPoint, q: JacobianPoint): JacobianPoint {
  if (p.Z === 0n) return q;
  if (q.Z === 0n) return p;
  const Z1Z1 = mod(p.Z * p.Z, P384_P);
  const Z2Z2 = mod(q.Z * q.Z, P384_P);
  const U1 = mod(p.X * Z2Z2, P384_P);
  const U2 = mod(q.X * Z1Z1, P384_P);
  const S1 = mod(p.Y * q.Z * Z2Z2, P384_P);
  const S2 = mod(q.Y * p.Z * Z1Z1, P384_P);
  if (U1 === U2) {
    if (S1 !== S2) return JAC_INFINITY; // p == -q
    return jacobianDouble(p);
  }
  const H = mod(U2 - U1, P384_P);
  const I = mod(4n * H * H, P384_P);
  const J = mod(H * I, P384_P);
  const Rr = mod(2n * mod(S2 - S1, P384_P), P384_P);
  const V = mod(U1 * I, P384_P);
  const X3 = mod(Rr * Rr - J - 2n * V, P384_P);
  const Y3 = mod(Rr * mod(V - X3, P384_P) - 2n * S1 * J, P384_P);
  const Z3 = mod(mod(mod(p.Z + q.Z, P384_P) ** 2n - Z1Z1 - Z2Z2, P384_P) * H, P384_P);
  return { X: X3, Y: Y3, Z: Z3 };
}

function toAffine(p: JacobianPoint): CurvePoint {
  if (p.Z === 0n) return null;
  const zInv = modInv(p.Z, P384_P);
  const zInv2 = mod(zInv * zInv, P384_P);
  return { x: mod(p.X * zInv2, P384_P), y: mod(p.Y * zInv2 * zInv, P384_P) };
}

function toJacobian(p: CurvePoint): JacobianPoint {
  return p === null ? JAC_INFINITY : { X: p.x, Y: p.y, Z: 1n };
}

/** Scalar multiplication k*P (double-and-add). */
export function scalarMultiply(k: bigint, point: CurvePoint = { x: P384_GX, y: P384_GY }): CurvePoint {
  const kk = mod(k, P384_N);
  let acc = JAC_INFINITY;
  const base = toJacobian(point);
  for (let i = 383; i >= 0; i--) {
    acc = jacobianDouble(acc);
    if ((kk >> BigInt(i)) & 1n) acc = jacobianAdd(acc, base);
  }
  return toAffine(acc);
}

export function pointAdd(p: CurvePoint, q: CurvePoint): CurvePoint {
  return toAffine(jacobianAdd(toJacobian(p), toJacobian(q)));
}

export function isOnCurve(x: bigint, y: bigint): boolean {
  if (x < 0n || x >= P384_P || y < 0n || y >= P384_P) return false;
  const lhs = mod(y * y, P384_P);
  const rhs = mod(x * x * x + P384_A * x + P384_B, P384_P);
  return lhs === rhs;
}

export function pointsEqual(p: CurvePoint, q: CurvePoint): boolean {
  if (p === null || q === null) return p === q;
  return p.x === q.x && p.y === q.y;
}

function bigIntTo48(v: bigint): Buffer {
  const hex = v.toString(16).padStart(96, "0");
  if (hex.length > 96) throw new Error("value does not fit in 48 bytes");
  return Buffer.from(hex, "hex");
}

/** Uncompressed SEC1 encoding: 04 || X(48B) || Y(48B) = 97 bytes, lowercase hex (194 chars). */
export function encodeUncompressedPoint(p: CurvePoint): string {
  if (p === null) throw new Error("cannot encode the point at infinity");
  return "04" + bigIntTo48(p.x).toString("hex") + bigIntTo48(p.y).toString("hex");
}

/** Decode an uncompressed SEC1 point (97 bytes / 194 hex chars); throws if malformed, not on curve or infinity. */
export function decodeUncompressedPoint(hexStr: string): AffinePoint {
  const h = String(hexStr ?? "").trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{194}$/.test(h) || !h.startsWith("04")) throw new Error("public key must be an uncompressed SEC1 P-384 point (04 || X || Y, 194 hex chars)");
  const x = BigInt("0x" + h.slice(2, 98));
  const y = BigInt("0x" + h.slice(98, 194));
  if (!isOnCurve(x, y)) throw new Error("public key point is not on NIST P-384");
  return { x, y };
}

/**
 * Extract the uncompressed SEC1 P-384 public key (lowercase hex) from a KeyObject
 * (public key, private key, or an X509Certificate's publicKey).
 */
export function p384UncompressedFromKey(key: crypto.KeyObject): string {
  const pub = key.type === "public" ? key : crypto.createPublicKey(key);
  const jwk = pub.export({ format: "jwk" }) as { kty?: string; crv?: string; x?: string; y?: string };
  if (jwk.kty !== "EC" || jwk.crv !== "P-384" || !jwk.x || !jwk.y) throw new Error("key is not an ECDSA P-384 (secp384r1) key");
  const x = Buffer.from(jwk.x, "base64url");
  const y = Buffer.from(jwk.y, "base64url");
  if (x.length !== 48 || y.length !== 48) throw new Error("unexpected P-384 coordinate length");
  const hex = "04" + x.toString("hex") + y.toString("hex");
  decodeUncompressedPoint(hex);
  return hex;
}

/** Extract the uncompressed SEC1 P-384 public key of the leaf certificate in a PEM certificate / full chain. */
export function p384UncompressedFromCertificate(certPem: string): string {
  const leaf = certPem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/)?.[0];
  if (!leaf) throw new Error("no PEM certificate found");
  return p384UncompressedFromKey(new crypto.X509Certificate(leaf).publicKey);
}

// ------------------------------------------------------------------ canonical binding + tweak

export interface TaprootMergeBindingInput {
  domain: string;
  ipv4?: string | null;
  ipv6?: string | null;
  port: number | string;
  pqcMldsa65PubSha256: string;
  pqcMlkem768PubSha256: string;
}

export interface CanonicalTaprootBinding {
  domain: string;
  ipv4: string;
  ipv6: string;
  port: string;
  pqcMldsa65PubSha256: string;
  pqcMlkem768PubSha256: string;
}

export function normalizeMergeDomain(domain: string): string {
  return String(domain ?? "").trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
}

export function canonicalMergeIpv4(ipv4?: string | null): string {
  const s = String(ipv4 ?? "").trim();
  if (!s) return "";
  const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m || m.slice(1).some((o) => Number(o) > 255)) throw new Error("invalid IPv4 address for Taproot merge: " + s);
  return m.slice(1).map((o) => String(Number(o))).join(".");
}

/** Canonical expanded RFC 4291 8-group 4-hex lowercase IPv6 (reuses the repo IPv6 expander), or "". */
export function canonicalMergeIpv6(ipv6?: string | null): string {
  const s = String(ipv6 ?? "").trim();
  if (!s) return "";
  const groups = expandIpv6(s);
  if (!groups) throw new Error("invalid IPv6 address for Taproot merge: " + s);
  return groups.join(":");
}

export function canonicalMergePort(port: number | string): string {
  const s = String(port ?? "").trim();
  if (!/^\d{1,5}$/.test(s)) throw new Error("invalid port for Taproot merge: " + s);
  const n = Number(s);
  if (n < 1 || n > 65535) throw new Error("port out of range for Taproot merge: " + s);
  return String(n);
}

function canonicalSha256Hex(h: string, label: string): string {
  const s = String(h ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(s)) throw new Error(label + " must be a 64-char lowercase hex SHA-256 digest");
  return s;
}

export function canonicalizeTaprootBinding(input: TaprootMergeBindingInput): CanonicalTaprootBinding {
  const domain = normalizeMergeDomain(input.domain);
  if (!domain) throw new Error("domain is required for Taproot merge");
  return {
    domain,
    ipv4: canonicalMergeIpv4(input.ipv4),
    ipv6: canonicalMergeIpv6(input.ipv6),
    port: canonicalMergePort(input.port),
    pqcMldsa65PubSha256: canonicalSha256Hex(input.pqcMldsa65PubSha256, "pqcMldsa65PubSha256"),
    pqcMlkem768PubSha256: canonicalSha256Hex(input.pqcMlkem768PubSha256, "pqcMlkem768PubSha256"),
  };
}

/** SHA-256 (lowercase hex) of raw post-quantum public key bytes. */
export function pqcPublicKeySha256Hex(publicKey: Uint8Array | Buffer | string): string {
  const bytes = typeof publicKey === "string" ? Buffer.from(publicKey, /^[0-9a-fA-F]+$/.test(publicKey) && publicKey.length % 2 === 0 ? "hex" : "base64") : Buffer.from(publicKey);
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

export function buildTaprootMergeTranscript(q0Hex: string, b: CanonicalTaprootBinding): string {
  return [TAPROOT_MERGE_SCHEME, q0Hex.toLowerCase(), b.domain, b.ipv4, b.ipv6, b.port, b.pqcMldsa65PubSha256, b.pqcMlkem768PubSha256].join("|");
}

export interface TaprootTweak {
  transcript: string;
  tweakSha384Hex: string;
  t: bigint;
}

/** Compute the tweak scalar t from Q0 and the canonical binding. Throws if t === 0. */
export function computeTaprootTweak(q0Hex: string, binding: TaprootMergeBindingInput): TaprootTweak {
  const b = canonicalizeTaprootBinding(binding);
  const transcript = buildTaprootMergeTranscript(q0Hex, b);
  const h = crypto.createHash("sha384").update(transcript, "utf8").digest();
  const t = BigInt("0x" + h.toString("hex")) % P384_N;
  if (t === 0n) throw new Error("Taproot merge tweak is zero; regenerate the base key");
  return { transcript, tweakSha384Hex: h.toString("hex"), t };
}

// ------------------------------------------------------------------ public metadata

export interface TaprootMergeMetadata {
  scheme: typeof TAPROOT_MERGE_SCHEME;
  curve: typeof TAPROOT_MERGE_CURVE;
  base_public_key_q0_hex: string;
  merged_public_key_q_hex: string;
  bound_domain: string;
  bound_ipv4: string;
  bound_ipv6: string;
  bound_port: number;
  pqc_mldsa65_pub_sha256: string;
  pqc_mlkem768_pub_sha256: string;
  tweak_sha384_hex: string;
  /** Informational: the base private scalar d0 was zeroized and discarded right after the merge. */
  base_private_key_burned: true;
  created_at?: string;
}

export interface TaprootMergedKeypair {
  /** Standard PKCS#8 PEM ("-----BEGIN PRIVATE KEY-----") of the single merged ECDSA P-384 private key. */
  privateKeyPem: string;
  /** Standard SPKI PEM public key of Q_merged. */
  publicKeyPem: string;
  metadata: TaprootMergeMetadata;
}

function randomBaseScalar(): { d0: bigint; buf: Buffer } {
  for (;;) {
    const buf = crypto.randomBytes(48);
    const d0 = BigInt("0x" + buf.toString("hex"));
    if (d0 >= 1n && d0 < P384_N) return { d0, buf };
    buf.fill(0);
  }
}

function scalarToBuf(v: bigint): Buffer {
  return bigIntTo48(v);
}

/**
 * Generate ONE single merged ECDSA P-384 private key whose public key Q_merged = Q0 + t*G
 * commits to the domain, IP, port and post-quantum public keys. The base scalar d0 is zeroized
 * immediately after the merge and is never returned or written anywhere.
 */
export function generateTaprootMergedP384Key(binding: TaprootMergeBindingInput): TaprootMergedKeypair {
  const b = canonicalizeTaprootBinding(binding);
  for (let attempt = 0; attempt < 16; attempt++) {
    const { d0: d0Init, buf } = randomBaseScalar();
    let d0 = d0Init;
    let dMerged = 0n;
    try {
      const Q0 = scalarMultiply(d0);
      const q0Hex = encodeUncompressedPoint(Q0);
      let tweak: TaprootTweak;
      try {
        tweak = computeTaprootTweak(q0Hex, b);
      } catch {
        continue; // t === 0: retry with a fresh base key
      }
      dMerged = mod(d0 + tweak.t, P384_N);
      if (dMerged === 0n) continue;
      const Qm = scalarMultiply(dMerged);
      const QtG = scalarMultiply(tweak.t);
      const expected = pointAdd(Q0, QtG);
      if (!pointsEqual(Qm, expected) || Qm === null) throw new Error("Taproot merge self-check failed: Q_merged != Q0 + t*G");
      const qmHex = encodeUncompressedPoint(Qm);
      const dBuf = scalarToBuf(dMerged);
      const jwk = {
        kty: "EC",
        crv: "P-384",
        d: dBuf.toString("base64url"),
        x: bigIntTo48((Qm as AffinePoint).x).toString("base64url"),
        y: bigIntTo48((Qm as AffinePoint).y).toString("base64url"),
      };
      dBuf.fill(0);
      const priv = crypto.createPrivateKey({ key: jwk, format: "jwk" });
      jwk.d = "";
      const privateKeyPem = priv.export({ type: "pkcs8", format: "pem" }) as string;
      const publicKeyPem = crypto.createPublicKey(priv).export({ type: "spki", format: "pem" }) as string;
      // Round-trip verification through node:crypto
      const reloaded = crypto.createPrivateKey(privateKeyPem);
      if (p384UncompressedFromKey(reloaded) !== qmHex) throw new Error("merged private key PEM round-trip mismatch");
      if (p384UncompressedFromKey(crypto.createPublicKey(publicKeyPem)) !== qmHex) throw new Error("merged public key PEM round-trip mismatch");
      if (!privateKeyPem.startsWith("-----BEGIN PRIVATE KEY-----")) throw new Error("merged private key is not PKCS#8 PEM");
      return {
        privateKeyPem,
        publicKeyPem,
        metadata: {
          scheme: TAPROOT_MERGE_SCHEME,
          curve: TAPROOT_MERGE_CURVE,
          base_public_key_q0_hex: q0Hex,
          merged_public_key_q_hex: qmHex,
          bound_domain: b.domain,
          bound_ipv4: b.ipv4,
          bound_ipv6: b.ipv6,
          bound_port: Number(b.port),
          pqc_mldsa65_pub_sha256: b.pqcMldsa65PubSha256,
          pqc_mlkem768_pub_sha256: b.pqcMlkem768PubSha256,
          tweak_sha384_hex: tweak.tweakSha384Hex,
          base_private_key_burned: true,
          created_at: new Date().toISOString(),
        },
      };
    } finally {
      // Burn the unfettered base scalar d0 (and the random buffer) - never written to disk, never returned.
      buf.fill(0);
      d0 = 0n;
      dMerged = 0n;
    }
  }
  throw new Error("Taproot merge failed after repeated retries");
}

/**
 * Build metadata for a PRE-MERGED private key supplied by the caller, given its Q0. The merged key's
 * public key must equal Q0 + t*G for the binding, otherwise this throws.
 */
export function describeTaprootMergedKey(mergedPrivateKeyPem: string, q0Hex: string, binding: TaprootMergeBindingInput): TaprootMergeMetadata {
  const b = canonicalizeTaprootBinding(binding);
  const priv = crypto.createPrivateKey(mergedPrivateKeyPem);
  const qmHex = p384UncompressedFromKey(priv);
  const Q0 = decodeUncompressedPoint(q0Hex);
  const tweak = computeTaprootTweak(encodeUncompressedPoint(Q0), b);
  const expected = pointAdd(Q0, scalarMultiply(tweak.t));
  if (encodeUncompressedPoint(expected) !== qmHex) throw new Error("pre-merged private key does not satisfy Q_merged = Q0 + t*G for this binding");
  return {
    scheme: TAPROOT_MERGE_SCHEME,
    curve: TAPROOT_MERGE_CURVE,
    base_public_key_q0_hex: encodeUncompressedPoint(Q0),
    merged_public_key_q_hex: qmHex,
    bound_domain: b.domain,
    bound_ipv4: b.ipv4,
    bound_ipv6: b.ipv6,
    bound_port: Number(b.port),
    pqc_mldsa65_pub_sha256: b.pqcMldsa65PubSha256,
    pqc_mlkem768_pub_sha256: b.pqcMlkem768PubSha256,
    tweak_sha384_hex: tweak.tweakSha384Hex,
    base_private_key_burned: true,
    created_at: new Date().toISOString(),
  };
}

// ------------------------------------------------------------------ verification

export interface TaprootMergeObserved {
  /** Live TLS leaf certificate's ECDSA P-384 uncompressed public key (hex), extracted from the handshake. */
  liveLeafPubKeyHex: string;
  domain: string;
  ipv4?: string | null;
  ipv6?: string | null;
  port: number | string;
  /** SHA-256 hex of the ML-DSA-65 public key actually served by the endpoint. */
  pqcMldsa65PubSha256: string;
  /** SHA-256 hex of the ML-KEM-768 public key actually served by the endpoint. */
  pqcMlkem768PubSha256: string;
}

export interface TaprootMergeVerifyResult {
  valid: boolean;
  reason?: string;
  expected_public_key_hex?: string;
  live_public_key_hex?: string;
}

/**
 * Verify the curve equation Q0 + t(actual domain, IP, port, PQC keys)*G == live TLS leaf public key.
 * Fails closed on any malformed input or mismatch.
 */
export function verifyTaprootMerge(metadata: Partial<TaprootMergeMetadata> | null | undefined, observed: TaprootMergeObserved): TaprootMergeVerifyResult {
  try {
    if (!metadata || typeof metadata !== "object") return { valid: false, reason: "no taproot_merge metadata" };
    if (metadata.scheme !== TAPROOT_MERGE_SCHEME) return { valid: false, reason: "unsupported taproot_merge scheme" };
    let Q0: AffinePoint;
    let live: AffinePoint;
    try {
      Q0 = decodeUncompressedPoint(String(metadata.base_public_key_q0_hex ?? ""));
    } catch (e) {
      return { valid: false, reason: "invalid base public key Q0: " + (e as Error).message };
    }
    try {
      live = decodeUncompressedPoint(String(observed.liveLeafPubKeyHex ?? ""));
    } catch (e) {
      return { valid: false, reason: "invalid live TLS leaf public key: " + (e as Error).message };
    }
    let mergedMeta: AffinePoint;
    try {
      mergedMeta = decodeUncompressedPoint(String(metadata.merged_public_key_q_hex ?? ""));
    } catch (e) {
      return { valid: false, reason: "invalid merged public key in metadata: " + (e as Error).message };
    }
    const q0Hex = encodeUncompressedPoint(Q0);
    // Recompute t from the ACTUAL observed connection + PQC keys.
    const actual = canonicalizeTaprootBinding({
      domain: observed.domain,
      ipv4: observed.ipv4,
      ipv6: observed.ipv6,
      port: observed.port,
      pqcMldsa65PubSha256: observed.pqcMldsa65PubSha256,
      pqcMlkem768PubSha256: observed.pqcMlkem768PubSha256,
    });
    const tweak = computeTaprootTweak(q0Hex, actual);
    const expected = pointAdd(Q0, scalarMultiply(tweak.t));
    const expectedHex = encodeUncompressedPoint(expected);
    const liveHex = encodeUncompressedPoint(live);
    if (expectedHex !== liveHex) {
      return {
        valid: false,
        reason: "curve check failed: Q0 + t(domain, IP, port, PQC keys)*G does not equal the live TLS leaf public key (domain/IP/port/PQC mismatch or tampered key)",
        expected_public_key_hex: expectedHex,
        live_public_key_hex: liveHex,
      };
    }
    if (encodeUncompressedPoint(mergedMeta) !== liveHex) {
      return { valid: false, reason: "metadata merged public key does not match the live TLS leaf public key", expected_public_key_hex: expectedHex, live_public_key_hex: liveHex };
    }
    // The metadata's recorded tweak must equal the tweak for its own recorded binding, which must be the observed one.
    const recorded = canonicalizeTaprootBinding({
      domain: String(metadata.bound_domain ?? ""),
      ipv4: metadata.bound_ipv4 ?? "",
      ipv6: metadata.bound_ipv6 ?? "",
      port: metadata.bound_port ?? "",
      pqcMldsa65PubSha256: String(metadata.pqc_mldsa65_pub_sha256 ?? ""),
      pqcMlkem768PubSha256: String(metadata.pqc_mlkem768_pub_sha256 ?? ""),
    });
    const recordedTweak = computeTaprootTweak(q0Hex, recorded);
    if (String(metadata.tweak_sha384_hex ?? "").toLowerCase() !== recordedTweak.tweakSha384Hex) {
      return { valid: false, reason: "metadata tweak_sha384_hex does not match the recorded binding" };
    }
    if (recordedTweak.tweakSha384Hex !== tweak.tweakSha384Hex) {
      return { valid: false, reason: "metadata binding does not match the observed connection" };
    }
    return { valid: true, expected_public_key_hex: expectedHex, live_public_key_hex: liveHex };
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

// ------------------------------------------------------------------ metadata file helpers

export function isTaprootMergeMetadata(o: unknown): o is TaprootMergeMetadata {
  if (!o || typeof o !== "object") return false;
  const m = o as Record<string, unknown>;
  return (
    m.scheme === TAPROOT_MERGE_SCHEME &&
    typeof m.base_public_key_q0_hex === "string" &&
    typeof m.merged_public_key_q_hex === "string" &&
    typeof m.bound_domain === "string"
  );
}

export function writeTaprootMergeMetadata(dir: string, metadata: TaprootMergeMetadata): string {
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, TAPROOT_MERGE_FILENAME);
  const tmp = file + ".tmp-" + crypto.randomBytes(4).toString("hex");
  fs.writeFileSync(tmp, JSON.stringify(metadata, null, 2) + "\n", { mode: 0o644 });
  fs.renameSync(tmp, file);
  fs.chmodSync(file, 0o644);
  return file;
}

export function readTaprootMergeMetadata(file: string): TaprootMergeMetadata | null {
  try {
    if (!fs.existsSync(file)) return null;
    const o = JSON.parse(fs.readFileSync(file, "utf8"));
    return isTaprootMergeMetadata(o) ? o : null;
  } catch {
    return null;
  }
}

/**
 * Find the taproot-merge.json that belongs to a certificate: next to the certificate file first,
 * then in the wrapper state directory. Returns null when the server does not use the merge
 * (reverse-compatible default).
 */
export function findTaprootMergeForCert(certPath: string, stateDir?: string): { metadata: TaprootMergeMetadata; file: string } | null {
  const candidates = [path.join(path.dirname(path.resolve(certPath)), TAPROOT_MERGE_FILENAME)];
  if (stateDir) candidates.push(path.join(stateDir, TAPROOT_MERGE_FILENAME));
  for (const f of candidates) {
    const m = readTaprootMergeMetadata(f);
    if (m) return { metadata: m, file: f };
  }
  return null;
}

export interface TaprootCoherenceResult {
  ok: boolean;
  present: boolean;
  metadata?: TaprootMergeMetadata;
  metadataFile?: string;
  reason?: string;
}

/**
 * Pre-activation coherence gate: verifies that taproot-merge.json's bound PQC hashes match
 * the final server-keyring.json public keys so browsers never see a "taproot PQC key mismatch".
 */
export function checkTaprootKeyringCoherence(
  stateDir: string,
  keyring: { mlDsaPublic: Uint8Array; mlKemPublic: Uint8Array },
  certPath?: string,
): TaprootCoherenceResult {
  const found = certPath
    ? findTaprootMergeForCert(certPath, stateDir)
    : (() => {
        const f = path.join(stateDir, TAPROOT_MERGE_FILENAME);
        const m = readTaprootMergeMetadata(f);
        return m ? { metadata: m, file: f } : null;
      })();
  if (!found) {
    return { ok: true, present: false };
  }
  const actualDsa = crypto.createHash("sha256").update(keyring.mlDsaPublic).digest("hex").toLowerCase();
  const actualKem = crypto.createHash("sha256").update(keyring.mlKemPublic).digest("hex").toLowerCase();
  const expectedDsa = String(found.metadata.pqc_mldsa65_pub_sha256 ?? "").toLowerCase();
  const expectedKem = String(found.metadata.pqc_mlkem768_pub_sha256 ?? "").toLowerCase();
  if (actualDsa !== expectedDsa || actualKem !== expectedKem) {
    return {
      ok: false,
      present: true,
      metadata: found.metadata,
      metadataFile: found.file,
      reason:
        "taproot PQC key mismatch: taproot-merge.json (" +
        found.file +
        ") hashes do not match server-keyring.json (ML-DSA-65 " +
        (actualDsa === expectedDsa ? "match" : "MISMATCH") +
        ", ML-KEM " +
        (actualKem === expectedKem ? "match" : "MISMATCH") +
        "). Re-issue the Taproot leaf certificate with the same KEM suite before activating.",
    };
  }
  return { ok: true, present: true, metadata: found.metadata, metadataFile: found.file };
}

/**
 * Warn if Taproot's bound domain or IP differs from signed subdomains (e.g. www.) or bound firewall IPs.
 */
export function checkTaprootSubdomainBindingWarnings(
  metadata: TaprootMergeMetadata,
  allowedHosts: string[],
  boundIps: string[],
): string[] {
  const warnings: string[] = [];
  const boundDomain = String(metadata.bound_domain ?? "").trim().toLowerCase().replace(/\.$/, "");
  const extraHosts = allowedHosts
    .map((h) => h.trim().toLowerCase().replace(/\.$/, ""))
    .filter((h) => h && h !== boundDomain);
  if (extraHosts.length > 0) {
    warnings.push(
      `Taproot merge binds strictly to domain "${boundDomain}", but the Endpoint Firewall also authorizes additional hostname(s): ${extraHosts.join(", ")}. Visitors connecting via those hostnames will see a Taproot domain-binding mismatch unless each hostname has its own Taproot leaf certificate.`,
    );
  }
  const boundV4 = String(metadata.bound_ipv4 ?? "").trim();
  const boundV6 = String(metadata.bound_ipv6 ?? "").trim().toLowerCase();
  const normIps = boundIps.map((ip) => ip.trim().toLowerCase()).filter((ip) => ip && !ip.includes("/"));
  if (boundV4 && normIps.length > 0 && !normIps.includes(boundV4.toLowerCase())) {
    warnings.push(
      `Taproot merge binds to IPv4 "${boundV4}", which is not in the Endpoint Firewall bound IPs (${normIps.join(", ")}).`,
    );
  }
  if (boundV6 && normIps.length > 0 && !normIps.includes(boundV6)) {
    warnings.push(
      `Taproot merge binds to IPv6 "${boundV6}", which is not in the Endpoint Firewall bound IPs (${normIps.join(", ")}).`,
    );
  }
  return warnings;
}
