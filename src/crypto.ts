import fs from "node:fs";
import path from "node:path";
import tls from "node:tls";
import { gcm } from "@noble/ciphers/aes.js";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem1024, ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { slh_dsa_shake_128s } from "@noble/post-quantum/slh-dsa.js";
import { concat, fromBase64, hex, sha3, toBase64, uint64be, utf8, zeroize } from "./bytes.js";
import { generateZkWitness } from "./delegation.js";

export const PROTOCOL_ID = "elysiumx2-pqc-v1";
export const LABEL_SESS = "ELYSIUMX2-SESS-V1";
export const LABEL_COOKIE = "ELYSIUMX2-COOKIE-V1";
export const LABEL_SYNC = "ELYSIUMX2-SYNC-V1";
export const LABEL_SERVER_WRAP = "ELYSIUMX2-SERVER-WRAP-V1";
export const TLS_EXPORTER_LABEL = "EXPORTER-ElysiumX2-PQC-V1";

export type KemSuite = "ML-KEM-768" | "ML-KEM-1024";
export type AeadSuite = "AES-256-GCM" | "ChaCha20-Poly1305";
export type SyncState = "INIT" | "ACTIVE" | "DROP_DETECTED" | "RESYNC" | "FAIL_CLOSED";

export interface ServerKeyring {
  kemSuite: KemSuite;
  mlKemPublic: Uint8Array;
  mlKemSecret: Uint8Array;
  mlDsaPublic: Uint8Array;
  mlDsaSecret: Uint8Array;
  slhDsaPublic: Uint8Array;
  slhDsaSecret: Uint8Array;
  zkSecretScalar: Uint8Array;
  zkPubY: Uint8Array;
  createdAt: string;
}

export interface BrowserKeyring {
  kemSuite: KemSuite;
  mlDsaPublic: Uint8Array;
  mlDsaSecret: Uint8Array;
  slhDsaPublic: Uint8Array;
  slhDsaSecret: Uint8Array;
}

export interface HybridSecrets {
  prk: Uint8Array;
  kSess: Uint8Array;
  kCookie: Uint8Array;
  kSync: Uint8Array;
}

export interface SealedBox {
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

export interface SyncSnapshot {
  state: SyncState;
  nTx: number;
  nRx: number;
  window: number;
  dropStartedAt: number | null;
  failReason: string | null;
}

function getKem(suite: KemSuite) {
  return suite === "ML-KEM-1024" ? ml_kem1024 : ml_kem768;
}

export function generateServerKeyring(kemSuite: KemSuite = "ML-KEM-768"): ServerKeyring {
  const kem = getKem(kemSuite).keygen();
  const dsa = ml_dsa65.keygen();
  const slh = slh_dsa_shake_128s.keygen();
  const zk = generateZkWitness();
  return {
    kemSuite,
    mlKemPublic: kem.publicKey,
    mlKemSecret: kem.secretKey,
    mlDsaPublic: dsa.publicKey,
    mlDsaSecret: dsa.secretKey,
    slhDsaPublic: slh.publicKey,
    slhDsaSecret: slh.secretKey,
    zkSecretScalar: zk.zkSecretScalar,
    zkPubY: zk.zkPubY,
    createdAt: new Date().toISOString(),
  };
}

export function generateBrowserKeyring(kemSuite: KemSuite = "ML-KEM-768"): BrowserKeyring {
  const dsa = ml_dsa65.keygen();
  const slh = slh_dsa_shake_128s.keygen();
  return {
    kemSuite,
    mlDsaPublic: dsa.publicKey,
    mlDsaSecret: dsa.secretKey,
    slhDsaPublic: slh.publicKey,
    slhDsaSecret: slh.secretKey,
  };
}

interface StoredKeyringJson {
  version: 1 | 2;
  kemSuite: KemSuite;
  mlKemPublic: string;
  mlKemSecret: string;
  mlDsaPublic: string;
  mlDsaSecret: string;
  slhDsaPublic: string;
  slhDsaSecret: string;
  zkSecretScalar?: string;
  zkPubY?: string;
  createdAt: string;
}

/** Persist an in-RAM generated child keyring to stateDir (used by Phase 7 activation so the child key is created only after Gate 1). */
export function persistServerKeyring(stateDir: string, keyring: ServerKeyring): string {
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const keyPath = path.join(stateDir, "server-keyring.json");
  const serialized: StoredKeyringJson = {
    version: 2,
    kemSuite: keyring.kemSuite,
    mlKemPublic: toBase64(keyring.mlKemPublic),
    mlKemSecret: toBase64(keyring.mlKemSecret),
    mlDsaPublic: toBase64(keyring.mlDsaPublic),
    mlDsaSecret: toBase64(keyring.mlDsaSecret),
    slhDsaPublic: toBase64(keyring.slhDsaPublic),
    slhDsaSecret: toBase64(keyring.slhDsaSecret),
    zkSecretScalar: toBase64(keyring.zkSecretScalar),
    zkPubY: toBase64(keyring.zkPubY),
    createdAt: keyring.createdAt,
  };
  fs.writeFileSync(keyPath, JSON.stringify(serialized, null, 2) + "\n", { mode: 0o600 });
  return keyPath;
}


export function readExistingKeyringSuite(stateDir: string): KemSuite | null {
  const keyPath = path.join(stateDir, "server-keyring.json");
  if (!fs.existsSync(keyPath)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(keyPath, "utf8")) as { kemSuite?: string };
    return raw.kemSuite === "ML-KEM-1024" || raw.kemSuite === "ML-KEM-768" ? raw.kemSuite : null;
  } catch {
    return null;
  }
}

export function loadOrCreateServerKeyring(
  stateDir: string,
  kemSuite: KemSuite = "ML-KEM-768",
  options?: { allowRegenerate?: boolean },
): { keyring: ServerKeyring; keyPath: string; created: boolean } {
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const keyPath = path.join(stateDir, "server-keyring.json");
  if (fs.existsSync(keyPath)) {
    const raw = JSON.parse(fs.readFileSync(keyPath, "utf8")) as StoredKeyringJson;
    if (raw.kemSuite === kemSuite) {
      let zkSecretScalar: Uint8Array;
      let zkPubY: Uint8Array;
      if (raw.zkSecretScalar && raw.zkPubY) {
        zkSecretScalar = fromBase64(raw.zkSecretScalar);
        zkPubY = fromBase64(raw.zkPubY);
      } else {
        const zk = generateZkWitness();
        zkSecretScalar = zk.zkSecretScalar;
        zkPubY = zk.zkPubY;
        raw.version = 2;
        raw.zkSecretScalar = toBase64(zkSecretScalar);
        raw.zkPubY = toBase64(zkPubY);
        fs.writeFileSync(keyPath, JSON.stringify(raw, null, 2) + "\n", { mode: 0o600 });
      }
      return {
        keyring: {
          kemSuite: raw.kemSuite,
          mlKemPublic: fromBase64(raw.mlKemPublic),
          mlKemSecret: fromBase64(raw.mlKemSecret),
          mlDsaPublic: fromBase64(raw.mlDsaPublic),
          mlDsaSecret: fromBase64(raw.mlDsaSecret),
          slhDsaPublic: fromBase64(raw.slhDsaPublic),
          slhDsaSecret: fromBase64(raw.slhDsaSecret),
          zkSecretScalar,
          zkPubY,
          createdAt: raw.createdAt,
        },
        keyPath,
        created: false,
      };
    }
    if (!options?.allowRegenerate) {
      throw new Error(
        `Server keyring KEM suite mismatch in ${keyPath}: existing keyring is ${raw.kemSuite} but ${kemSuite} was requested. Refusing to silently overwrite existing keyring (pass allowRegenerate: true only if you intend to replace the keyring and re-sign Taproot/delegation bindings).`,
      );
    }
  }
  const keyring = generateServerKeyring(kemSuite);
  const serialized: StoredKeyringJson = {
    version: 2,
    kemSuite: keyring.kemSuite,
    mlKemPublic: toBase64(keyring.mlKemPublic),
    mlKemSecret: toBase64(keyring.mlKemSecret),
    mlDsaPublic: toBase64(keyring.mlDsaPublic),
    mlDsaSecret: toBase64(keyring.mlDsaSecret),
    slhDsaPublic: toBase64(keyring.slhDsaPublic),
    slhDsaSecret: toBase64(keyring.slhDsaSecret),
    zkSecretScalar: toBase64(keyring.zkSecretScalar),
    zkPubY: toBase64(keyring.zkPubY),
    createdAt: keyring.createdAt,
  };
  fs.writeFileSync(keyPath, JSON.stringify(serialized, null, 2) + "\n", { mode: 0o600 });
  try {
    fs.chmodSync(keyPath, 0o600);
  } catch {
    // Best effort on non-POSIX filesystems
  }
  return { keyring, keyPath, created: true };
}

export function zeroizeServerKeyring(keyring: ServerKeyring): void {
  zeroize(keyring.mlKemSecret, keyring.mlDsaSecret, keyring.slhDsaSecret, keyring.zkSecretScalar);
}

export function zeroizeHybridSecrets(secrets: HybridSecrets | null | undefined): void {
  if (!secrets) return;
  zeroize(secrets.prk, secrets.kSess, secrets.kCookie, secrets.kSync);
}

export function kemEncapsulate(suite: KemSuite, publicKey: Uint8Array): { ciphertext: Uint8Array; sharedSecret: Uint8Array } {
  const res = getKem(suite).encapsulate(publicKey);
  return { ciphertext: res.cipherText, sharedSecret: res.sharedSecret };
}

export function kemDecapsulate(suite: KemSuite, secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  return getKem(suite).decapsulate(ciphertext, secretKey);
}

/** SHA3-256(pk_TLS || ml_kem_pk || "ELYSIUMX2-SERVER-WRAP-V1") */
export function serverWrapDigest(pkTls: Uint8Array, mlKemPk: Uint8Array): Uint8Array {
  return sha3(concat(pkTls, mlKemPk, utf8(LABEL_SERVER_WRAP)));
}

/** binding_sig = ML-DSA-65.Sign(sk_srv_dsa, SHA3-256(pk_TLS || ml_kem_pk || "ELYSIUMX2-SERVER-WRAP-V1")) */
export function signServerWrapBinding(keyring: ServerKeyring, pkTls: Uint8Array): Uint8Array {
  return ml_dsa65.sign(serverWrapDigest(pkTls, keyring.mlKemPublic), keyring.mlDsaSecret);
}

export function verifyServerWrapBinding(
  mlDsaPk: Uint8Array,
  pkTls: Uint8Array,
  mlKemPk: Uint8Array,
  bindingSig: Uint8Array,
): boolean {
  if (bindingSig.length !== 3309) return false;
  try {
    return ml_dsa65.verify(bindingSig, serverWrapDigest(pkTls, mlKemPk), mlDsaPk);
  } catch {
    return false;
  }
}

export const LABEL_SERVER_HANDSHAKE_V2 = "ELYSIUMX2-SERVER-HS-V2";

export interface ServerHandshakeSignedFields {
  sidHex: string;
  pkTlsSha3Hex: string;
  aead: string;
  ssTlsMode: string;
  directionalNonces: boolean;
  serverX25519PubB64?: string;
  window: number;
}

/**
 * Canonical digest covering all negotiated handshake response fields (N10):
 * SHA3-256("ELYSIUMX2-SERVER-HS-V2|" + sid + "|" + pk_tls_sha3_256 + "|" + aead + "|" + ss_tls_mode + "|" + (directional_nonces ? "1" : "0") + "|" + (server_x25519_pub ?? "") + "|" + window)
 */
export function serverHandshakeDigest(fields: ServerHandshakeSignedFields): Uint8Array {
  const canonical = [
    LABEL_SERVER_HANDSHAKE_V2,
    fields.sidHex.toLowerCase(),
    fields.pkTlsSha3Hex.toLowerCase(),
    fields.aead,
    fields.ssTlsMode,
    fields.directionalNonces ? "1" : "0",
    fields.serverX25519PubB64 ?? "",
    String(fields.window),
  ].join("|");
  return sha3(utf8(canonical));
}

/** server_hs_sig = ML-DSA-65.Sign(sk_srv_dsa, serverHandshakeDigest(fields)) */
export function signServerHandshakeFields(
  keyring: ServerKeyring,
  fields: ServerHandshakeSignedFields,
): Uint8Array {
  return ml_dsa65.sign(serverHandshakeDigest(fields), keyring.mlDsaSecret);
}

export function verifyServerHandshakeFields(
  mlDsaPk: Uint8Array,
  fields: ServerHandshakeSignedFields,
  sig: Uint8Array,
): boolean {
  if (sig.length !== 3309) return false;
  try {
    return ml_dsa65.verify(sig, serverHandshakeDigest(fields), mlDsaPk);
  } catch {
    return false;
  }
}

/** SHA3-256(pk_TLS || sid) */
export function browserBindingDigest(pkTls: Uint8Array, sid: Uint8Array): Uint8Array {
  return sha3(concat(pkTls, sid));
}

/** sigma_br = ML-DSA-65.Sign(sk_br, SHA3-256(pk_TLS || sid)) */
export function signBrowserBinding(mlDsaSecret: Uint8Array, pkTls: Uint8Array, sid: Uint8Array): Uint8Array {
  return ml_dsa65.sign(browserBindingDigest(pkTls, sid), mlDsaSecret);
}

export function verifyBrowserBinding(
  mlDsaPublic: Uint8Array,
  pkTls: Uint8Array,
  sid: Uint8Array,
  sigmaBr: Uint8Array,
): boolean {
  if (sigmaBr.length !== 3309) return false;
  try {
    return ml_dsa65.verify(sigmaBr, browserBindingDigest(pkTls, sid), mlDsaPublic);
  } catch {
    return false;
  }
}

export function signBrowserBackup(slhDsaSecret: Uint8Array, pkTls: Uint8Array, sid: Uint8Array): Uint8Array {
  return slh_dsa_shake_128s.sign(browserBindingDigest(pkTls, sid), slhDsaSecret);
}

export function verifyBrowserBackup(
  slhDsaPublic: Uint8Array,
  pkTls: Uint8Array,
  sid: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    return slh_dsa_shake_128s.verify(signature, browserBindingDigest(pkTls, sid), slhDsaPublic);
  } catch {
    return false;
  }
}

/**
 * Derive hybrid session subkeys matching ElysiumX²:
 * PRK = HKDF-SHA3-256-Extract(salt=sid, IKM=ss_PQC || ss_TLS || H(pk_TLS) || H(sigma_br))
 * K_sess   = HKDF-SHA3-256-Expand(PRK, "ELYSIUMX2-SESS-V1", 32)
 * K_cookie = HKDF-SHA3-256-Expand(PRK, "ELYSIUMX2-COOKIE-V1", 32)
 * K_sync   = HKDF-SHA3-256-Expand(PRK, "ELYSIUMX2-SYNC-V1", 32)
 */
export function deriveHybridKeys(input: {
  sid: Uint8Array;
  ssPqc: Uint8Array;
  ssTls: Uint8Array;
  pkTls: Uint8Array;
  sigmaBr: Uint8Array;
  endpointContext?: Uint8Array;
}): HybridSecrets {
  const ikm = input.endpointContext
    ? concat(input.ssPqc, input.ssTls, sha3(input.pkTls), sha3(input.sigmaBr), input.endpointContext)
    : concat(input.ssPqc, input.ssTls, sha3(input.pkTls), sha3(input.sigmaBr));
  const prk = extract(sha3_256, ikm, input.sid);
  const out: HybridSecrets = {
    prk,
    kSess: expand(sha3_256, prk, utf8(LABEL_SESS), 32),
    kCookie: expand(sha3_256, prk, utf8(LABEL_COOKIE), 32),
    kSync: expand(sha3_256, prk, utf8(LABEL_SYNC), 32),
  };
  zeroize(ikm);
  return out;
}

/** Derive ss_TLS from an active TLS socket via RFC 5705 exporter, falling back deterministically for reverse-proxy or legacy TLS contexts. */
export function deriveSsTls(socket: tls.TLSSocket | null | undefined, pkTls: Uint8Array, sid: Uint8Array): Uint8Array {
  if (socket && typeof socket.exportKeyingMaterial === "function" && socket.encrypted) {
    try {
      const exported = socket.exportKeyingMaterial(32, TLS_EXPORTER_LABEL, Buffer.from(sid));
      if (exported && exported.length === 32) {
        return new Uint8Array(exported);
      }
    } catch {
      // Fall through to deterministic pk_TLS binding when TLS exporter is unavailable (e.g. legacy TLS or HTTP proxy hop)
    }
  }
  return sha3(concat(utf8("ELYSIUMX2-TLS-BIND-V1"), pkTls, sid));
}

export function envelopeNonce(kSess: Uint8Array, n: number | bigint, direction: "c2s" | "s2c" = "c2s"): Uint8Array {
  const dirLabel = direction === "s2c" ? "ENV-NONCE-S2C" : "ENV-NONCE";
  return expand(sha3_256, kSess, concat(utf8(dirLabel), uint64be(n)), 12);
}

export function tunnelAad(pkTls: Uint8Array, sid: Uint8Array, n: number | bigint): Uint8Array {
  return concat(sha3(pkTls), sid, uint64be(n));
}

export function syncMac(kSync: Uint8Array, sid: Uint8Array, nLast: number | bigint, pkTls: Uint8Array): Uint8Array {
  return hmac(sha3_256, kSync, concat(sid, uint64be(nLast), sha3(pkTls)));
}

export function aeadSeal(
  alg: AeadSuite,
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): SealedBox {
  const sealed =
    alg === "AES-256-GCM"
      ? gcm(key, nonce, aad).encrypt(plaintext)
      : chacha20poly1305(key, nonce, aad).encrypt(plaintext);
  if (sealed.length < 16) throw new Error("AEAD output shorter than tag");
  return {
    ciphertext: sealed.slice(0, sealed.length - 16),
    tag: sealed.slice(sealed.length - 16),
  };
}

export function aeadOpen(
  alg: AeadSuite,
  key: Uint8Array,
  nonce: Uint8Array,
  sealed: SealedBox,
  aad: Uint8Array,
): Uint8Array | null {
  try {
    const joined = concat(sealed.ciphertext, sealed.tag);
    const cipher =
      alg === "AES-256-GCM"
        ? gcm(key, nonce, aad)
        : chacha20poly1305(key, nonce, aad);
    return cipher.decrypt(joined);
  } catch {
    return null;
  }
}

export class SyncMachine {
  state: SyncState = "INIT";
  nTx = 0;
  nRx = 0;
  readonly window: number;
  readonly tMaxMs: number;
  dropStartedAt: number | null = null;
  failReason: string | null = null;

  constructor(window = 64, tMaxMs = 15_000) {
    this.window = window;
    this.tMaxMs = tMaxMs;
  }

  snapshot(): SyncSnapshot {
    return {
      state: this.state,
      nTx: this.nTx,
      nRx: this.nRx,
      window: this.window,
      dropStartedAt: this.dropStartedAt,
      failReason: this.failReason,
    };
  }

  handshakeOk(): void {
    this.assertOpen();
    if (this.state !== "INIT") throw new Error("handshake is only valid from INIT");
    this.nTx = 0;
    this.nRx = 0;
    this.state = "ACTIVE";
  }

  nextTx(): number {
    this.assertOpen();
    if (this.state !== "ACTIVE") throw new Error("cannot transmit outside ACTIVE");
    this.nTx += 1;
    return this.nTx;
  }

  /** Accept(n_i) iff n_i > n_rx and n_i <= n_rx + W and the AEAD tag verified. */
  accept(n: number, tagValid: boolean, now = Date.now()): "accepted" | "drop" | "fail" {
    if (this.state === "FAIL_CLOSED") return "fail";
    if (!Number.isInteger(n) || n <= 0) {
      this.failClosed("invalid sequence number");
      return "fail";
    }
    if (!tagValid) {
      this.failClosed("invalid AEAD tag");
      return "fail";
    }
    if (n <= this.nRx) {
      this.failClosed("replay detected");
      return "fail";
    }
    if (this.state === "DROP_DETECTED") this.tick(now);
    if (this.snapshot().state === "FAIL_CLOSED") return "fail";
    if (n > this.nRx + this.window) {
      this.detectDrop(now);
      return "drop";
    }
    if (this.state === "INIT") {
      this.failClosed("tunnel frame before handshake");
      return "fail";
    }
    this.nRx = n;
    this.state = "ACTIVE";
    this.dropStartedAt = null;
    return "accepted";
  }

  detectDrop(now = Date.now()): void {
    this.assertOpen();
    this.state = "DROP_DETECTED";
    if (this.dropStartedAt == null) this.dropStartedAt = now;
  }

  linkRestored(now = Date.now()): void {
    this.assertOpen();
    this.tick(now);
    if (this.state === "FAIL_CLOSED") return;
    if (this.state !== "DROP_DETECTED") throw new Error("linkRestored only valid from DROP_DETECTED");
    this.state = "RESYNC";
  }

  resync(nLast: number, macValid: boolean, now = Date.now()): boolean {
    if (this.state === "FAIL_CLOSED") return false;
    this.tick(now);
    if (this.snapshot().state === "FAIL_CLOSED") return false;
    if (this.state !== "RESYNC" && this.state !== "DROP_DETECTED") {
      this.failClosed("resync outside recovery");
      return false;
    }
    if (!macValid || !Number.isInteger(nLast) || nLast < this.nRx) {
      this.failClosed(!macValid ? "invalid sync MAC" : "resync replay");
      return false;
    }
    this.nRx = nLast;
    this.nTx = Math.max(this.nTx, nLast);
    this.state = "ACTIVE";
    this.dropStartedAt = null;
    return true;
  }

  certMismatch(): void {
    this.failClosed("certificate mismatch");
  }

  tick(now = Date.now()): void {
    if (this.state === "FAIL_CLOSED") return;
    if (
      (this.state === "DROP_DETECTED" || this.state === "RESYNC") &&
      this.dropStartedAt != null &&
      now - this.dropStartedAt >= this.tMaxMs
    ) {
      this.failClosed("resync timeout");
    }
  }

  failClosed(reason: string): void {
    this.state = "FAIL_CLOSED";
    this.failReason = reason;
  }

  private assertOpen(): void {
    if (this.state === "FAIL_CLOSED") throw new Error("session is fail-closed");
  }
}

export function keyFingerprint(publicKey: Uint8Array): string {
  return hex(sha3(publicKey)).slice(0, 32);
}
