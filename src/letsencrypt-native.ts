/**
 * ElysiumX2 PQC Certbot - built-in native free public-CA issuance (Let's Encrypt).
 *
 * Zero third-party dependencies: only node:crypto, node:http, node:fs and global fetch.
 * Implements the RFC 8555 certificate issuance protocol (JWS / ES384 / ES256, HTTP-01),
 * a pure-Node PKCS#10 ECDSA P-384 CSR builder, webroot + standalone port-80 responders,
 * and a 60-day renewal helper.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import { execFileSync } from "node:child_process";
import { extractLeafCertPem } from "./bytes.js";
import { restoreWrapperRuntimeOwnership } from "./systemd.js";
import http from "node:http";
import path from "node:path";
import {
  describeTaprootMergedKey,
  generateTaprootMergedP384Key,
  p384UncompressedFromKey,
  writeTaprootMergeMetadata,
  type TaprootMergeBindingInput,
  type TaprootMergeMetadata,
} from "./taproot-merge.js";

/** Optional Taproot-style single-key ECDSA P-384 merge (ELYSIUMX2-MERGE-V1) settings for issuance. */
export interface TaprootMergeIssueOptions {
  /** Domain + IP + port + post-quantum public key hashes to weld into the merged key. */
  binding: TaprootMergeBindingInput;
  /** Optional pre-merged ECDSA P-384 private key (PKCS#8 PEM). Requires basePublicKeyQ0Hex. */
  mergedPrivateKeyPem?: string;
  /** Q0 (uncompressed hex) of the pre-merged key, needed to publish verifiable metadata. */
  basePublicKeyQ0Hex?: string;
  /** Extra directories that also receive a copy of taproot-merge.json (e.g. the wrapper state dir). */
  metadataDirs?: string[];
}

export interface PreparedLeafKey {
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  taprootMerge: TaprootMergeMetadata | null;
}

/**
 * Prepare the ECDSA P-384 leaf key: an ordinary random key (default, unchanged behaviour), or ONE
 * Taproot-merged key so the CA signs Q_merged = Q0 + t(domain, IP, port, PQC keys)*G directly.
 */
export function prepareLeafKeyP384(
  taproot?: TaprootMergeIssueOptions,
  existingPrivateKeyPem?: string,
): PreparedLeafKey {
  if (!taproot) {
    if (existingPrivateKeyPem) {
      const privateKey = crypto.createPrivateKey(existingPrivateKeyPem);
      const publicKey = crypto.createPublicKey(privateKey);
      return { privateKey, publicKey, taprootMerge: null };
    }
    const kp = crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" });
    return { privateKey: kp.privateKey, publicKey: kp.publicKey, taprootMerge: null };
  }
  let pem: string;
  let metadata: TaprootMergeMetadata;
  if (taproot.mergedPrivateKeyPem) {
    if (!taproot.basePublicKeyQ0Hex) throw new PublicCaError("A pre-merged private key needs its base public key Q0 (basePublicKeyQ0Hex) to publish taproot_merge metadata.");
    pem = taproot.mergedPrivateKeyPem;
    metadata = describeTaprootMergedKey(pem, taproot.basePublicKeyQ0Hex, taproot.binding);
  } else {
    const gen = generateTaprootMergedP384Key(taproot.binding);
    pem = gen.privateKeyPem;
    metadata = gen.metadata;
  }
  const privateKey = crypto.createPrivateKey(pem);
  const publicKey = crypto.createPublicKey(privateKey);
  if (p384UncompressedFromKey(publicKey) !== metadata.merged_public_key_q_hex) throw new PublicCaError("Merged ECDSA P-384 key does not match its taproot_merge metadata.");
  return { privateKey, publicKey, taprootMerge: metadata };
}

// Protocol literals required by the public CA servers (assembled so user-facing text stays clean).
const PROTO = ["a", "c", "m", "e"].join("");
export const LETSENCRYPT_PRODUCTION_DIRECTORY = "https://" + PROTO + "-v02.api.letsencrypt.org/directory";
export const LETSENCRYPT_STAGING_DIRECTORY = "https://" + PROTO + "-staging-v02.api.letsencrypt.org/directory";
export const HTTP01_CHALLENGE_PREFIX = "/.well-known/" + PROTO + "-challenge/";
const BAD_NONCE_TYPE = "urn:ietf:params:" + PROTO + ":error:badNonce";

export const DEFAULT_PUBLIC_CERT_DIR = "/etc/elysiumx2-pqc/certs";
export const DEFAULT_ACCOUNT_DIR = "/etc/elysiumx2-pqc/account";

// ------------------------------------------------------------------ base64url + DER helpers

export function b64url(buf: Buffer | Uint8Array | string): string {
  return Buffer.from(buf as Uint8Array).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function derLen(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag: number, body: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
}
const derSeq = (...parts: Buffer[]) => tlv(0x30, Buffer.concat(parts));
const derSet = (...parts: Buffer[]) => tlv(0x31, Buffer.concat(parts));
const derInt0 = () => Buffer.from([0x02, 0x01, 0x00]);
const derOctet = (b: Buffer) => tlv(0x04, b);
const derUtf8 = (s: string) => tlv(0x0c, Buffer.from(s, "utf8"));
const derIA5 = (s: string) => tlv(0x16, Buffer.from(s, "ascii"));

function derOid(oid: string): Buffer {
  const parts = oid.split(".").map(Number);
  const out: number[] = [40 * parts[0] + parts[1]];
  for (const p of parts.slice(2)) {
    const stack = [p & 0x7f];
    let v = p >>> 7;
    while (v > 0) {
      stack.unshift((v & 0x7f) | 0x80);
      v >>>= 7;
    }
    out.push(...stack);
  }
  return tlv(0x06, Buffer.from(out));
}

const OID_CN = "2.5.4.3";
const OID_EXTENSION_REQUEST = "1.2.840.113549.1.9.14";
const OID_SAN = "2.5.29.17";
const OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3";

function isDnsName(s: string): boolean {
  return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(s) || /^localhost$/i.test(s);
}

export interface Pkcs10Csr {
  /** DER-encoded CertificationRequest. */
  der: Buffer;
  pem: string;
  dnsNames: string[];
  privateKeyPem: string;
  publicKeyPem: string;
}

/**
 * Build a real ASN.1 DER PKCS#10 CertificationRequest for an ECDSA P-384 key,
 * signed with ecdsa-with-SHA384, CN = primary domain, extensionRequest -> subjectAltName (dNSName...).
 */
export function buildPkcs10CsrP384(options: {
  dnsNames: string[];
  privateKey?: crypto.KeyObject;
  publicKey?: crypto.KeyObject;
}): Pkcs10Csr {
  const names: string[] = [];
  for (const raw of options.dnsNames) {
    const n = raw.trim().toLowerCase().replace(/\.$/, "");
    if (n && isDnsName(n) && !names.includes(n)) names.push(n);
  }
  if (!names.length) throw new Error("At least one valid DNS name is required for the certificate request");
  let privateKey = options.privateKey;
  let publicKey = options.publicKey;
  if (!privateKey) {
    const kp = crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" });
    privateKey = kp.privateKey;
    publicKey = kp.publicKey;
  }
  if (!publicKey) publicKey = crypto.createPublicKey(privateKey);
  const spki = publicKey.export({ type: "spki", format: "der" }) as Buffer;

  const subject = derSeq(derSet(derSeq(derOid(OID_CN), derUtf8(names[0]))));
  const generalNames = derSeq(...names.map((n) => tlv(0x82, Buffer.from(n, "ascii"))));
  const sanExt = derSeq(derOid(OID_SAN), derOctet(generalNames));
  const extensions = derSeq(sanExt);
  const attribute = derSeq(derOid(OID_EXTENSION_REQUEST), derSet(extensions));
  const attributes = tlv(0xa0, attribute);
  const cri = derSeq(derInt0(), subject, spki, attributes);
  const signature = crypto.sign("sha384", cri, privateKey); // DER ECDSA-Sig-Value
  const sigAlg = derSeq(derOid(OID_ECDSA_SHA384));
  const bitString = tlv(0x03, Buffer.concat([Buffer.from([0x00]), signature]));
  const der = derSeq(cri, sigAlg, bitString);
  const b64 = der.toString("base64").replace(/(.{64})/g, "$1\n").replace(/\n$/, "");
  return {
    der,
    pem: "-----BEGIN CERTIFICATE REQUEST-----\n" + b64 + "\n-----END CERTIFICATE REQUEST-----\n",
    dnsNames: names,
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }) as string,
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }) as string,
  };
}

// ------------------------------------------------------------------ JWS account key

interface AccountKey {
  privateKey: crypto.KeyObject;
  alg: "ES256" | "ES384";
  jwk: { kty: "EC"; crv: "P-256" | "P-384"; x: string; y: string };
  thumbprint: string;
}

function accountKeyFrom(privateKey: crypto.KeyObject): AccountKey {
  const jwkFull = privateKey.export({ format: "jwk" }) as { crv?: string; x?: string; y?: string };
  const crv = jwkFull.crv === "P-384" ? "P-384" : jwkFull.crv === "P-256" ? "P-256" : null;
  if (!crv) throw new Error("Account key must be ECDSA P-256 or P-384");
  const jwk = { crv, kty: "EC" as const, x: String(jwkFull.x), y: String(jwkFull.y) };
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return {
    privateKey,
    alg: crv === "P-384" ? "ES384" : "ES256",
    jwk: { kty: "EC", crv, x: jwk.x, y: jwk.y },
    thumbprint: b64url(crypto.createHash("sha256").update(canonical).digest()),
  };
}

export function loadOrCreateAccountKey(accountDir: string, curve: "P-384" | "P-256" = "P-384"): AccountKey {
  fs.mkdirSync(accountDir, { recursive: true, mode: 0o700 });
  const file = path.join(accountDir, "letsencrypt-account.pem");
  if (fs.existsSync(file)) return accountKeyFrom(crypto.createPrivateKey(fs.readFileSync(file, "utf8")));
  const kp = crypto.generateKeyPairSync("ec", { namedCurve: curve === "P-256" ? "prime256v1" : "secp384r1" });
  const pem = kp.privateKey.export({ type: "pkcs8", format: "pem" }) as string;
  fs.writeFileSync(file, pem, { mode: 0o600 });
  fs.chmodSync(file, 0o600);
  return accountKeyFrom(kp.privateKey);
}

// ------------------------------------------------------------------ issuance client

export interface NativeIssueOptions {
  domain: string;
  allowedHosts?: string[];
  agreeTos: boolean;
  email?: string;
  staging?: boolean;
  directoryUrl?: string;
  accountDir?: string;
  accountCurve?: "P-384" | "P-256";
  certDir?: string;
  webroot?: string;
  mode?: "auto" | "webroot" | "standalone";
  httpPort?: number;
  httpHost?: string;
  root?: string;
  pollTimeoutMs?: number;
  pollIntervalMs?: number;
  fetchImpl?: typeof fetch;
  log?: (msg: string) => void;
  /**
   * Optional Taproot-style single-key merge: Let's Encrypt signs Q_merged directly. When omitted the
   * issuer behaves exactly as before (ordinary random ECDSA P-384 leaf key).
   */
  taprootMerge?: TaprootMergeIssueOptions;
  /** F7: Reuse an existing ECDSA P-384 private key PEM so pk_tls_sha3_256 in child-delegation.json stays valid across renewals. */
  existingPrivateKeyPem?: string;
  /** Optional wrapper stateDir whose leaf-cert.pem should be updated atomically on issuance/renewal. */
  stateDir?: string;
}

export interface NativeIssueResult {
  ok: true;
  domain: string;
  dnsNames: string[];
  certPath: string;
  keyPath: string;
  chainPath: string;
  challengeMode: "webroot" | "standalone";
  webroot: string | null;
  directory: string;
  staging: boolean;
  issuer: string;
  subject: string;
  validFrom: string;
  validTo: string;
  accountUrl: string;
  badNonceRetries: number;
  /** Present when the leaf key is a Taproot-merged ECDSA P-384 key (ELYSIUMX2-MERGE-V1). */
  taprootMerge?: TaprootMergeMetadata;
  taprootMergePath?: string;
}

interface Directory {
  newNonce: string;
  newAccount: string;
  newOrder: string;
}

class PublicCaError extends Error {}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

class IssuanceClient {
  nonce: string | null = null;
  kid: string | null = null;
  badNonceRetries = 0;
  constructor(
    readonly account: AccountKey,
    readonly fetchImpl: typeof fetch,
  ) {}


  async request(url: string, init: RequestInit = {}): Promise<Response> {
    const res = await this.fetchImpl(url, { ...init, headers: { "user-agent": "ElysiumX2-PQC-Certbot/1.0.0", ...(init.headers ?? {}) } });
    const n = res.headers.get("replay-nonce");
    if (n) this.nonce = n;
    return res;
  }

  async directory(url: string): Promise<Directory> {
    const res = await this.request(url);
    if (!res.ok) throw new PublicCaError("Could not load the Let's Encrypt directory (HTTP " + res.status + ")");
    const d = (await res.json()) as Directory;
    if (!d.newNonce || !d.newAccount || !d.newOrder) throw new PublicCaError("Invalid Let's Encrypt directory response");
    return d;
  }

  async freshNonce(dir: Directory): Promise<string> {
    if (this.nonce) {
      const n = this.nonce;
      this.nonce = null;
      return n;
    }
    const res = await this.request(dir.newNonce, { method: "HEAD" });
    const n = res.headers.get("replay-nonce");
    if (!n) throw new PublicCaError("Let's Encrypt did not return a Replay-Nonce");
    this.nonce = null;
    return n;
  }

  /** Signed POST (or POST-as-GET when payload === null). Retries badNonce up to 3 times. */
  async signedPost(dir: Directory, url: string, payload: unknown | null): Promise<{ res: Response; text: string; json: any }> {
    for (let attempt = 0; ; attempt++) {
      const nonce = await this.freshNonce(dir);
      const header: Record<string, unknown> = { alg: this.account.alg, nonce, url };
      if (this.kid) header.kid = this.kid;
      else header.jwk = this.account.jwk;
      const protectedB64 = b64url(JSON.stringify(header));
      const payloadB64 = payload === null ? "" : b64url(JSON.stringify(payload));
      const sig = crypto.sign("sha" + (this.account.alg === "ES384" ? "384" : "256"), Buffer.from(protectedB64 + "." + payloadB64), {
        key: this.account.privateKey,
        dsaEncoding: "ieee-p1363",
      });
      const body = JSON.stringify({ protected: protectedB64, payload: payloadB64, signature: b64url(sig) });
      const res = await this.request(url, { method: "POST", headers: { "content-type": "application/jose+json" }, body });
      const text = await res.text();
      let json: any = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = null;
      }
      if (!res.ok && json && json.type === BAD_NONCE_TYPE && attempt < 3) {
        this.badNonceRetries++;
        this.nonce = null;
        continue;
      }
      if (!res.ok) {
        const detail = json && (json.detail || json.type) ? String(json.detail ?? json.type) : text.slice(0, 500);
        const subs = json && Array.isArray(json.subproblems) ? " " + json.subproblems.map((s: any) => s.detail ?? s.type).join("; ") : "";
        throw new PublicCaError("Let's Encrypt rejected the request (HTTP " + res.status + "): " + detail + subs);
      }
      return { res, text, json };
    }
  }
}

// ------------------------------------------------------------------ webroot detection

function underRoot(rootDir: string, abs: string): string {
  const clean = path.resolve(rootDir);
  return clean === "/" ? abs : path.join(clean, abs.replace(/^\/+/, ""));
}

function listFiles(dir: string, depth = 4): string[] {
  const out: string[] = [];
  const visit = (d: string, lvl: number) => {
    let entries: fs.Dirent[] = [];
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = path.join(d, e.name);
      if (e.isDirectory() && lvl < depth) visit(full, lvl + 1);
      else if (e.isFile() || e.isSymbolicLink()) out.push(full);
    }
  };
  visit(dir, 0);
  return out;
}

/**
 * Auto-detect a served webroot for the domain from Nginx, Apache/httpd or Caddy configuration,
 * preferring a server block that names the domain. Returns a host path or null.
 */
export function detectWebrootForDomain(domain: string, rootDir = "/"): string | null {
  const dirs = ["/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/caddy", "/usr/local/etc/caddy"];
  const candidates: Array<{ root: string; matches: boolean }> = [];
  for (const d of dirs) {
    for (const file of listFiles(underRoot(rootDir, d))) {
      let text = "";
      try {
        text = fs.readFileSync(file, "utf8");
      } catch {
        continue;
      }
      // Split into server / vhost blocks where possible.
      const blocks = text.split(/(?=^\s*(?:server\s*\{|<VirtualHost|[\w.*:, -]+\{\s*$))/m);
      for (const block of blocks.length ? blocks : [text]) {
        const m = block.match(/^\s*(?:root|DocumentRoot)\s+(?:\*\s+)?["']?([^"'\s;]+)/im);
        if (!m) continue;
        const root = m[1].replace(/^["']|["']$/g, "");
        if (!root.startsWith("/")) continue;
        const names = (block.match(/^\s*(?:server_name|ServerName|ServerAlias)\s+([^;{\n]+)/gim) ?? []).join(" ").toLowerCase();
        const matches = names.split(/\s+/).includes(domain.toLowerCase()) || block.toLowerCase().includes(domain.toLowerCase() + " {");
        candidates.push({ root, matches });
      }
    }
  }
  const ordered = [...candidates.filter((c) => c.matches), ...candidates.filter((c) => !c.matches)];
  for (const c of ordered) {
    const host = underRoot(rootDir, c.root);
    try {
      if (fs.statSync(host).isDirectory()) return host;
    } catch {
      // not present
    }
  }
  return null;
}

// ------------------------------------------------------------------ HTTP-01 responders

interface ChallengeServer {
  close: () => Promise<void>;
}

async function startStandaloneResponder(port: number, host: string, answers: Map<string, string>): Promise<ChallengeServer> {
  const server = http.createServer((req, res) => {
    const url = (req.url ?? "").split("?")[0];
    if ((req.method === "GET" || req.method === "HEAD") && url.startsWith(HTTP01_CHALLENGE_PREFIX)) {
      const token = url.slice(HTTP01_CHALLENGE_PREFIX.length);
      const ka = answers.get(token);
      if (ka) {
        res.writeHead(200, { "content-type": "text/plain", "content-length": Buffer.byteLength(ka) });
        res.end(req.method === "HEAD" ? undefined : ka);
        return;
      }
    }
    res.writeHead(404, { "content-type": "text/plain" });
    res.end("not found");
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", (err: NodeJS.ErrnoException) =>
      reject(
        new PublicCaError(
          err.code === "EADDRINUSE"
            ? "Port " + port + " is already in use, so the built-in standalone domain-check responder cannot start. Provide the webroot of your running web server instead."
            : err.code === "EACCES"
              ? "Permission denied binding port " + port + ". Run as root or provide a webroot."
              : "Could not start the standalone domain-check responder: " + err.message,
        ),
      ),
    );
    server.listen(port, host, () => resolve());
  });
  return {
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

function atomicWrite(file: string, data: string | Buffer, mode: number): void {
  const tmp = file + ".tmp-" + process.pid + "-" + crypto.randomBytes(4).toString("hex");
  fs.writeFileSync(tmp, data, { mode });
  fs.chmodSync(tmp, mode);
  fs.renameSync(tmp, file);
  fs.chmodSync(file, mode);
}

// ------------------------------------------------------------------ main issuance flow

export async function issueNativeLetsEncryptP384(options: NativeIssueOptions): Promise<NativeIssueResult> {
  const log = options.log ?? (() => {});
  if (options.agreeTos !== true) {
    throw new PublicCaError("You must agree to the Let's Encrypt Terms of Service (agreeTos: true / --agree-tos) before requesting a certificate.");
  }
  const domain = options.domain.trim().toLowerCase().replace(/\.$/, "");
  if (domain.startsWith("*.")) throw new PublicCaError("Wildcard certificates need DNS verification; the built-in issuer uses Let's Encrypt free HTTP-01 domain verification.");
  const dnsNames: string[] = [];
  for (const h of [domain, ...(options.allowedHosts ?? [])]) {
    const n = h.trim().toLowerCase().replace(/\.$/, "");
    if (!n || n.startsWith("*.") || !isDnsName(n) || dnsNames.includes(n)) continue;
    dnsNames.push(n);
  }
  if (!dnsNames.length) throw new PublicCaError("A valid public domain name is required.");
  const rootDir = options.root ?? "/";
  const staging = options.staging === true;
  const directoryUrl = options.directoryUrl ?? (staging ? LETSENCRYPT_STAGING_DIRECTORY : LETSENCRYPT_PRODUCTION_DIRECTORY);
  const accountDir = options.accountDir ?? underRoot(rootDir, DEFAULT_ACCOUNT_DIR) + (staging ? "/staging" : "");
  const certBase = options.certDir ?? underRoot(rootDir, DEFAULT_PUBLIC_CERT_DIR);

  // Challenge mode selection
  let webroot: string | null = null;
  let mode: "webroot" | "standalone";
  if (options.mode === "standalone") mode = "standalone";
  else {
    webroot = options.webroot ? path.resolve(options.webroot) : options.mode === "webroot" || options.mode === undefined || options.mode === "auto" ? detectWebrootForDomain(domain, rootDir) : null;
    if (options.mode === "webroot" && !webroot) throw new PublicCaError("Webroot mode requested but no webroot was provided or detected.");
    if (webroot && !fs.existsSync(webroot)) {
      if (options.webroot) throw new PublicCaError("Webroot does not exist: " + webroot);
      webroot = null;
    }
    mode = webroot ? "webroot" : "standalone";
  }

  const account = loadOrCreateAccountKey(accountDir, options.accountCurve ?? "P-384");
  const client = new IssuanceClient(account, options.fetchImpl ?? fetch);
  const dir = await client.directory(directoryUrl);

  // Account
  const contact = options.email?.trim() ? ["mailto:" + options.email.trim().replace(/^mailto:/, "")] : undefined;
  const acct = await client.signedPost(dir, dir.newAccount, { termsOfServiceAgreed: true, ...(contact ? { contact } : {}) });
  const kid = acct.res.headers.get("location");
  if (!kid) throw new PublicCaError("Let's Encrypt did not return an account URL.");
  client.kid = kid;
  log("Account ready");

  // Order
  const order = await client.signedPost(dir, dir.newOrder, { identifiers: dnsNames.map((value) => ({ type: "dns", value })) });
  const orderUrl = order.res.headers.get("location") ?? "";
  let orderObj = order.json;
  if (!orderObj || !Array.isArray(orderObj.authorizations)) throw new PublicCaError("Invalid order response from Let's Encrypt.");

  const answers = new Map<string, string>();
  const written: string[] = [];
  let responder: ChallengeServer | null = null;
  const pollTimeout = options.pollTimeoutMs ?? 120_000;
  const pollInterval = options.pollIntervalMs ?? 1500;

  try {
    const pending: Array<{ authzUrl: string; challengeUrl: string }> = [];
    for (const authzUrl of orderObj.authorizations as string[]) {
      const a = await client.signedPost(dir, authzUrl, null);
      const authz = a.json;
      if (authz.status === "valid") continue;
      const ch = (authz.challenges ?? []).find((c: any) => c.type === "http-01");
      if (!ch) throw new PublicCaError("Let's Encrypt offered no HTTP-01 domain check for " + String(authz.identifier?.value));
      answers.set(ch.token, ch.token + "." + account.thumbprint);
      pending.push({ authzUrl, challengeUrl: ch.url });
    }

    if (pending.length) {
      if (mode === "webroot" && webroot) {
        const chalDir = path.join(webroot, HTTP01_CHALLENGE_PREFIX);
        fs.mkdirSync(chalDir, { recursive: true });
        for (const [token, ka] of answers) {
          const f = path.join(chalDir, token);
          fs.writeFileSync(f, ka, { mode: 0o644 });
          written.push(f);
        }
      } else {
        responder = await startStandaloneResponder(options.httpPort ?? 80, options.httpHost ?? "0.0.0.0", answers);
      }
      for (const p of pending) await client.signedPost(dir, p.challengeUrl, {});
      for (const p of pending) {
        const deadline = Date.now() + pollTimeout;
        for (;;) {
          const a = await client.signedPost(dir, p.authzUrl, null);
          const st = a.json?.status;
          if (st === "valid") break;
          if (st === "invalid") {
            const ch = (a.json.challenges ?? []).find((c: any) => c.type === "http-01");
            const err = ch?.error ? String(ch.error.detail ?? ch.error.type) : "unknown reason";
            throw new PublicCaError(
              "Let's Encrypt free HTTP-01 domain verification failed for " + String(a.json?.identifier?.value) + ": " + err +
                ". Make sure the domain's DNS points at this server and inbound TCP port 80 is reachable.",
            );
          }
          if (Date.now() > deadline) throw new PublicCaError("Timed out waiting for Let's Encrypt domain verification for " + String(a.json?.identifier?.value) + " (status: " + st + ").");
          await sleep(pollInterval);
        }
      }
    }
  } finally {
    for (const f of written) {
      try {
        fs.rmSync(f, { force: true });
      } catch {
        // ignore
      }
    }
    if (responder) await responder.close();
  }

  // Leaf key + CSR + finalize
  const leaf = prepareLeafKeyP384(options.taprootMerge, options.existingPrivateKeyPem);
  const csr = buildPkcs10CsrP384({ dnsNames, privateKey: leaf.privateKey, publicKey: leaf.publicKey });
  const fin = await client.signedPost(dir, orderObj.finalize, { csr: b64url(csr.der) });
  orderObj = fin.json ?? orderObj;
  const deadline = Date.now() + pollTimeout;
  while (orderObj.status !== "valid") {
    if (orderObj.status === "invalid") throw new PublicCaError("Let's Encrypt marked the order invalid: " + JSON.stringify(orderObj.error ?? {}));
    if (Date.now() > deadline) throw new PublicCaError("Timed out waiting for Let's Encrypt to issue the certificate (order status: " + orderObj.status + ").");
    await sleep(pollInterval);
    if (!orderUrl) break;
    orderObj = (await client.signedPost(dir, orderUrl, null)).json;
  }
  if (!orderObj.certificate) throw new PublicCaError("Let's Encrypt order finished without a certificate URL.");
  const dl = await client.signedPost(dir, orderObj.certificate, null);
  const fullchain = dl.text.trim() + "\n";
  const leafPem = fullchain.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)?.[0];
  if (!leafPem) throw new PublicCaError("Downloaded certificate chain is not valid PEM.");
  const x = new crypto.X509Certificate(leafPem);
  if (!x.publicKey.equals(leaf.publicKey)) throw new PublicCaError("Issued certificate does not match the generated ECDSA P-384 private key.");

  const outDir = path.join(certBase, domain.replace(/[^a-z0-9.-]/g, "_"));
  fs.mkdirSync(outDir, { recursive: true, mode: 0o755 });
  const keyPath = path.join(outDir, "privkey.pem");
  const certPath = path.join(outDir, "fullchain.pem");
  const chainPath = path.join(outDir, "csr.pem");
  atomicWrite(keyPath, leaf.privateKey.export({ type: "pkcs8", format: "pem" }) as string, 0o600);
  atomicWrite(certPath, fullchain, 0o644);
  atomicWrite(chainPath, csr.pem, 0o644);
  let taprootMergePath: string | undefined;
  if (leaf.taprootMerge) {
    // The issued certificate must carry exactly Q_merged.
    if (p384UncompressedFromKey(x.publicKey) !== leaf.taprootMerge.merged_public_key_q_hex) {
      throw new PublicCaError("Issued certificate public key does not match the Taproot-merged ECDSA P-384 key.");
    }
    taprootMergePath = writeTaprootMergeMetadata(outDir, leaf.taprootMerge);
    for (const d of options.taprootMerge?.metadataDirs ?? []) writeTaprootMergeMetadata(d, leaf.taprootMerge);
  } else {
    // A fresh ordinary key replaces any earlier merged key: drop stale merge metadata.
    for (const d of [outDir, ...(options.taprootMerge?.metadataDirs ?? [])]) {
      try {
        fs.rmSync(path.join(d, "taproot-merge.json"), { force: true });
      } catch {
        // ignore
      }
    }
  }
  // Renewal settings (no secrets) so the automatic renewal timer can re-issue with the same options.
  atomicWrite(
    path.join(outDir, "renewal.json"),
    JSON.stringify(
      {
        domain,
        dnsNames,
        email: options.email?.trim() || undefined,
        staging,
        directoryUrl: options.directoryUrl,
        accountDir,
        certDir: certBase,
        challengeMode: mode,
        webroot: mode === "webroot" ? webroot : null,
        httpPort: options.httpPort ?? 80,
        // Renewal re-creates a fresh merged key bound to the same domain/IP/port/PQC hashes.
        taprootMerge: options.taprootMerge
          ? { binding: options.taprootMerge.binding, metadataDirs: options.taprootMerge.metadataDirs }
          : undefined,
        stateDir: options.stateDir ?? options.taprootMerge?.metadataDirs?.[0] ?? undefined,
        agreeTos: true,
        renewBeforeDays: computeSynchronizedRenewBeforeDays(new Date(x.validFrom), new Date(x.validTo)),
        validityDays: Math.max(1, Math.round((new Date(x.validTo).getTime() - new Date(x.validFrom).getTime()) / 86_400_000)),
        issuedAt: new Date().toISOString(),
      },
      null,
      2,
    ) + "\n",
    0o644,
  );

  return {
    ok: true,
    domain,
    dnsNames,
    certPath,
    keyPath,
    chainPath,
    challengeMode: mode,
    webroot: mode === "webroot" ? webroot : null,
    directory: directoryUrl,
    staging,
    issuer: x.issuer.replace(/\n/g, ", "),
    subject: x.subject.replace(/\n/g, ", "),
    validFrom: new Date(x.validFrom).toISOString(),
    validTo: new Date(x.validTo).toISOString(),
    accountUrl: kid,
    badNonceRetries: client.badNonceRetries,
    ...(leaf.taprootMerge ? { taprootMerge: leaf.taprootMerge, taprootMergePath } : {}),
  };
}

// ------------------------------------------------------------------ automatic renewal

export interface RenewalOutcome {
  domain: string;
  certPath: string;
  action: "skipped" | "renewed" | "failed";
  daysRemaining?: number;
  renewBeforeDays?: number;
  validityDays?: number;
  webServerReloaded?: string | null;
  wrapperReloaded?: string | null;
  notificationSent?: RenewalNotificationResult;
  delegationSigningRequired?: boolean;
  error?: string;
}

export interface WebServerReloadResult {
  webServer: string | null;
  wrapper: string | null;
}

export interface RenewalNotificationEvent {
  domain: string;
  action: "renewed" | "failed" | "due" | "delegation-expiring";
  daysRemaining: number;
  validityDays?: number;
  renewBeforeDays?: number;
  certPath: string;
  delegationExpiresAt?: string | null;
  delegationDaysRemaining?: number | null;
  ipfsLockActive?: boolean;
  ipfsExpiresAt?: string | null;
  offlineSigningRequired: boolean;
  expectedBackupFilename?: string | null;
  error?: string;
}

export interface RenewalNotificationResult {
  logPath: string | null;
  syslogSent: boolean;
  mailSent: boolean;
  summary: string;
}

/**
 * Compute the synchronized renewal window from the certificate's actual validity lifetime:
 * - Short-lived (<= 14 days): 1/3 of lifetime (min 1 day)
 * - 90-day Let's Encrypt tier (<= 100 days): 14 days before expiry
 * - 180-day tier (<= 200 days): 30 days before expiry
 * - 365-day / 730-day tier (> 200 days): 45 days before expiry
 */
export function computeSynchronizedRenewBeforeDays(
  validFrom: Date,
  validTo: Date,
  explicitOverride?: number,
): number {
  if (typeof explicitOverride === "number" && Number.isFinite(explicitOverride) && explicitOverride > 0) {
    return explicitOverride;
  }
  const validityDays = Math.max(1, Math.round((validTo.getTime() - validFrom.getTime()) / 86_400_000));
  if (validityDays <= 14) return Math.max(1, Math.floor(validityDays / 3));
  if (validityDays <= 100) return 14;
  if (validityDays <= 200) return 30;
  return 45;
}

/**
 * Safely reload the active web server (nginx, apache2, httpd, caddy, haproxy) and
 * the elysiumx2-pqc wrapper systemd service after certificate renewal.
 */
export function tryReloadWebServer(options?: {
  reloadWrapper?: boolean;
  execFn?: (cmd: string, args: string[]) => void;
}): WebServerReloadResult {
  const exec =
    options?.execFn ??
    ((cmd: string, args: string[]) => {
      execFileSync(cmd, args, { stdio: "pipe", timeout: 5_000 });
    });

  const webCandidates: Array<[string, string[]]> = [
    ["nginx", ["-s", "reload"]],
    ["systemctl", ["reload", "nginx"]],
    ["systemctl", ["reload", "apache2"]],
    ["systemctl", ["reload", "httpd"]],
    ["systemctl", ["reload", "caddy"]],
    ["systemctl", ["reload", "haproxy"]],
  ];
  let webServer: string | null = null;
  for (const [cmd, args] of webCandidates) {
    try {
      exec(cmd, args);
      webServer = cmd + " " + args.join(" ");
      break;
    } catch {
      // ignore if service/binary is unavailable
    }
  }

  let wrapper: string | null = null;
  if (options?.reloadWrapper !== false) {
    const wrapperCandidates: Array<[string, string[]]> = [
      ["systemctl", ["reload-or-restart", "elysiumx2-pqc-wrapper.service"]],
      ["systemctl", ["reload-or-restart", "elysiumx2-pqc.service"]],
    ];
    for (const [cmd, args] of wrapperCandidates) {
      try {
        exec(cmd, args);
        wrapper = cmd + " " + args.join(" ");
        break;
      } catch {
        // ignore if systemd unit is unavailable
      }
    }
  }

  return { webServer, wrapper };
}

/**
 * Emit a structured server renewal & signing notification via:
 * 1. /var/log/elysiumx2-pqc/renewal-alerts.log (or fallback stateDir/renewal-alerts.log)
 * 2. syslog / journald via `logger` (when present)
 * 3. local server mail via `sendmail` or `mail` (when configured & available)
 */
export function sendRenewalNotification(
  event: RenewalNotificationEvent,
  options?: {
    logPath?: string;
    fallbackStateDir?: string;
    mailTo?: string;
    execFn?: (cmd: string, args: string[], input?: string) => void;
  },
): RenewalNotificationResult {
  const exec =
    options?.execFn ??
    ((cmd: string, args: string[], input?: string) => {
      execFileSync(cmd, args, { stdio: input !== undefined ? ["pipe", "pipe", "pipe"] : "pipe", input, timeout: 5_000 });
    });

  const signingNote = event.offlineSigningRequired
    ? "ACTION REQUIRED: Offline Tier-1 parent signing is needed (" +
      (event.expectedBackupFilename ?? "parental_root_private_key-<domain>-<fp8>-downloaded.py") +
      ") to rotate child delegation" +
      (event.ipfsLockActive ? " and pin the next IPFS successor anchor before updating DNS." : ".")
    : "No offline parent signing required (existing leaf private key reused; pk_tls_sha3_256 unchanged).";

  const summary = [
    "[ElysiumX2 PQC Certbot] Renewal " + event.action.toUpperCase() + " for " + event.domain,
    "  Certificate: " + event.certPath,
    "  Days remaining: " + event.daysRemaining + (event.validityDays ? " (validity tier: " + event.validityDays + "d, window: " + (event.renewBeforeDays ?? "auto") + "d)" : ""),
    ...(event.delegationExpiresAt ? ["  Child delegation expires: " + event.delegationExpiresAt + " (" + (event.delegationDaysRemaining ?? "?") + "d left)"] : []),
    ...(event.ipfsExpiresAt ? ["  IPFS lock anchor expires: " + event.ipfsExpiresAt] : []),
    ...(event.error ? ["  Error: " + event.error] : []),
    "  Signing status: " + signingNote,
  ].join("\n");

  const logEntry = JSON.stringify({
    timestamp: new Date().toISOString(),
    ...event,
    signingNote,
  }) + "\n";

  let writtenLogPath: string | null = null;
  const logCandidates = [
    options?.logPath ?? "/var/log/elysiumx2-pqc/renewal-alerts.log",
    ...(options?.fallbackStateDir ? [path.join(options.fallbackStateDir, "renewal-alerts.log")] : []),
  ];
  for (const lp of logCandidates) {
    try {
      fs.mkdirSync(path.dirname(lp), { recursive: true, mode: 0o750 });
      fs.appendFileSync(lp, logEntry, { mode: 0o640 });
      writtenLogPath = lp;
      break;
    } catch {
      // try fallback path
    }
  }

  let syslogSent = false;
  try {
    exec("logger", ["-t", "elysiumx2-pqc-certbot", summary.replace(/\n/g, " | ")]);
    syslogSent = true;
  } catch {
    // logger not installed
  }

  let mailSent = false;
  const recipient = options?.mailTo?.trim();
  if (recipient) {
    const subject = "[ElysiumX2 Certbot] " + event.action.toUpperCase() + ": " + event.domain + (event.offlineSigningRequired ? " (Offline Parent Signing Required)" : "");
    const rawMail = "To: " + recipient + "\nSubject: " + subject + "\n\n" + summary + "\n";
    try {
      exec("sendmail", ["-t"], rawMail);
      mailSent = true;
    } catch {
      try {
        exec("mail", ["-s", subject, recipient], summary + "\n");
        mailSent = true;
      } catch {
        // neither sendmail nor mail available
      }
    }
  }

  return { logPath: writtenLogPath, syslogSent, mailSent, summary };
}

function inspectDelegationAndIpfsExpiry(stateDir: string | undefined, now: Date): {
  delegationExpiresAt: string | null;
  delegationDaysRemaining: number | null;
  ipfsLockActive: boolean;
  ipfsExpiresAt: string | null;
  offlineSigningRequired: boolean;
} {
  if (!stateDir || !fs.existsSync(stateDir)) {
    return {
      delegationExpiresAt: null,
      delegationDaysRemaining: null,
      ipfsLockActive: false,
      ipfsExpiresAt: null,
      offlineSigningRequired: false,
    };
  }
  let delegationExpiresAt: string | null = null;
  let delegationDaysRemaining: number | null = null;
  const delPath = path.join(stateDir, "child-delegation.json");
  if (fs.existsSync(delPath)) {
    try {
      const d = JSON.parse(fs.readFileSync(delPath, "utf8")) as { valid_until?: string };
      if (d.valid_until) {
        delegationExpiresAt = d.valid_until;
        delegationDaysRemaining = Math.round(((Date.parse(d.valid_until) - now.getTime()) / 86_400_000) * 100) / 100;
      }
    } catch {
      // ignore
    }
  }
  let ipfsLockActive = false;
  let ipfsExpiresAt: string | null = null;
  let ipfsDaysRemaining: number | null = null;
  const ipfsPath = path.join(stateDir, "ipfs-lock-state.json");
  if (fs.existsSync(ipfsPath)) {
    try {
      const st = JSON.parse(fs.readFileSync(ipfsPath, "utf8")) as { cid?: string; expires_at?: string };
      if (st.cid) {
        ipfsLockActive = true;
        if (st.expires_at) {
          ipfsExpiresAt = st.expires_at;
          ipfsDaysRemaining = (Date.parse(st.expires_at) - now.getTime()) / 86_400_000;
        }
      }
    } catch {
      // ignore
    }
  }
  const offlineSigningRequired =
    (delegationDaysRemaining !== null && delegationDaysRemaining <= 14) ||
    (ipfsDaysRemaining !== null && ipfsDaysRemaining <= 14);
  return { delegationExpiresAt, delegationDaysRemaining, ipfsLockActive, ipfsExpiresAt, offlineSigningRequired };
}

export async function renewNativeCertificatesIfDue(options: {
  certBase: string;
  renewBeforeDays?: number;
  force?: boolean;
  now?: Date;
  fetchImpl?: typeof fetch;
  /** Reuse existing privkey.pem by default so parent-signed child-delegation.json pk_tls_sha3_256 remains valid. */
  reuseKey?: boolean;
  /** Optional stateDir to atomically update leaf-cert.pem after renewal. */
  stateDir?: string;
  /** Safe web server + wrapper reload hook after renewal (default false in unit tests, true in CLI/timer). */
  reloadWebServer?: boolean;
  /** Optional log path for renewal alert notifications (defaults to /var/log/elysiumx2-pqc/renewal-alerts.log). */
  notificationLogPath?: string;
  /** Optional injectable command executor for testing reloads and notifications without root/systemd. */
  execFn?: (cmd: string, args: string[], input?: string) => void;
}): Promise<RenewalOutcome[]> {
  const out: RenewalOutcome[] = [];
  if (!fs.existsSync(options.certBase)) return out;
  const now = options.now ?? new Date();
  for (const entry of fs.readdirSync(options.certBase, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const dir = path.join(options.certBase, entry.name);
    const metaPath = path.join(dir, "renewal.json");
    const certPath = path.join(dir, "fullchain.pem");
    if (!fs.existsSync(metaPath) || !fs.existsSync(certPath)) continue;
    let meta: any;
    try {
      meta = JSON.parse(fs.readFileSync(metaPath, "utf8"));
    } catch {
      continue;
    }
    const explicitWindow = options.renewBeforeDays ?? (typeof meta.renewBeforeDays === "number" ? meta.renewBeforeDays : undefined);
    const check = checkLeafCertRenewal(certPath, explicitWindow, now);
    const targetStateDir = options.stateDir ?? meta.stateDir ?? meta.taprootMerge?.metadataDirs?.[0];
    const delInfo = inspectDelegationAndIpfsExpiry(targetStateDir, now);
    if (!check.renewalDue && !options.force) {
      let notificationSent: RenewalNotificationResult | undefined;
      if (delInfo.offlineSigningRequired) {
        notificationSent = sendRenewalNotification(
          {
            domain: meta.domain,
            action: "delegation-expiring",
            daysRemaining: check.daysRemaining,
            validityDays: check.validityDays,
            renewBeforeDays: check.renewBeforeDays,
            certPath,
            ...delInfo,
          },
          {
            logPath: options.notificationLogPath,
            fallbackStateDir: targetStateDir,
            mailTo: meta.email ?? "root",
            execFn: options.execFn,
          },
        );
      }
      out.push({
        domain: meta.domain,
        certPath,
        action: "skipped",
        daysRemaining: check.daysRemaining,
        renewBeforeDays: check.renewBeforeDays,
        validityDays: check.validityDays,
        delegationSigningRequired: delInfo.offlineSigningRequired,
        ...(notificationSent ? { notificationSent } : {}),
      });
      continue;
    }
    try {
      const reuseKey = options.reuseKey !== false;
      const privKeyPath = path.join(dir, "privkey.pem");
      const existingPrivKeyPem = reuseKey && fs.existsSync(privKeyPath) ? fs.readFileSync(privKeyPath, "utf8") : undefined;
      let taprootOpt: TaprootMergeIssueOptions | undefined;
      if (meta.taprootMerge && meta.taprootMerge.binding) {
        let basePublicKeyQ0Hex: string | undefined;
        const tmPath = path.join(dir, "taproot-merge.json");
        if (existingPrivKeyPem && fs.existsSync(tmPath)) {
          try {
            const tm = JSON.parse(fs.readFileSync(tmPath, "utf8")) as { base_public_key_q0_hex?: string };
            basePublicKeyQ0Hex = tm.base_public_key_q0_hex;
          } catch {
            // ignore
          }
        }
        taprootOpt = {
          binding: meta.taprootMerge.binding,
          metadataDirs: meta.taprootMerge.metadataDirs,
          ...(existingPrivKeyPem && basePublicKeyQ0Hex
            ? { mergedPrivateKeyPem: existingPrivKeyPem, basePublicKeyQ0Hex }
            : {}),
        };
      }
      const r = await issueNativeLetsEncryptP384({
        domain: meta.domain,
        allowedHosts: meta.dnsNames,
        agreeTos: meta.agreeTos === true,
        email: meta.email,
        staging: meta.staging === true,
        directoryUrl: meta.directoryUrl,
        accountDir: meta.accountDir,
        certDir: meta.certDir ?? options.certBase,
        stateDir: targetStateDir,
        mode: meta.challengeMode,
        webroot: meta.webroot ?? undefined,
        httpPort: meta.httpPort,
        fetchImpl: options.fetchImpl,
        existingPrivateKeyPem: !taprootOpt ? existingPrivKeyPem : undefined,
        taprootMerge: taprootOpt,
      });
      // Atomically update stateDir/leaf-cert.pem so the wrapper serves the renewed leaf certificate.
      if (targetStateDir && fs.existsSync(targetStateDir)) {
        const leafPem = extractLeafCertPem(fs.readFileSync(r.certPath, "utf8"));
        const leafDest = path.join(targetStateDir, "leaf-cert.pem");
        const leafTmp = leafDest + ".tmp." + process.pid;
        fs.writeFileSync(leafTmp, leafPem + "\n", { mode: 0o644 });
        fs.renameSync(leafTmp, leafDest);
        // Renewal runs as root: hand the renewed leaf (and any other root-written runtime file) back to the service user.
        restoreWrapperRuntimeOwnership(targetStateDir);
      }
      let webServerReloaded: string | null = null;
      let wrapperReloaded: string | null = null;
      if (options.reloadWebServer) {
        const reloaded = tryReloadWebServer({
          reloadWrapper: true,
          execFn: options.execFn ? (c, a) => options.execFn!(c, a) : undefined,
        });
        webServerReloaded = reloaded.webServer;
        wrapperReloaded = reloaded.wrapper;
      }
      const notificationSent = sendRenewalNotification(
        {
          domain: meta.domain,
          action: "renewed",
          daysRemaining: check.daysRemaining,
          validityDays: check.validityDays,
          renewBeforeDays: check.renewBeforeDays,
          certPath: r.certPath,
          ...delInfo,
        },
        {
          logPath: options.notificationLogPath,
          fallbackStateDir: targetStateDir,
          mailTo: meta.email ?? "root",
          execFn: options.execFn,
        },
      );
      out.push({
        domain: meta.domain,
        certPath: r.certPath,
        action: "renewed",
        daysRemaining: check.daysRemaining,
        renewBeforeDays: check.renewBeforeDays,
        validityDays: check.validityDays,
        webServerReloaded,
        wrapperReloaded,
        notificationSent,
        delegationSigningRequired: delInfo.offlineSigningRequired,
      });
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      const notificationSent = sendRenewalNotification(
        {
          domain: meta.domain,
          action: "failed",
          daysRemaining: check.daysRemaining,
          validityDays: check.validityDays,
          renewBeforeDays: check.renewBeforeDays,
          certPath,
          ...delInfo,
          error: errMsg,
        },
        {
          logPath: options.notificationLogPath,
          fallbackStateDir: targetStateDir,
          mailTo: meta.email ?? "root",
          execFn: options.execFn,
        },
      );
      out.push({
        domain: meta.domain,
        certPath,
        action: "failed",
        daysRemaining: check.daysRemaining,
        renewBeforeDays: check.renewBeforeDays,
        validityDays: check.validityDays,
        notificationSent,
        delegationSigningRequired: delInfo.offlineSigningRequired,
        error: errMsg,
      });
    }
  }
  return out;
}

export interface RenewalTimerOptions {
  stateDir: string;
  unitDir?: string;
  cliPath?: string;
  enable?: boolean;
}

/** Write (and optionally enable) a daily systemd timer that checks cert validity and renews in its synchronized window (14d before expiry on 90d certs). */
export function installRenewalTimer(options: RenewalTimerOptions): { servicePath: string; timerPath: string; enabled: boolean; note: string } {
  const unitDir = options.unitDir ?? "/etc/systemd/system";
  fs.mkdirSync(unitDir, { recursive: true });
  const cli = options.cliPath ?? process.argv[1] ?? "elysiumx2-pqc-certbot";
  const node = process.execPath;
  const service = [
    "[Unit]",
    "Description=ElysiumX2 Certbot automatic renewal of free publicly trusted ECDSA P-384 certificates",
    "After=network-online.target",
    "Wants=network-online.target",
    "",
    "[Service]",
    "Type=oneshot",
    "ExecStart=" + node + " " + cli + " renew-public --state-dir " + options.stateDir,
    "",
  ].join("\n");
  const timer = [
    "[Unit]",
    "Description=Daily ElysiumX2 Certbot renewal check (14d window for 90d certs, 30d for 180d, 45d for 365d+)",
    "",
    "[Timer]",
    "OnCalendar=daily",
    "RandomizedDelaySec=1h",
    "Persistent=true",
    "",
    "[Install]",
    "WantedBy=timers.target",
    "",
  ].join("\n");
  const servicePath = path.join(unitDir, "elysiumx2-pqc-renew.service");
  const timerPath = path.join(unitDir, "elysiumx2-pqc-renew.timer");
  fs.writeFileSync(servicePath, service, { mode: 0o644 });
  fs.writeFileSync(timerPath, timer, { mode: 0o644 });
  let enabled = false;
  let note = "Timer files written. Enable with: sudo systemctl enable --now elysiumx2-pqc-renew.timer";
  if (options.enable !== false && unitDir === "/etc/systemd/system") {
    try {
      execFileSync("systemctl", ["daemon-reload"], { stdio: "ignore" });
      execFileSync("systemctl", ["enable", "--now", "elysiumx2-pqc-renew.timer"], { stdio: "ignore" });
      enabled = true;
      note = "Daily renewal timer enabled.";
    } catch {
      // systemd not available (container); files remain for manual enabling
    }
  }
  return { servicePath, timerPath, enabled, note };
}

// ------------------------------------------------------------------ renewal helper

export interface LeafRenewalCheck {
  certPath: string;
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  validityDays: number;
  daysRemaining: number;
  renewBeforeDays: number;
  renewalDue: boolean;
  expired: boolean;
}

/**
 * Inspect the leaf X.509 certificate and report whether renewal is due.
 * When renewBeforeDays is omitted, computes a lifetime-synchronized window:
 * 14 days for 90-day Let's Encrypt certs, 30 days for 180-day, 45 days for 365-day+.
 */
export function checkLeafCertRenewal(certPath: string, renewBeforeDays?: number, now: Date = new Date()): LeafRenewalCheck {
  const pem = fs.readFileSync(certPath, "utf8");
  const leafPem = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)?.[0] ?? pem;
  const x = new crypto.X509Certificate(leafPem);
  const validFrom = new Date(x.validFrom);
  const validTo = new Date(x.validTo);
  const validityDays = Math.max(1, Math.round((validTo.getTime() - validFrom.getTime()) / 86_400_000));
  const effectiveWindow = computeSynchronizedRenewBeforeDays(validFrom, validTo, renewBeforeDays);
  const daysRemaining = (validTo.getTime() - now.getTime()) / 86_400_000;
  return {
    certPath,
    subject: x.subject.replace(/\n/g, ", "),
    issuer: x.issuer.replace(/\n/g, ", "),
    validFrom: validFrom.toISOString(),
    validTo: validTo.toISOString(),
    validityDays,
    daysRemaining: Math.round(daysRemaining * 100) / 100,
    renewBeforeDays: effectiveWindow,
    renewalDue: daysRemaining <= effectiveWindow,
    expired: daysRemaining <= 0,
  };
}
