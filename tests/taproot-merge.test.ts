import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { p384 } from "@noble/curves/nist.js";
import {
  P384_GX,
  P384_GY,
  P384_N,
  P384_P,
  buildTaprootMergeTranscript,
  canonicalMergeIpv6,
  computeTaprootTweak,
  decodeUncompressedPoint,
  encodeUncompressedPoint,
  generateTaprootMergedP384Key,
  isOnCurve,
  p384UncompressedFromCertificate,
  p384UncompressedFromKey,
  pointAdd,
  scalarMultiply,
  verifyTaprootMerge,
  writeTaprootMergeMetadata,
  type TaprootMergeMetadata,
} from "../src/taproot-merge.js";
import { buildPkcs10CsrP384, issueNativeLetsEncryptP384, HTTP01_CHALLENGE_PREFIX } from "../src/letsencrypt-native.js";
import { buildTaprootMergeIssueOptions, generateStandaloneP384LeafCert } from "../src/leaf-cert.js";
import { loadOrCreateServerKeyring } from "../src/crypto.js";
import { startWrapperServer } from "../src/wrapper.js";

const tempDirs: string[] = [];
const cleanups: Array<() => Promise<void> | void> = [];
function tmp(prefix: string): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(d);
  return d;
}
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!();
  while (tempDirs.length) fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

const BINDING = {
  domain: "Example.com",
  ipv4: "203.0.113.10",
  ipv6: "2001:db8::10",
  port: 443,
  pqcMldsa65PubSha256: "a1".repeat(32),
  pqcMlkem768PubSha256: "b2".repeat(32),
};
const OBSERVED = {
  domain: "example.com",
  ipv4: "203.0.113.10",
  ipv6: "2001:0db8:0000:0000:0000:0000:0000:0010",
  port: "443",
  pqcMldsa65PubSha256: "a1".repeat(32),
  pqcMlkem768PubSha256: "b2".repeat(32),
};

function nobleHex(k: bigint): string {
  return "04" + Buffer.from(p384.Point.BASE.multiply(k).toBytes(false)).toString("hex").slice(2);
}

describe("NIST P-384 pure BigInt arithmetic", () => {
  it("matches the FIPS 186-4 / SEC 2 generator and agrees with an independent implementation", () => {
    expect(isOnCurve(P384_GX, P384_GY)).toBe(true);
    expect(P384_P.toString(16)).toBe("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff");
    for (let i = 0; i < 12; i++) {
      const k = (BigInt("0x" + crypto.randomBytes(48).toString("hex")) % (P384_N - 1n)) + 1n;
      expect(encodeUncompressedPoint(scalarMultiply(k))).toBe(nobleHex(k));
      const k2 = (BigInt("0x" + crypto.randomBytes(48).toString("hex")) % (P384_N - 1n)) + 1n;
      const sum = pointAdd(scalarMultiply(k), scalarMultiply(k2));
      const ns = p384.Point.BASE.multiply(k).add(p384.Point.BASE.multiply(k2)).toBytes(false);
      expect(encodeUncompressedPoint(sum)).toBe("04" + Buffer.from(ns).toString("hex").slice(2));
    }
    // (n-1)G + G = infinity; G + (-G) = infinity
    expect(pointAdd(scalarMultiply(P384_N - 1n), { x: P384_GX, y: P384_GY })).toBeNull();
  });

  it("encodes/decodes uncompressed SEC1 points (97 bytes / 194 hex) and rejects bad points", () => {
    const h = encodeUncompressedPoint({ x: P384_GX, y: P384_GY });
    expect(h).toHaveLength(194);
    expect(h.startsWith("04")).toBe(true);
    expect(decodeUncompressedPoint(h.toUpperCase())).toEqual({ x: P384_GX, y: P384_GY });
    expect(() => decodeUncompressedPoint("04" + "00".repeat(96))).toThrow();
    expect(() => decodeUncompressedPoint("02" + h.slice(2))).toThrow();
    expect(() => decodeUncompressedPoint(h.slice(0, 100))).toThrow();
  });

  it("canonicalizes IPv6 to expanded RFC 4291 form", () => {
    expect(canonicalMergeIpv6("2001:DB8::10")).toBe("2001:0db8:0000:0000:0000:0000:0000:0010");
    expect(canonicalMergeIpv6("[::1]")).toBe("0000:0000:0000:0000:0000:0000:0000:0001");
    expect(canonicalMergeIpv6("")).toBe("");
  });
});

describe("Taproot-style single-key ECDSA P-384 merge (ELYSIUMX2-MERGE-V1)", () => {
  it("produces ONE merged PKCS#8 key that node:crypto loads and that signs/verifies ECDSA-SHA384", () => {
    const kp = generateTaprootMergedP384Key(BINDING);
    expect(kp.privateKeyPem.startsWith("-----BEGIN PRIVATE KEY-----")).toBe(true);
    const priv = crypto.createPrivateKey(kp.privateKeyPem);
    expect(priv.asymmetricKeyDetails?.namedCurve).toBe("secp384r1");
    const msg = Buffer.from("elysiumx2 taproot merge signature test");
    const sig = crypto.sign("sha384", msg, priv);
    expect(crypto.verify("sha384", msg, crypto.createPublicKey(kp.publicKeyPem), sig)).toBe(true);
    const m = kp.metadata;
    expect(m.scheme).toBe("ELYSIUMX2-MERGE-V1");
    expect(m.bound_domain).toBe("example.com");
    expect(m.bound_ipv6).toBe("2001:0db8:0000:0000:0000:0000:0000:0010");
    expect(m.bound_port).toBe(443);
    expect(m.base_private_key_burned).toBe(true);
    expect(JSON.stringify(kp)).not.toMatch(/"d0"/);
    // Q_merged = Q0 + t*G
    const q0 = decodeUncompressedPoint(m.base_public_key_q0_hex);
    const tw = computeTaprootTweak(m.base_public_key_q0_hex, BINDING);
    expect(tw.tweakSha384Hex).toBe(m.tweak_sha384_hex);
    expect(encodeUncompressedPoint(pointAdd(q0, scalarMultiply(tw.t)))).toBe(m.merged_public_key_q_hex);
    expect(p384UncompressedFromKey(priv)).toBe(m.merged_public_key_q_hex);
    expect(buildTaprootMergeTranscript(m.base_public_key_q0_hex, { domain: "example.com", ipv4: "203.0.113.10", ipv6: m.bound_ipv6, port: "443", pqcMldsa65PubSha256: BINDING.pqcMldsa65PubSha256, pqcMlkem768PubSha256: BINDING.pqcMlkem768PubSha256 })).toBe(
      ["ELYSIUMX2-MERGE-V1", m.base_public_key_q0_hex, "example.com", "203.0.113.10", m.bound_ipv6, "443", BINDING.pqcMldsa65PubSha256, BINDING.pqcMlkem768PubSha256].join("|"),
    );
    // OpenSSL reads the merged key and reports the same public key
    const dir = tmp("ossl-");
    const kf = path.join(dir, "privkey.pem");
    fs.writeFileSync(kf, kp.privateKeyPem);
    const txt = execFileSync("openssl", ["pkey", "-in", kf, "-pubout", "-text", "-noout"], { encoding: "utf8" });
    expect(txt).toContain("NIST CURVE: P-384");
    const pubDer = execFileSync("openssl", ["pkey", "-in", kf, "-pubout", "-outform", "DER"]);
    expect(pubDer.subarray(pubDer.length - 97).toString("hex")).toBe(m.merged_public_key_q_hex);
  });

  it("a Let's Encrypt CSR signed with d_merged passes openssl verify and carries Q0 + t*G byte-for-byte", () => {
    const kp = generateTaprootMergedP384Key(BINDING);
    const priv = crypto.createPrivateKey(kp.privateKeyPem);
    const csr = buildPkcs10CsrP384({ dnsNames: ["example.com", "www.example.com"], privateKey: priv, publicKey: crypto.createPublicKey(priv) });
    const dir = tmp("csr-merge-");
    const derPath = path.join(dir, "req.der");
    fs.writeFileSync(derPath, csr.der);
    const verifyOut = execFileSync("sh", ["-c", "openssl req -inform DER -in " + derPath + " -text -noout -verify 2>&1"], { encoding: "utf8" });
    expect(verifyOut).toContain("verify OK");
    expect(verifyOut).toContain("NIST CURVE: P-384");
    const pubPem = execFileSync("openssl", ["req", "-inform", "DER", "-in", derPath, "-pubkey", "-noout"], { encoding: "utf8" });
    const pubDer = crypto.createPublicKey(pubPem).export({ type: "spki", format: "der" }) as Buffer;
    const q0 = decodeUncompressedPoint(kp.metadata.base_public_key_q0_hex);
    const t = computeTaprootTweak(kp.metadata.base_public_key_q0_hex, BINDING).t;
    const expected = encodeUncompressedPoint(pointAdd(q0, scalarMultiply(t)));
    expect(pubDer.subarray(pubDer.length - 97).toString("hex")).toBe(expected);
    expect(expected).toBe(kp.metadata.merged_public_key_q_hex);
  });

  it("verifyTaprootMerge passes on exact match and fails closed on every tampering", () => {
    const kp = generateTaprootMergedP384Key(BINDING);
    const live = kp.metadata.merged_public_key_q_hex;
    const ok = verifyTaprootMerge(kp.metadata, { ...OBSERVED, liveLeafPubKeyHex: live });
    expect(ok.valid).toBe(true);
    const cases: Array<[string, Record<string, unknown>]> = [
      ["wrong IPv4", { ipv4: "203.0.113.11" }],
      ["wrong IPv6", { ipv6: "2001:db8::11" }],
      ["wrong port", { port: 8443 }],
      ["wrong domain", { domain: "evil.example.com" }],
      ["swapped ML-DSA-65 hash", { pqcMldsa65PubSha256: "c3".repeat(32) }],
      ["swapped ML-KEM-768 hash", { pqcMlkem768PubSha256: "d4".repeat(32) }],
      ["missing IPv4", { ipv4: "" }],
    ];
    for (const [name, patch] of cases) {
      const r = verifyTaprootMerge(kp.metadata, { ...OBSERVED, ...patch, liveLeafPubKeyHex: live } as any);
      expect(r.valid, name).toBe(false);
    }
    const other = generateTaprootMergedP384Key(BINDING);
    expect(verifyTaprootMerge(kp.metadata, { ...OBSERVED, liveLeafPubKeyHex: other.metadata.merged_public_key_q_hex }).valid).toBe(false);
    expect(verifyTaprootMerge(kp.metadata, { ...OBSERVED, liveLeafPubKeyHex: kp.metadata.base_public_key_q0_hex }).valid).toBe(false);
    expect(verifyTaprootMerge(kp.metadata, { ...OBSERVED, liveLeafPubKeyHex: "04" + "00".repeat(96) }).valid).toBe(false);
    expect(verifyTaprootMerge({ ...kp.metadata, base_public_key_q0_hex: "04" + "11".repeat(96) }, { ...OBSERVED, liveLeafPubKeyHex: live }).valid).toBe(false);
    expect(verifyTaprootMerge({ ...kp.metadata, tweak_sha384_hex: "00".repeat(48) }, { ...OBSERVED, liveLeafPubKeyHex: live }).valid).toBe(false);
    expect(verifyTaprootMerge({ ...kp.metadata, scheme: "OTHER" as any }, { ...OBSERVED, liveLeafPubKeyHex: live }).valid).toBe(false);
    expect(verifyTaprootMerge(null, { ...OBSERVED, liveLeafPubKeyHex: live }).valid).toBe(false);
    // Metadata claiming a different bound port while the curve matches the observation is rejected too
    expect(verifyTaprootMerge({ ...kp.metadata, bound_port: 8443 }, { ...OBSERVED, liveLeafPubKeyHex: live }).valid).toBe(false);
  });

  it("standalone self-signed ECDSA P-384 leaf can be generated over the merged key", () => {
    const dir = tmp("standalone-merge-");
    const stateDir = path.join(dir, "state");
    const tm = buildTaprootMergeIssueOptions({ domain: "merge.example", ipv4: "203.0.113.10", ipv6: "2001:db8::10", port: 443, stateDir });
    const { keyring } = loadOrCreateServerKeyring(stateDir, "ML-KEM-1024");
    expect(tm.binding.pqcMldsa65PubSha256).toBe(crypto.createHash("sha256").update(keyring.mlDsaPublic).digest("hex"));
    const gen = generateStandaloneP384LeafCert({ domain: "merge.example", boundIpv4: ["203.0.113.10"], boundIpv6: ["2001:db8::10"], outDir: path.join(dir, "tls"), taprootMerge: tm });
    expect(gen.taprootMerge).toBeTruthy();
    expect(p384UncompressedFromCertificate(fs.readFileSync(gen.certPath, "utf8"))).toBe(gen.taprootMerge!.merged_public_key_q_hex);
    expect(p384UncompressedFromKey(crypto.createPrivateKey(fs.readFileSync(gen.keyPath, "utf8")))).toBe(gen.taprootMerge!.merged_public_key_q_hex);
    expect(fs.existsSync(path.join(dir, "tls", "taproot-merge.json"))).toBe(true);
    expect(fs.existsSync(path.join(stateDir, "taproot-merge.json"))).toBe(true);
    const ossl = execFileSync("openssl", ["x509", "-in", gen.certPath, "-noout", "-text"], { encoding: "utf8" });
    expect(ossl).toContain("NIST CURVE: P-384");
    expect(ossl).toContain("ecdsa-with-SHA384");
    // plain standalone generation is unchanged (no metadata written)
    const plainDir = path.join(dir, "plain");
    const plain = generateStandaloneP384LeafCert({ domain: "plain.example", outDir: plainDir });
    expect(plain.taprootMerge).toBeUndefined();
    expect(fs.existsSync(path.join(plainDir, "taproot-merge.json"))).toBe(false);
  });
});

// ---------------------------------------------------------------- minimal mock Let's Encrypt (RFC 8555 subset) for merged issuance

async function startMockCa(challengePort: number) {
  const caDir = tmp("mockca-");
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-nodes", "-keyout", path.join(caDir, "ca.key"), "-out", path.join(caDir, "ca.pem"), "-days", "30", "-subj", "/CN=Mock Public CA P384"], { stdio: "pipe" });
  const nonces = new Set<string>();
  const accounts = new Map<string, crypto.KeyObject>();
  const authzs = new Map<string, any>();
  const challenges = new Map<string, any>();
  const orders = new Map<string, any>();
  const certs = new Map<string, string>();
  const issuedLeafPubKeys: string[] = [];
  let base = "";
  const newNonce = () => {
    const n = crypto.randomBytes(16).toString("hex");
    nonces.add(n);
    return n;
  };
  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks).toString("utf8");
    const url = base + (req.url ?? "");
    const send = (status: number, data: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { "content-type": typeof data === "string" ? "application/pem-certificate-chain" : "application/json", "replay-nonce": newNonce(), ...headers });
      res.end(typeof data === "string" ? data : JSON.stringify(data));
    };
    if (req.method === "GET" && req.url === "/directory") return send(200, { newNonce: base + "/nonce", newAccount: base + "/new-account", newOrder: base + "/new-order" });
    if (req.url === "/nonce") return send(200, "");
    if (req.method !== "POST") return send(405, {});
    const jws = JSON.parse(body);
    const header = JSON.parse(Buffer.from(jws.protected, "base64url").toString("utf8"));
    if (header.url !== url || !nonces.delete(header.nonce)) return send(400, { detail: "bad url/nonce" });
    let pub: crypto.KeyObject;
    if (header.jwk) pub = crypto.createPublicKey({ key: header.jwk, format: "jwk" });
    else {
      const k = accounts.get(header.kid);
      if (!k) return send(400, {});
      pub = k;
    }
    const ok = crypto.verify(header.alg === "ES384" ? "sha384" : "sha256", Buffer.from(jws.protected + "." + jws.payload), { key: pub, dsaEncoding: "ieee-p1363" }, Buffer.from(jws.signature, "base64url"));
    if (!ok) return send(400, { detail: "bad jws" });
    const payload = jws.payload === "" ? null : JSON.parse(Buffer.from(jws.payload, "base64url").toString("utf8"));
    if (req.url === "/new-account") {
      const id = "acct-" + (accounts.size + 1);
      accounts.set(base + "/acct/" + id, pub);
      return send(201, { status: "valid" }, { location: base + "/acct/" + id });
    }
    if (req.url === "/new-order") {
      const id = "order-" + (orders.size + 1);
      const authzUrls: string[] = [];
      for (const ident of payload.identifiers) {
        const aid = "authz-" + (authzs.size + 1);
        const token = crypto.randomBytes(16).toString("base64url");
        const ch = { type: "http-01", url: base + "/chall/" + token, token, status: "pending", ident: ident.value, aid };
        challenges.set(token, ch);
        authzs.set(aid, { identifier: ident, status: "pending", challenges: [ch] });
        authzUrls.push(base + "/authz/" + aid);
      }
      const order = { status: "pending", identifiers: payload.identifiers, authorizations: authzUrls, finalize: base + "/finalize/" + id, id };
      orders.set(id, order);
      return send(201, order, { location: base + "/order/" + id });
    }
    const az = req.url?.match(/^\/authz\/(.+)$/);
    if (az) return send(200, authzs.get(az[1]));
    const ch = req.url?.match(/^\/chall\/(.+)$/);
    if (ch) {
      const c = challenges.get(ch[1]);
      const a = authzs.get(c.aid);
      const got = await new Promise<string>((resolve) => {
        http.get({ host: "127.0.0.1", port: challengePort, path: HTTP01_CHALLENGE_PREFIX + c.token }, (r) => {
          let d = "";
          r.on("data", (x) => (d += x));
          r.on("end", () => resolve(d));
        }).on("error", () => resolve(""));
      });
      if (got.length > 0) {
        c.status = "valid";
        a.status = "valid";
      } else {
        c.status = "invalid";
        a.status = "invalid";
      }
      return send(200, c);
    }
    const fin = req.url?.match(/^\/finalize\/(.+)$/);
    if (fin) {
      const order = orders.get(fin[1]);
      const csrDer = Buffer.from(payload.csr, "base64url");
      const csrFile = path.join(caDir, "in.csr");
      fs.writeFileSync(csrFile, csrDer);
      execFileSync("openssl", ["req", "-inform", "DER", "-in", csrFile, "-verify", "-noout"], { stdio: "pipe" });
      const leafCrt = path.join(caDir, "leaf.pem");
      // Sign the CSR with the mock CA, preserving SANs
      execFileSync("openssl", ["x509", "-req", "-inform", "DER", "-in", csrFile, "-CA", path.join(caDir, "ca.pem"), "-CAkey", path.join(caDir, "ca.key"), "-CAcreateserial", "-days", "90", "-sha384", "-copy_extensions", "copy", "-out", leafCrt], { stdio: "pipe" });
      const pem = fs.readFileSync(leafCrt, "utf8");
      issuedLeafPubKeys.push(p384UncompressedFromCertificate(pem));
      const cid = "cert-" + (certs.size + 1);
      certs.set(cid, pem + fs.readFileSync(path.join(caDir, "ca.pem"), "utf8"));
      order.status = "valid";
      order.certificate = base + "/cert/" + cid;
      return send(200, order);
    }
    const ord = req.url?.match(/^\/order\/(.+)$/);
    if (ord) return send(200, orders.get(ord[1]));
    const ct = req.url?.match(/^\/cert\/(.+)$/);
    if (ct) return send(200, certs.get(ct[1]));
    return send(404, {});
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  base = "http://127.0.0.1:" + (server.address() as AddressInfo).port;
  cleanups.push(() => new Promise<void>((r) => server.close(() => r())));
  return { directoryUrl: base + "/directory", issuedLeafPubKeys };
}

async function freePort(): Promise<number> {
  const s = http.createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", () => r()));
  const p = (s.address() as AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
  return p;
}

describe("Native free public-CA issuance with the Taproot-merged key", () => {
  it("Let's Encrypt (mock CA) signs Q_merged directly, writes taproot-merge.json, and the wrapper publishes taproot_merge", async () => {
    const httpPort = await freePort();
    const ca = await startMockCa(httpPort);
    const work = tmp("issue-merge-");
    const stateDir = path.join(work, "state");
    const certDir = path.join(work, "certs");
    const taprootMerge = buildTaprootMergeIssueOptions({ domain: "merge.example.com", ipv4: "203.0.113.10", ipv6: "2001:db8::10", port: 443, stateDir });
    const r = await issueNativeLetsEncryptP384({
      domain: "merge.example.com",
      agreeTos: true,
      directoryUrl: ca.directoryUrl,
      accountDir: path.join(work, "account"),
      certDir,
      mode: "standalone",
      httpPort,
      httpHost: "127.0.0.1",
      pollIntervalMs: 20,
      taprootMerge,
    });
    expect(r.ok).toBe(true);
    expect(r.taprootMerge).toBeTruthy();
    const meta = JSON.parse(fs.readFileSync(r.taprootMergePath!, "utf8")) as TaprootMergeMetadata;
    expect(meta.merged_public_key_q_hex).toBe(r.taprootMerge!.merged_public_key_q_hex);
    expect(ca.issuedLeafPubKeys.at(-1)).toBe(meta.merged_public_key_q_hex);
    expect(p384UncompressedFromCertificate(fs.readFileSync(r.certPath, "utf8"))).toBe(meta.merged_public_key_q_hex);
    expect(p384UncompressedFromKey(crypto.createPrivateKey(fs.readFileSync(r.keyPath, "utf8")))).toBe(meta.merged_public_key_q_hex);
    expect(fs.existsSync(path.join(stateDir, "taproot-merge.json"))).toBe(true);
    const chainOk = execFileSync("openssl", ["verify", "-CAfile", r.certPath, r.certPath], { encoding: "utf8" }).trim();
    expect(chainOk).toContain("OK");

    // Wrapper discovery includes the additive taproot_merge object
    const wrapper = await startWrapperServer({
      certPath: r.certPath,
      keyPath: r.keyPath,
      upstreamUrl: "http://127.0.0.1:9",
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir,
      tlsMode: false,
    });
    cleanups.push(() => wrapper.close());
    const disc = await new Promise<any>((resolve, reject) => {
      http.get(wrapper.url.replace(/\/$/, "") + "/.well-known/elysiumx2-pqc", (res) => {
        let d = "";
        res.on("data", (c) => (d += c));
        res.on("end", () => resolve(JSON.parse(d)));
      }).on("error", reject);
    });
    expect(disc.taproot_merge).toBeTruthy();
    expect(disc.taproot_merge.scheme).toBe("ELYSIUMX2-MERGE-V1");
    const liveLeaf = p384UncompressedFromCertificate(fs.readFileSync(r.certPath, "utf8"));
    const sha = (hexStr: string) => crypto.createHash("sha256").update(Buffer.from(hexStr, "hex")).digest("hex");
    const v = verifyTaprootMerge(disc.taproot_merge, {
      liveLeafPubKeyHex: liveLeaf,
      domain: "merge.example.com",
      ipv4: "203.0.113.10",
      ipv6: "2001:db8::10",
      port: 443,
      pqcMldsa65PubSha256: sha(disc.ml_dsa_pk),
      pqcMlkem768PubSha256: sha(disc.ml_kem_pk),
    });
    expect(v.valid).toBe(true);
    expect(verifyTaprootMerge(disc.taproot_merge, { liveLeafPubKeyHex: liveLeaf, domain: "merge.example.com", ipv4: "203.0.113.10", ipv6: "2001:db8::10", port: 8443, pqcMldsa65PubSha256: sha(disc.ml_dsa_pk), pqcMlkem768PubSha256: sha(disc.ml_kem_pk) }).valid).toBe(false);

    // Write golden cross-ecosystem vectors for the ElysiumX2 browser repositories
    const g = generateTaprootMergedP384Key(BINDING);
    const gLive = g.metadata.merged_public_key_q_hex;
    const mk = (name: string, patch: Record<string, unknown>, expectValid: boolean, metaPatch: Record<string, unknown> = {}) => {
      const observed = { ...OBSERVED, ...patch, liveLeafPubKeyHex: (patch.liveLeafPubKeyHex as string) ?? gLive };
      const result = verifyTaprootMerge({ ...g.metadata, ...metaPatch } as any, observed as any);
      expect(result.valid, name).toBe(expectValid);
      return { name, metadata_patch: metaPatch, observed, expected_valid: expectValid, expected_reason: result.reason ?? null };
    };
    const golden = {
      description: "Golden cross-ecosystem test vectors for the Taproot-style single-key ECDSA P-384 merge (ELYSIUMX2-MERGE-V1). Browsers must reproduce every expected_valid result byte-for-byte.",
      scheme: "ELYSIUMX2-MERGE-V1",
      curve: "secp384r1",
      transcript_format: "ELYSIUMX2-MERGE-V1|<q0 uncompressed hex>|<domain>|<ipv4>|<ipv6 expanded 8x4 lowercase>|<port decimal>|<sha256 mldsa65 pub hex>|<sha256 mlkem768 pub hex>",
      tweak: "t = SHA-384(transcript) interpreted as big-endian integer mod n",
      verification: "valid iff Q0 and live leaf key are on P-384 and Q0 + t(observed)*G == live_leaf_pub_key_hex == merged_public_key_q_hex",
      transcript: buildTaprootMergeTranscript(g.metadata.base_public_key_q0_hex, { domain: "example.com", ipv4: BINDING.ipv4, ipv6: g.metadata.bound_ipv6, port: "443", pqcMldsa65PubSha256: BINDING.pqcMldsa65PubSha256, pqcMlkem768PubSha256: BINDING.pqcMlkem768PubSha256 }),
      taproot_merge: g.metadata,
      live_leaf_pub_key_hex: gLive,
      issued_by_native_public_ca_example: { taproot_merge: meta, live_leaf_pub_key_hex: liveLeaf, discovery_ml_dsa_pk_sha256: sha(disc.ml_dsa_pk), discovery_ml_kem_pk_sha256: sha(disc.ml_kem_pk) },
      cases: [
        mk("exact match", {}, true),
        mk("equivalent uncompressed IPv6 / uppercase domain / numeric port", { domain: "EXAMPLE.COM", ipv6: "2001:DB8::10", port: 443 }, true),
        mk("wrong IPv4", { ipv4: "203.0.113.11" }, false),
        mk("wrong IPv6", { ipv6: "2001:db8::11" }, false),
        mk("wrong port", { port: 8443 }, false),
        mk("wrong domain", { domain: "evil.example.com" }, false),
        mk("swapped ML-DSA-65 hash", { pqcMldsa65PubSha256: "c3".repeat(32) }, false),
        mk("swapped ML-KEM-768 hash", { pqcMlkem768PubSha256: "d4".repeat(32) }, false),
        mk("tampered live TLS leaf public key (Q_TLS = Q0)", { liveLeafPubKeyHex: g.metadata.base_public_key_q0_hex }, false),
        mk("reverse compatibility: manifest without taproot_merge uses the standard path", {}, false, { scheme: undefined }),
      ],
    };
    // The reverse-compat case: absence of metadata is "not applicable", not a failure of the standard path.
    golden.cases[golden.cases.length - 1].expected_reason = "no taproot_merge metadata";
    const vectorsOut = process.env.TAPROOT_VECTORS_OUT || path.join(os.tmpdir(), "taproot-merge-golden-vectors.json");
    fs.writeFileSync(vectorsOut, JSON.stringify(golden, null, 2) + "\n");
  }, 60_000);

  it("reverse compatibility: issuance without taproot merge and a manifest without taproot_merge behave as before", async () => {
    const httpPort = await freePort();
    const ca = await startMockCa(httpPort);
    const work = tmp("issue-plain-");
    const stateDir = path.join(work, "state");
    const r = await issueNativeLetsEncryptP384({
      domain: "plain.example.com",
      agreeTos: true,
      directoryUrl: ca.directoryUrl,
      accountDir: path.join(work, "account"),
      certDir: path.join(work, "certs"),
      mode: "standalone",
      httpPort,
      httpHost: "127.0.0.1",
      pollIntervalMs: 20,
    });
    expect(r.ok).toBe(true);
    expect(r.taprootMerge).toBeUndefined();
    expect(fs.existsSync(path.join(path.dirname(r.certPath), "taproot-merge.json"))).toBe(false);
    const wrapper = await startWrapperServer({ certPath: r.certPath, keyPath: r.keyPath, upstreamUrl: "http://127.0.0.1:9", listenHost: "127.0.0.1", listenPort: 0, stateDir, tlsMode: false });
    cleanups.push(() => wrapper.close());
    const disc = await new Promise<any>((resolve, reject) => {
      http.get(wrapper.url.replace(/\/$/, "") + "/.well-known/elysiumx2-pqc", (res) => {
        let d = "";
        res.on("data", (c) => (d += c));
        res.on("end", () => resolve(JSON.parse(d)));
      }).on("error", reject);
    });
    expect("taproot_merge" in disc).toBe(false);
    expect(disc.ml_dsa_pk).toBeTruthy();
    expect(disc.binding_sig).toBeTruthy();
    // stale metadata that does not match the live leaf key is not advertised
    const other = generateTaprootMergedP384Key(BINDING);
    writeTaprootMergeMetadata(stateDir, other.metadata);
    const disc2 = await new Promise<any>((resolve, reject) => {
      http.get(wrapper.url.replace(/\/$/, "") + "/.well-known/elysiumx2-pqc", (res) => {
        let d = "";
        res.on("data", (c) => (d += c));
        res.on("end", () => resolve(JSON.parse(d)));
      }).on("error", reject);
    });
    expect("taproot_merge" in disc2).toBe(false);
  }, 60_000);
});
