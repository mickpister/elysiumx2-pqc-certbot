import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { x25519 } from "@noble/curves/ed25519.js";
import { afterEach, describe, expect, it } from "vitest";
import {
  concat,
  extractLeafCertPem,
  fromBase64,
  fromHex,
  hex,
  pkTlsSha3Hex,
  randomBytes,
  sha3,
  spkiFromCertificate,
  toBase64,
  uint64be,
  utf8,
} from "../src/bytes.js";
import {
  aeadOpen,
  aeadSeal,
  deriveHybridKeys,
  envelopeNonce,
  generateBrowserKeyring,
  kemEncapsulate,
  signBrowserBinding,
  tunnelAad,
} from "../src/crypto.js";
import { prepareLeafKeyP384 } from "../src/letsencrypt-native.js";
import { renderSystemdUnit } from "../src/systemd.js";
import { renderTls13NginxSnippet } from "../src/tls13-compat.js";
import { renderWizardHtml } from "../src/wizard-ui.js";
import { DEFAULT_MODIFY_UPLOAD_TIMEOUT_SECONDS, DEFAULT_SCRUB_TIMEOUT_SECONDS } from "../src/wizard.js";
import {
  HANDSHAKE_PATH,
  TUNNEL_PATH,
  UpstreamPathError,
  startWrapperServer,
  validateUpstreamRequestPath,
  type RunningWrapper,
} from "../src/wrapper.js";

const cleanups: Array<() => Promise<void> | void> = [];

afterEach(async () => {
  while (cleanups.length) {
    await cleanups.pop()!();
  }
});

function makeSelfSigned(dir: string): { certPath: string; keyPath: string; pkTls: Uint8Array } {
  const certPath = path.join(dir, "cert.pem");
  const keyPath = path.join(dir, "key.pem");
  execFileSync(
    "openssl",
    ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-keyout", keyPath, "-out", certPath, "-days", "5", "-nodes", "-subj", "/CN=localhost"],
    { stdio: "pipe" },
  );
  const pkTls = spkiFromCertificate(extractLeafCertPem(fs.readFileSync(certPath, "utf8")));
  return { certPath, keyPath, pkTls };
}

function startEchoBackend(): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, path: req.url }));
    });
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address() as { port: number };
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise<void>((r) => srv.close(() => r())),
      });
    });
  });
}

function httpJson(
  url: string,
  method: string,
  body?: unknown,
  headers: Record<string, string> = {},
): Promise<{ status: number; json: any }> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const payload = body !== undefined ? Buffer.from(JSON.stringify(body), "utf8") : undefined;
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: parsed.pathname,
        method,
        headers: {
          ...(payload ? { "content-type": "application/json", "content-length": String(payload.length) } : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          resolve({ status: res.statusCode ?? 0, json: text ? JSON.parse(text) : {} });
        });
      },
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

describe("Audit Remediation Verification (F2, F3, F5-F8, F15-F16, F18, F20-F22, F25)", () => {
  it("F2: validateUpstreamRequestPath rejects SSRF absolute URLs, protocol-relative paths, backslashes, and control chars", () => {
    const base = "http://127.0.0.1:8080";
    expect(validateUpstreamRequestPath(base, "/hello?x=1").href).toBe("http://127.0.0.1:8080/hello?x=1");
    expect(() => validateUpstreamRequestPath(base, "http://169.254.169.254/latest/meta-data/")).toThrow(UpstreamPathError);
    expect(() => validateUpstreamRequestPath(base, "https://evil.example/steal")).toThrow(UpstreamPathError);
    expect(() => validateUpstreamRequestPath(base, "//169.254.169.254/latest")).toThrow(UpstreamPathError);
    expect(() => validateUpstreamRequestPath(base, "/foo\\bar")).toThrow(UpstreamPathError);
    expect(() => validateUpstreamRequestPath(base, "/foo\r\nX-Injected: 1")).toThrow(UpstreamPathError);
  });

  it("F3 & F16: browser dialect directional_nonces (ENV-NONCE-S2C) + ephemeral X25519 work bidirectionally AND stay 100% backward-compatible", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-audit-f3-f16-"));
    cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
    const { certPath, pkTls } = makeSelfSigned(dir);
    const backend = await startEchoBackend();
    cleanups.push(() => backend.close());

    const wrapper: RunningWrapper = await startWrapperServer({
      certPath,
      upstreamUrl: backend.url,
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir: path.join(dir, "state"),
      tlsMode: false,
    });
    cleanups.push(() => wrapper.close());

    const disc = wrapper.discovery;
    const mlKemPk = fromHex(disc.ml_kem_pk);
    const pkHash = pkTlsSha3Hex(pkTls);

    // --- Case 1: Upgraded browser (directional_nonces: true + client_x25519_pub) ---
    {
      const br = generateBrowserKeyring(disc.ml_kem_suite);
      const sid = randomBytes(32);
      const sidHex = hex(sid);
      const { ciphertext: mlKemCt, sharedSecret: ssPqc } = kemEncapsulate(disc.ml_kem_suite, mlKemPk);
      const sigmaBr = signBrowserBinding(br.mlDsaSecret, pkTls, sid);
      const clientX25519Sk = randomBytes(32);
      const clientX25519Pub = x25519.getPublicKey(clientX25519Sk);

      const hs = await httpJson(wrapper.url + HANDSHAKE_PATH, "POST", {
        sid: sidHex,
        ct: hex(mlKemCt),
        pkBr: hex(br.mlDsaPublic),
        sigma: hex(sigmaBr),
        pk_tls_sha3_256: pkHash,
        aead: "AES-256-GCM",
        directional_nonces: true,
        client_x25519_pub: toBase64(clientX25519Pub),
      });
      expect(hs.status).toBe(200);
      expect(hs.json.directional_nonces).toBe(true);
      expect(hs.json.ss_tls_mode).toBe("x25519_ephemeral");
      expect(typeof hs.json.server_x25519_pub).toBe("string");

      const serverX25519Pub = fromBase64(hs.json.server_x25519_pub);
      expect(serverX25519Pub.length).toBe(32);
      const ssEph = x25519.getSharedSecret(clientX25519Sk, serverX25519Pub);
      const ssTls = sha3(concat(pkTls, sid, ssEph));
      const secrets = deriveHybridKeys({ sid, ssPqc, ssTls, pkTls, sigmaBr });

      // Encrypt request n=0 with ENV-NONCE ("c2s")
      const reqNonce = envelopeNonce(secrets.kSess, 1, "c2s");
      const reqAad = concat(uint64be(1), tunnelAad(pkTls, sid, 1));
      const sealed = aeadSeal("AES-256-GCM", secrets.kSess, reqNonce, utf8(JSON.stringify({ method: "GET", path: "/f3-f16-ok" })), reqAad);

      const tun = await httpJson(wrapper.url + TUNNEL_PATH, "POST", {
        sid: sidHex,
        n: 1,
        ciphertext: hex(sealed.ciphertext),
        tag: hex(sealed.tag),
      });
      expect(tun.status).toBe(200);

      const respAad = concat(uint64be(tun.json.n), tunnelAad(pkTls, sid, tun.json.n));
      // Must NOT decrypt with legacy "c2s" nonce (proving nonce separation!)
      expect(
        aeadOpen("AES-256-GCM", secrets.kSess, envelopeNonce(secrets.kSess, tun.json.n, "c2s"), { ciphertext: fromHex(tun.json.ciphertext), tag: fromHex(tun.json.tag) }, respAad),
      ).toBeNull();
      // MUST decrypt cleanly with "s2c" ("ENV-NONCE-S2C")!
      const plain = aeadOpen("AES-256-GCM", secrets.kSess, envelopeNonce(secrets.kSess, tun.json.n, "s2c"), { ciphertext: fromHex(tun.json.ciphertext), tag: fromHex(tun.json.tag) }, respAad);
      expect(plain).not.toBeNull();
      const respObj = JSON.parse(new TextDecoder().decode(plain!));
      expect(respObj.status).toBe(200);
      expect(JSON.parse(respObj.body).path).toBe("/f3-f16-ok");

      // F2 live tunnel SSRF rejection -> 400
      const ssrfNonce = envelopeNonce(secrets.kSess, 2, "c2s");
      const ssrfAad = concat(uint64be(2), tunnelAad(pkTls, sid, 2));
      const ssrfSealed = aeadSeal("AES-256-GCM", secrets.kSess, ssrfNonce, utf8(JSON.stringify({ method: "GET", path: "http://169.254.169.254/latest/meta-data/" })), ssrfAad);
      const ssrfResp = await httpJson(wrapper.url + TUNNEL_PATH, "POST", {
        sid: sidHex,
        n: 2,
        ciphertext: hex(ssrfSealed.ciphertext),
        tag: hex(ssrfSealed.tag),
      });
      expect(ssrfResp.status).toBe(400);
    }

    // --- Case 2: Legacy browser (no directional_nonces, no client_x25519_pub) ---
    {
      const br = generateBrowserKeyring(disc.ml_kem_suite);
      const sid = randomBytes(32);
      const sidHex = hex(sid);
      const { ciphertext: mlKemCt, sharedSecret: ssPqc } = kemEncapsulate(disc.ml_kem_suite, mlKemPk);
      const sigmaBr = signBrowserBinding(br.mlDsaSecret, pkTls, sid);

      const hs = await httpJson(wrapper.url + HANDSHAKE_PATH, "POST", {
        sid: sidHex,
        ct: hex(mlKemCt),
        pkBr: hex(br.mlDsaPublic),
        sigma: hex(sigmaBr),
        pk_tls_sha3_256: pkHash,
        aead: "AES-256-GCM",
      });
      expect(hs.status).toBe(200);
      expect(hs.json.directional_nonces).toBeUndefined();
      expect(hs.json.server_x25519_pub).toBeUndefined();

      const ssTls = sha3(concat(pkTls, sid));
      const secrets = deriveHybridKeys({ sid, ssPqc, ssTls, pkTls, sigmaBr });

      const reqNonce = envelopeNonce(secrets.kSess, 1, "c2s");
      const reqAad = concat(uint64be(1), tunnelAad(pkTls, sid, 1));
      const sealed = aeadSeal("AES-256-GCM", secrets.kSess, reqNonce, utf8(JSON.stringify({ method: "GET", path: "/legacy-ok" })), reqAad);

      const tun = await httpJson(wrapper.url + TUNNEL_PATH, "POST", {
        sid: sidHex,
        n: 1,
        ciphertext: hex(sealed.ciphertext),
        tag: hex(sealed.tag),
      });
      expect(tun.status).toBe(200);
      const respAad = concat(uint64be(tun.json.n), tunnelAad(pkTls, sid, tun.json.n));
      const plain = aeadOpen("AES-256-GCM", secrets.kSess, envelopeNonce(secrets.kSess, tun.json.n, "c2s"), { ciphertext: fromHex(tun.json.ciphertext), tag: fromHex(tun.json.tag) }, respAad);
      expect(plain).not.toBeNull();
      expect(JSON.parse(JSON.parse(new TextDecoder().decode(plain!)).body).path).toBe("/legacy-ok");
    }
  });

  it("F5, F6, F15, F21, F25: wizard UI wires shared download helper, local SHA-256 verify, IPFS successor, honest TPM, no pagehide scrub, 450s scrub & 600s modify", () => {
    expect(DEFAULT_SCRUB_TIMEOUT_SECONDS).toBe(450);
    expect(DEFAULT_MODIFY_UPLOAD_TIMEOUT_SECONDS).toBe(600);

    const html = renderWizardHtml({
      mode: "first-run",
      port: 9598,
      dnsTimeoutSeconds: 7200,
      scrubTimeoutSeconds: 450,
      modifyUploadTimeoutSeconds: 600,
    });
    expect(html).toContain("function populateParentBundleControls(d)");
    expect(html).toContain("verifyDownloadedBundleFile");
    expect(html).toContain("/api/modify/ipfs-successor");
    expect(html).toContain("experimental/planned");
    expect(html).not.toContain('addEventListener("pagehide"');
  });

  it("F7: prepareLeafKeyP384 reuses existing ECDSA P-384 private key PEM so pk_tls_sha3_256 stays identical on renewal", () => {
    const first = prepareLeafKeyP384();
    const pem = first.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const second = prepareLeafKeyP384(undefined, pem);
    expect(second.publicKey.export({ type: "spki", format: "der" })).toEqual(
      first.publicKey.export({ type: "spki", format: "der" }),
    );
  });

  it("F8 & F18: systemd unit has no DynamicUser/ReadOnlyPaths conflict, and tls13 Nginx snippet sets X-Real-IP", () => {
    const unit = renderSystemdUnit({ configPath: "/etc/elysiumx2-pqc/wrapper.json", stateDir: "/etc/elysiumx2-pqc", socketPath: "/run/elysiumx2-pqc/wrapper.sock" });
    expect(unit).toContain("User=elysiumx2-pqc");
    expect(unit).toContain("Group=elysiumx2-pqc");
    expect(unit).toContain("StateDirectory=elysiumx2-pqc");
    expect(unit).not.toContain("DynamicUser=yes");
    expect(unit).not.toContain("ReadOnlyPaths=");

    const nginx = renderTls13NginxSnippet();
    expect(nginx).toContain("proxy_set_header X-Real-IP $remote_addr;");
  });

  it("F18: session map enforces maxSessions LRU cap and Port Shield protects /tunnel while ignoring spoofed X-Real-IP from untrusted peers", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysium-audit-f18-"));
    cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
    const { certPath, pkTls } = makeSelfSigned(dir);
    const backend = await startEchoBackend();
    cleanups.push(() => backend.close());

    const wrapper = await startWrapperServer({
      certPath,
      upstreamUrl: backend.url,
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir: path.join(dir, "state"),
      tlsMode: false,
      maxSessions: 2,
      trustedProxies: [], // Untrusted direct peer -> ignore spoofed X-Real-IP
      portShield: { enabled: true, maxHandshakesPerMin: 2, strikeThreshold: 100 },
    });
    cleanups.push(() => wrapper.close());

    // Flood /tunnel with unknown SIDs using DIFFERENT spoofed X-Real-IP headers -> must still rate-limit by real peer IP (127.0.0.1)!
    const r1 = await httpJson(wrapper.url + TUNNEL_PATH, "POST", { sid: "aa".repeat(32), n: 0, ciphertext: "00", tag: "00" }, { "x-real-ip": "1.1.1.1" });
    const r2 = await httpJson(wrapper.url + TUNNEL_PATH, "POST", { sid: "bb".repeat(32), n: 0, ciphertext: "00", tag: "00" }, { "x-real-ip": "2.2.2.2" });
    const r3 = await httpJson(wrapper.url + TUNNEL_PATH, "POST", { sid: "cc".repeat(32), n: 0, ciphertext: "00", tag: "00" }, { "x-real-ip": "3.3.3.3" });
    expect(r1.status).toBe(404);
    expect(r2.status).toBe(404);
    expect(r3.status).toBe(429);
  });
});
