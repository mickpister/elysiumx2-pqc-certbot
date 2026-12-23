import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { fromBase64, hex, randomBytes, sha3, spkiFromCertificate } from "../src/bytes.js";
import {
  createZkPossessionProof,
  signChildDelegation,
  verifyChildDelegation,
  verifyZkPossessionProof,
  type ChildDelegation,
  type ZkPossessionProof,
} from "../src/delegation.js";
import { generateWrapArtifacts } from "../src/systemd.js";
import {
  PqcTunnelClient,
  ZK_CHALLENGE_PATH,
  requestWithTlsCapture,
  startWrapperServer,
  verifyWrapperEndpoint,
  type WrapperConfig,
} from "../src/wrapper.js";

const tmpDirs: string[] = [];
const cleanups: Array<() => Promise<void>> = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

function generateRsaCert(dir: string, cn = "rsa.example.com"): { certPath: string; keyPath: string } {
  const certPath = path.join(dir, "rsa-fullchain.pem");
  const keyPath = path.join(dir, "rsa-privkey.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "30",
      "-nodes",
      "-subj",
      "/CN=" + cn,
      "-addext",
      "subjectAltName=DNS:" + cn + ",IP:127.0.0.1",
    ],
    { stdio: "pipe" },
  );
  return { certPath, keyPath };
}

function generateEcdsaCert(dir: string, cn = "ecdsa.example.com"): { certPath: string; keyPath: string } {
  const certPath = path.join(dir, "ecdsa-fullchain.pem");
  const keyPath = path.join(dir, "ecdsa-privkey.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "30",
      "-nodes",
      "-subj",
      "/CN=" + cn,
      "-addext",
      "subjectAltName=DNS:" + cn + ",IP:127.0.0.1",
    ],
    { stdio: "pipe" },
  );
  return { certPath, keyPath };
}

async function startBackend(): Promise<{ url: string; received: string[]; close: () => Promise<void> }> {
  const received: string[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      received.push(body);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, echo: body, path: req.url }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  return {
    url: "http://127.0.0.1:" + port,
    received,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

afterEach(async () => {
  while (cleanups.length) {
    await cleanups.pop()!();
  }
  while (tmpDirs.length) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe("v2 Sign-Once Child Delegation, Zero-Parent-Key Runtime, ZK-PoK & DNS Anchor", () => {
  it("bootstraps with RSA parent key, deletes parent key, and serves both v1 and v2 browsers with zero parent-key access", async () => {
    const dir = makeTempDir("elysium-v2-rsa-");
    const { certPath, keyPath } = generateRsaCert(dir, "vault.example.com");
    const leafPem = fs.readFileSync(certPath, "utf8");
    const pkTls = spkiFromCertificate(leafPem);

    const backend = await startBackend();
    cleanups.push(() => backend.close());

    const stateDir = path.join(dir, "state");
    const artifacts = generateWrapArtifacts({
      certPath,
      keyPath,
      upstreamUrl: backend.url,
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir,
    });

    // Verify parent key path is NEVER stored in wrapper.json or server-keyring.json
    const wrapperJsonText = fs.readFileSync(artifacts.configPath, "utf8");
    const keyringJsonText = fs.readFileSync(artifacts.keyringPath, "utf8");
    expect(wrapperJsonText).not.toContain("keyPath");
    expect(wrapperJsonText).not.toContain("privkey");
    expect(keyringJsonText).not.toContain("PRIVATE KEY");
    expect(artifacts.childDelegation).not.toBeNull();
    expect(artifacts.childDelegation!.parent_alg).toBe("RSA-SHA256");
    expect(artifacts.dnsAnchorRecord).toBe(
      '_elysiumx2-pqc.vault.example.com IN TXT "v=elysiumx2-pqc-v2; child_dsa_sha3=' +
        artifacts.pkChildDsaSha3_256 +
        '"',
    );

    // DELETE the parent TLS private key completely before starting the live daemon!
    fs.unlinkSync(keyPath);
    expect(fs.existsSync(keyPath)).toBe(false);

    const loadedConfig = JSON.parse(wrapperJsonText) as WrapperConfig;
    const wrapper = await startWrapperServer(loadedConfig);
    cleanups.push(() => wrapper.close());

    // 1. Standalone ZK challenge endpoint verification
    const zkSid = randomBytes(32);
    const zkChallenge = randomBytes(32);
    const zkHttp = await requestWithTlsCapture(wrapper.url + ZK_CHALLENGE_PATH, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ sid: hex(zkSid), challenge: hex(zkChallenge) }),
    });
    expect(zkHttp.status).toBe(200);
    const zkBody = JSON.parse(zkHttp.body) as { zk_proof: ZkPossessionProof };
    expect(
      verifyZkPossessionProof(zkBody.zk_proof, fromBase64(wrapper.discovery.zk_pub_y), pkTls, zkChallenge, zkSid),
    ).toBe(true);

    // 2. v1 browser (ignores v2 fields) completes full K_sess AEAD plaintext tunnel round-trip
    const v1Client = new PqcTunnelClient(wrapper.url, { protocolVersion: "v1" });
    cleanups.push(async () => v1Client.close());
    await v1Client.connect(pkTls);
    const v1Res = await v1Client.sendTunnelRequest({
      method: "POST",
      path: "/v1-msg",
      bodyBase64: Buffer.from("hello-from-v1-browser", "utf8").toString("base64"),
    });
    expect(v1Res.httpStatus).toBe(200);
    expect(v1Res.wireRequestBody).not.toContain("hello-from-v1-browser");
    expect(JSON.parse(Buffer.from(v1Res.response!.bodyBase64, "base64").toString("utf8")).echo).toBe(
      "hello-from-v1-browser",
    );

    // 3. v2 browser (verifies parent_delegation_sig + ZK-PoK + DNS anchor) completes full K_sess AEAD plaintext tunnel round-trip
    const v2Client = new PqcTunnelClient(wrapper.url, {
      protocolVersion: "v2",
      requireDelegation: true,
      expectedDnsChildDsaSha3: artifacts.pkChildDsaSha3_256,
    });
    cleanups.push(async () => v2Client.close());
    await v2Client.connect(pkTls);
    const v2Res = await v2Client.sendTunnelRequest({
      method: "POST",
      path: "/v2-msg",
      bodyBase64: Buffer.from("hello-from-v2-zk-browser", "utf8").toString("base64"),
    });
    expect(v2Res.httpStatus).toBe(200);
    expect(v2Res.wireRequestBody).not.toContain("hello-from-v2-zk-browser");
    expect(JSON.parse(Buffer.from(v2Res.response!.bodyBase64, "base64").toString("utf8")).echo).toBe(
      "hello-from-v2-zk-browser",
    );

    // 4. verifyWrapperEndpoint confirms v2 + child_delegation + zkChallenge + greenLockReady
    const verify = await verifyWrapperEndpoint(wrapper.url, { overridePkTls: pkTls });
    expect(verify.greenLockReady).toBe(true);
    expect(verify.v2Supported).toBe(true);
    expect(verify.childDelegationPresent).toBe(true);
    expect(verify.childDelegationValid).toBe(true);
    expect(verify.zkChallengeVerified).toBe(true);
  });

  it("supports ECDSA P-256 parent TLS keys for sign-once child delegation", async () => {
    const dir = makeTempDir("elysium-v2-ecdsa-");
    const { certPath, keyPath } = generateEcdsaCert(dir, "ecdsa.example.org");
    const pkTls = spkiFromCertificate(fs.readFileSync(certPath, "utf8"));

    const artifacts = generateWrapArtifacts({
      certPath,
      keyPath,
      upstreamUrl: "http://127.0.0.1:8080",
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir: path.join(dir, "state"),
    });

    expect(artifacts.childDelegation).not.toBeNull();
    expect(artifacts.childDelegation!.parent_alg).toBe("ECDSA-SHA256");
    expect(verifyChildDelegation(artifacts.childDelegation!, pkTls).valid).toBe(true);
  });

  it("fails closed on tampered child_delegation, expired valid_until, forged ZK proof, and DNS anchor mismatch", async () => {
    const dir = makeTempDir("elysium-v2-fail-");
    const { certPath, keyPath } = generateRsaCert(dir, "strict.example.com");
    const leafPem = fs.readFileSync(certPath, "utf8");
    const parentKeyPem = fs.readFileSync(keyPath, "utf8");
    const pkTls = spkiFromCertificate(leafPem);

    const backend = await startBackend();
    cleanups.push(() => backend.close());

    const stateDir = path.join(dir, "state");
    const artifacts = generateWrapArtifacts({
      certPath,
      keyPath,
      upstreamUrl: backend.url,
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir,
    });

    // A. Tampered child_delegation fails verification
    const tampered: ChildDelegation = {
      ...artifacts.childDelegation!,
      domain: "evil.example.com",
    };
    const tamperCheck = verifyChildDelegation(tampered, pkTls);
    expect(tamperCheck.valid).toBe(false);

    // B. Expired valid_until fails verification
    const wrapper = await startWrapperServer(artifacts.config);
    cleanups.push(() => wrapper.close());
    const expired = signChildDelegation({
      leafCertPem: leafPem,
      parentKeyPem,
      keyring: wrapper.keyring,
      domain: "strict.example.com",
      validDays: 1,
      now: new Date(Date.now() - 5 * 24 * 60 * 60 * 1000),
    });
    const expiredCheck = verifyChildDelegation(expired, pkTls);
    expect(expiredCheck.valid).toBe(false);
    expect(expiredCheck.reason).toContain("expired");

    // C. Forged Schnorr ZK-PoK fails verification
    const sid = randomBytes(32);
    const challenge = randomBytes(32);
    const realProof = createZkPossessionProof({
      zkSecretScalar: wrapper.keyring.zkSecretScalar,
      zkPubY: wrapper.keyring.zkPubY,
      pkTls,
      challenge,
      sid,
    });
    expect(verifyZkPossessionProof(realProof, wrapper.keyring.zkPubY, pkTls, challenge, sid)).toBe(true);

    const forgedS = fromBase64(realProof.response_s);
    forgedS[0] ^= 0x01;
    const forgedProof: ZkPossessionProof = {
      ...realProof,
      response_s: Buffer.from(forgedS).toString("base64"),
    };
    expect(verifyZkPossessionProof(forgedProof, wrapper.keyring.zkPubY, pkTls, challenge, sid)).toBe(false);
    // Wrong challenge also fails
    expect(verifyZkPossessionProof(realProof, wrapper.keyring.zkPubY, pkTls, randomBytes(32), sid)).toBe(false);

    // D. DNS anchor mismatch fails closed on client connect
    const badDnsClient = new PqcTunnelClient(wrapper.url, {
      protocolVersion: "v2",
      requireDelegation: true,
      expectedDnsChildDsaSha3: hex(sha3(randomBytes(32))),
    });
    cleanups.push(async () => badDnsClient.close());
    await expect(badDnsClient.connect(pkTls)).rejects.toThrow("DNS anchor child_dsa_sha3 mismatch");
  });
});
