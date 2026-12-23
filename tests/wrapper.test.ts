import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  PQC_HEADER_NAME,
  PqcTunnelClient,
  requestWithTlsCapture,
  startWrapperServer,
  verifyWrapperEndpoint,
  type RunningWrapper,
} from "../src/wrapper.js";

const tmpDirs: string[] = [];
const cleanups: Array<() => Promise<void>> = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

function generateCert(dir: string): { certPath: string; keyPath: string } {
  const certPath = path.join(dir, "server.crt");
  const keyPath = path.join(dir, "server.key");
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
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1,DNS:localhost",
    ],
    { stdio: "pipe" },
  );
  return { certPath, keyPath };
}

async function startBackendApp(): Promise<{
  url: string;
  receivedRequests: Array<{ method: string; url: string; body: string }>;
  close: () => Promise<void>;
}> {
  const receivedRequests: Array<{ method: string; url: string; body: string }> = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      receivedRequests.push({
        method: req.method ?? "GET",
        url: req.url ?? "/",
        body,
      });
      if (req.url === "/submit" && req.method === "POST") {
        const reply = JSON.stringify({
          ack: "backend-ack-plaintext",
          echoed: body,
        });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(reply);
        return;
      }
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ordinary-homepage-ok:" + (req.url ?? "/"));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  return {
    url: "http://127.0.0.1:" + port,
    receivedRequests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

afterEach(async () => {
  while (cleanups.length) {
    const fn = cleanups.pop()!;
    await fn();
  }
  while (tmpDirs.length) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Non-destructive PQC server wrapper & two-party tunnel", () => {
  it("completes discovery, live ML-KEM-768 + ML-DSA-65 handshake, and AEAD plaintext tunnel over legacy TLS 1.2 self-signed cert", async () => {
    const dir = makeTempDir("elysium-wrap-e2e-");
    const { certPath, keyPath } = generateCert(dir);
    const backend = await startBackendApp();
    cleanups.push(() => backend.close());

    const wrapper: RunningWrapper = await startWrapperServer({
      certPath,
      keyPath,
      upstreamUrl: backend.url,
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir: path.join(dir, "state"),
      kemSuite: "ML-KEM-768",
      defaultAead: "AES-256-GCM",
      minTlsVersion: "TLSv1.2",
      maxTlsVersion: "TLSv1.2",
    });
    cleanups.push(() => wrapper.close());

    // 1. Verify endpoint probe (F22: without Tier-1 child_delegation, greenLockReady must be false while verified/skipped tiers are reported honestly)
    const verify = await verifyWrapperEndpoint(wrapper.url, { insecure: true });
    expect(verify.childDelegationPresent).toBe(false);
    expect(verify.greenLockReady).toBe(false);
    expect(verify.tiersVerified).toContain("tls_leaf_pk_match");
    expect(verify.tiersVerified).toContain("ml_dsa_binding");
    expect(verify.tiersVerified).toContain("pqc_hybrid_handshake");
    expect(verify.tiersSkipped.some((s) => s.includes("dns_anchor_quorum"))).toBe(true);
    expect(verify.tlsProtocol).toBe("TLSv1.2");
    expect(verify.pqcHeaderPresent).toBe(true);
    expect(verify.pkTlsMatchesLiveCert).toBe(true);
    expect(verify.bindingSignatureValid).toBe(true);
    expect(verify.handshakeVerified).toBe(true);

    // 2. Two-party encrypted tunnel round-trip
    const client = new PqcTunnelClient(wrapper.url, { insecure: true, kemSuite: "ML-KEM-768", aead: "AES-256-GCM" });
    cleanups.push(async () => client.close());
    await client.connect();

    const secretPlaintext = "top-secret-user-plaintext-42";
    const result = await client.sendTunnelRequest({
      method: "POST",
      path: "/submit",
      headers: { "content-type": "text/plain" },
      bodyBase64: Buffer.from(secretPlaintext, "utf8").toString("base64"),
    });

    expect(result.httpStatus).toBe(200);
    // Wire payloads carry PQC AEAD ciphertext, NEVER plaintext
    expect(result.wireRequestBody).not.toContain(secretPlaintext);
    expect(result.wireResponseBody).not.toContain("backend-ack-plaintext");

    // Backend web app received clean readable plaintext
    expect(backend.receivedRequests).toHaveLength(1);
    expect(backend.receivedRequests[0].body).toBe(secretPlaintext);

    // Client decrypted the backend response cleanly
    expect(result.response).not.toBeNull();
    expect(result.response!.status).toBe(200);
    const decodedResp = JSON.parse(Buffer.from(result.response!.bodyBase64, "base64").toString("utf8"));
    expect(decodedResp).toEqual({
      ack: "backend-ack-plaintext",
      echoed: secretPlaintext,
    });
  });

  it("supports ML-KEM-1024 + ChaCha20-Poly1305", async () => {
    const dir = makeTempDir("elysium-wrap-1024-");
    const { certPath, keyPath } = generateCert(dir);
    const backend = await startBackendApp();
    cleanups.push(() => backend.close());

    const wrapper = await startWrapperServer({
      certPath,
      keyPath,
      upstreamUrl: backend.url,
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir: path.join(dir, "state"),
      kemSuite: "ML-KEM-1024",
      defaultAead: "ChaCha20-Poly1305",
    });
    cleanups.push(() => wrapper.close());

    const client = new PqcTunnelClient(wrapper.url, {
      insecure: true,
      kemSuite: "ML-KEM-1024",
      aead: "ChaCha20-Poly1305",
    });
    cleanups.push(async () => client.close());
    await client.connect();

    const res = await client.sendTunnelRequest({ method: "GET", path: "/chacha-ok" });
    expect(res.httpStatus).toBe(200);
    expect(Buffer.from(res.response!.bodyBase64, "base64").toString("utf8")).toBe(
      "ordinary-homepage-ok:/chacha-ok",
    );
  });

  it("fails closed and zeroizes keys on replay, AEAD tamper, and certificate mismatch", async () => {
    const dir = makeTempDir("elysium-wrap-failclosed-");
    const { certPath, keyPath } = generateCert(dir);
    const backend = await startBackendApp();
    cleanups.push(() => backend.close());

    const wrapper = await startWrapperServer({
      certPath,
      keyPath,
      upstreamUrl: backend.url,
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir: path.join(dir, "state"),
    });
    cleanups.push(() => wrapper.close());

    // Case A: Replay detection -> FAIL_CLOSED + zeroization
    const cReplay = new PqcTunnelClient(wrapper.url, { insecure: true });
    cleanups.push(async () => cReplay.close());
    const { sidHex: sidReplay } = await cReplay.connect();
    const ok1 = await cReplay.sendTunnelRequest({ method: "GET", path: "/one" });
    expect(ok1.httpStatus).toBe(200);

    const replayResp = await cReplay.sendTunnelRequest({ method: "GET", path: "/one" }, { sequenceOverride: 1 });
    expect(replayResp.httpStatus).toBe(403);
    expect(replayResp.rawError?.state).toBe("FAIL_CLOSED");
    const replayInfo = wrapper.getSessionInfo(sidReplay);
    expect(replayInfo?.state).toBe("FAIL_CLOSED");
    expect(replayInfo?.secretsZeroized).toBe(true);

    // Subsequent valid sequence number must stay FAIL_CLOSED
    const afterReplay = await cReplay.sendTunnelRequest({ method: "GET", path: "/two" }, { sequenceOverride: 2 });
    expect(afterReplay.httpStatus).toBe(403);

    // Case B: Tampered AEAD tag -> FAIL_CLOSED + zeroization
    const cTamper = new PqcTunnelClient(wrapper.url, { insecure: true });
    cleanups.push(async () => cTamper.close());
    const { sidHex: sidTamper } = await cTamper.connect();
    const tamperResp = await cTamper.sendTunnelRequest({ method: "GET", path: "/tamper" }, { tamperTag: true });
    expect(tamperResp.httpStatus).toBe(403);
    expect(tamperResp.rawError?.state).toBe("FAIL_CLOSED");
    expect(wrapper.getSessionInfo(sidTamper)?.secretsZeroized).toBe(true);

    // Case C: Certificate mismatch -> FAIL_CLOSED + zeroization
    const cCert = new PqcTunnelClient(wrapper.url, { insecure: true });
    cleanups.push(async () => cCert.close());
    const { sidHex: sidCert } = await cCert.connect();
    const certResp = await cCert.sendTunnelRequest(
      { method: "GET", path: "/swap" },
      { spoofPkHash: "0".repeat(64) },
    );
    expect(certResp.httpStatus).toBe(409);
    expect(certResp.rawError?.state).toBe("FAIL_CLOSED");
    expect(wrapper.getSessionInfo(sidCert)?.secretsZeroized).toBe(true);
  });

  it("recovers from DROP_DETECTED via RESYNC back to ACTIVE", async () => {
    const dir = makeTempDir("elysium-wrap-resync-");
    const { certPath, keyPath } = generateCert(dir);
    const backend = await startBackendApp();
    cleanups.push(() => backend.close());

    const wrapper = await startWrapperServer({
      certPath,
      keyPath,
      upstreamUrl: backend.url,
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir: path.join(dir, "state"),
      syncWindow: 8,
    });
    cleanups.push(() => wrapper.close());

    const client = new PqcTunnelClient(wrapper.url, { insecure: true });
    cleanups.push(async () => client.close());
    const { sidHex } = await client.connect();

    expect((await client.sendTunnelRequest({ method: "GET", path: "/first" })).httpStatus).toBe(200);

    // Jump past window (1 + 8 = 9) -> DROP_DETECTED
    const dropResp = await client.sendTunnelRequest({ method: "GET", path: "/gap" }, { sequenceOverride: 50 });
    expect(dropResp.httpStatus).toBe(409);
    expect(dropResp.rawError?.state).toBe("DROP_DETECTED");
    expect(wrapper.getSessionInfo(sidHex)?.state).toBe("DROP_DETECTED");

    // Resync with authenticated K_sync HMAC -> ACTIVE
    const resyncResp = await client.resync(50);
    expect(resyncResp.httpStatus).toBe(200);
    expect(resyncResp.body.state).toBe("ACTIVE");
    expect(wrapper.getSessionInfo(sidHex)?.state).toBe("ACTIVE");

    // Next sequence (51) succeeds
    const afterResync = await client.sendTunnelRequest({ method: "GET", path: "/recovered" });
    expect(afterResync.httpStatus).toBe(200);
    expect(Buffer.from(afterResync.response!.bodyBase64, "base64").toString("utf8")).toBe(
      "ordinary-homepage-ok:/recovered",
    );
  });

  it("passes ordinary non-ElysiumX2 browser traffic straight through untouched", async () => {
    const dir = makeTempDir("elysium-wrap-passthrough-");
    const { certPath, keyPath } = generateCert(dir);
    const backend = await startBackendApp();
    cleanups.push(() => backend.close());

    const wrapper = await startWrapperServer({
      certPath,
      keyPath,
      upstreamUrl: backend.url,
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir: path.join(dir, "state"),
    });
    cleanups.push(() => wrapper.close());

    const getResp = await requestWithTlsCapture(wrapper.url + "/index.html", { insecure: true });
    expect(getResp.status).toBe(200);
    expect(getResp.body).toBe("ordinary-homepage-ok:/index.html");
    expect(getResp.headers[PQC_HEADER_NAME]).toContain("v1; relay=");

    const postResp = await requestWithTlsCapture(wrapper.url + "/submit", {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: "standard-chrome-post",
      insecure: true,
    });
    expect(postResp.status).toBe(200);
    expect(JSON.parse(postResp.body)).toEqual({
      ack: "backend-ack-plaintext",
      echoed: "standard-chrome-post",
    });
  });
});
