import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { spkiFromCertificate } from "../src/bytes.js";
import { loadOrCreateServerKeyring } from "../src/crypto.js";
import {
  computeEndpointBindingContext,
  createZkPossessionProof,
  endpointFirewallHash,
  matchesAllowedHost,
  matchesBoundIp,
  signChildDelegation,
  verifyChildDelegation,
  verifyZkPossessionProof,
  type EndpointFirewallPolicy,
} from "../src/delegation.js";
import {
  detectControlPanels,
  detectTpm2,
  discoverEnvironment,
  parsePortList,
} from "../src/discover.js";
import { generateWrapArtifacts } from "../src/systemd.js";
import {
  PqcTunnelClient,
  requestWithTlsCapture,
  startWrapperServer,
  verifyWrapperEndpoint,
} from "../src/wrapper.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function generateSelfSignedCert(dir: string, cn = "firewall.example.test"): { certPath: string; keyPath: string } {
  const certPath = path.join(dir, "leaf.crt");
  const keyPath = path.join(dir, "leaf.key");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-days",
      "30",
      "-subj",
      "/CN=" + cn,
      "-addext",
      "subjectAltName=DNS:" + cn + ",DNS:*." + cn,
      "-keyout",
      keyPath,
      "-out",
      certPath,
    ],
    { stdio: "ignore" },
  );
  return { certPath, keyPath };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

describe("v2.0.0 Cryptographic Certificate-Firewall, Discovery, Unix Socket & TLS-Terminator Verify", () => {
  it("discovers control panels, TPM 2.0 devices, and parses custom port ranges", () => {
    const fakeRoot = makeTempDir("elysiumx2-discover-");
    fs.mkdirSync(path.join(fakeRoot, "usr/local/psa"), { recursive: true });
    fs.mkdirSync(path.join(fakeRoot, "dev"), { recursive: true });
    fs.writeFileSync(path.join(fakeRoot, "dev/tpmrm0"), "");

    const panels = detectControlPanels(fakeRoot, []);
    expect(panels.some((p) => p.kind === "plesk")).toBe(true);

    const tpm = detectTpm2(fakeRoot);
    expect(tpm.available).toBe(true);
    expect(tpm.devicePath).toBe("/dev/tpmrm0");

    expect(parsePortList("80, 443, 8545, 9000-9002")).toEqual([80, 443, 8545, 9000, 9001, 9002]);

    const full = discoverEnvironment({ root: fakeRoot, stateDir: path.join(fakeRoot, "etc/elysiumx2-pqc") });
    expect(full.tpm.available).toBe(true);
    expect(full.existingInstall.installed).toBe(false);
    expect(full.portPresets.length).toBeGreaterThanOrEqual(4);
  });

  it("embeds endpoint_firewall into signed child delegation, rejects tampering, and binds ZK context", () => {
    const dir = makeTempDir("elysiumx2-fw-");
    const { certPath, keyPath } = generateSelfSignedCert(dir);
    const leafPem = fs.readFileSync(certPath, "utf8");
    const keyPem = fs.readFileSync(keyPath, "utf8");
    const pkTls = spkiFromCertificate(leafPem);
    const { keyring } = loadOrCreateServerKeyring(path.join(dir, "state"), "ML-KEM-1024");

    const policy: EndpointFirewallPolicy = {
      root_domain: "firewall.example.test",
      allowed_hosts: ["firewall.example.test", "*.firewall.example.test"],
      bound_ips: ["203.0.113.10", "10.0.0.0/24"],
      bound_ports: [80, 443, 8443, 8545],
      scope: "SESSION_AUTH_ONLY",
    };

    const delegation = signChildDelegation({
      leafCertPem: leafPem,
      parentKeyPem: keyPem,
      keyring,
      domain: "firewall.example.test",
      endpointFirewall: policy,
    });

    expect(delegation.ep_sha3).toBe(endpointFirewallHash(policy));
    expect(verifyChildDelegation(delegation, pkTls).valid).toBe(true);

    // Tampering with bound_ports or bound_ips MUST fail closed
    const tamperedPorts = structuredClone(delegation);
    tamperedPorts.endpoint_firewall!.bound_ports.push(9999);
    expect(verifyChildDelegation(tamperedPorts, pkTls).valid).toBe(false);

    // Host & IP matching helpers
    expect(matchesAllowedHost("api.firewall.example.test", policy.allowed_hosts)).toBe(true);
    expect(matchesAllowedHost("evil.example.org", policy.allowed_hosts)).toBe(false);
    expect(matchesBoundIp("203.0.113.10", policy.bound_ips)).toBe(true);
    expect(matchesBoundIp("10.0.0.42", policy.bound_ips)).toBe(true);
    expect(matchesBoundIp("198.51.100.7", policy.bound_ips)).toBe(false);

    // Endpoint-bound ZK-PoK transcript binding
    const sid = crypto.randomBytes(32);
    const challenge = crypto.randomBytes(32);
    const nonce = crypto.randomBytes(16);
    const ctxGood = computeEndpointBindingContext({
      rootDomain: "firewall.example.test",
      urlHost: "api.firewall.example.test",
      peerIp: "203.0.113.10",
      peerPort: 443,
      pkTls,
      nonce,
    });
    const ctxWrongPort = computeEndpointBindingContext({
      rootDomain: "firewall.example.test",
      urlHost: "api.firewall.example.test",
      peerIp: "203.0.113.10",
      peerPort: 9999,
      pkTls,
      nonce,
    });
    const proof = createZkPossessionProof({
      zkSecretScalar: keyring.zkSecretScalar,
      zkPubY: keyring.zkPubY,
      pkTls,
      challenge,
      sid,
      endpointContext: ctxGood,
    });
    expect(verifyZkPossessionProof(proof, keyring.zkPubY, pkTls, challenge, sid, ctxGood)).toBe(true);
    expect(verifyZkPossessionProof(proof, keyring.zkPubY, pkTls, challenge, sid, ctxWrongPort)).toBe(false);
  });

  it("runs over Unix Domain Socket, emits Unix snippets, enforces endpoint firewall, and passes verify behind a TLS terminator", async () => {
    const dir = makeTempDir("elysiumx2-unix-");
    const { certPath, keyPath } = generateSelfSignedCert(dir, "unix.example.test");
    const stateDir = path.join(dir, "state");
    const sockPath = path.join(dir, "wrapper.sock");

    // Local upstream app
    const upstream = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, backend: "unix-socket-upstream" }));
    });
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", () => r()));
    const upPort = (upstream.address() as { port: number }).port;

    const policy: EndpointFirewallPolicy = {
      root_domain: "unix.example.test",
      allowed_hosts: ["unix.example.test", "*.unix.example.test"],
      bound_ips: ["127.0.0.1"],
      bound_ports: [443, 8443],
      scope: "SESSION_AUTH_ONLY",
    };

    const artifacts = generateWrapArtifacts({
      certPath,
      keyPath,
      domain: "unix.example.test",
      upstreamUrl: `http://127.0.0.1:${upPort}`,
      socketPath: sockPath,
      endpointFirewall: policy,
      stateDir,
      kemSuite: "ML-KEM-1024",
    });

    expect(artifacts.nginxSnippet).toContain("http://unix:" + sockPath + ":");
    expect(artifacts.apacheSnippet).toContain("unix:" + sockPath + "|http://localhost");
    expect(artifacts.caddySnippet).toContain("reverse_proxy unix/" + sockPath);

    // Start zero-parent-key wrapper on Unix Domain Socket
    const wrapper = await startWrapperServer(artifacts.config);
    expect(wrapper.socketPath).toBe(path.resolve(sockPath));
    expect(fs.existsSync(sockPath)).toBe(true);

    // Start an HTTPS TLS terminator (simulating Nginx/Apache terminating TLS and forwarding to Unix socket)
    const tlsProxy = https.createServer(
      {
        key: fs.readFileSync(keyPath, "utf8"),
        cert: fs.readFileSync(certPath, "utf8"),
      },
      (req, res) => {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const body = Buffer.concat(chunks);
          const proxyReq = http.request(
            {
              socketPath: sockPath,
              path: req.url,
              method: req.method,
              headers: {
                ...req.headers,
                "x-forwarded-host": "unix.example.test",
                "x-forwarded-port": "443",
              },
            },
            (proxyRes) => {
              res.writeHead(proxyRes.statusCode ?? 502, proxyRes.headers);
              proxyRes.pipe(res);
            },
          );
          proxyReq.on("error", (err) => {
            res.writeHead(502);
            res.end(String(err));
          });
          if (body.length) proxyReq.write(body);
          proxyReq.end();
        });
      },
    );
    await new Promise<void>((r) => tlsProxy.listen(0, "127.0.0.1", () => r()));
    const tlsPort = (tlsProxy.address() as { port: number }).port;

    try {
      // 1. Direct Unix socket PQC v2 client handshake + AEAD tunnel
      const pkTls = spkiFromCertificate(fs.readFileSync(certPath, "utf8"));
      const unixClient = new PqcTunnelClient("http://localhost", {
        kemSuite: "ML-KEM-1024",
        protocolVersion: "v2",
        requireDelegation: true,
        socketPath: sockPath,
      });
      await unixClient.connect(pkTls);
      const tunResp = await unixClient.sendTunnelRequest({ method: "GET", path: "/hello" });
      expect(tunResp.httpStatus).toBe(200);
      expect(JSON.parse(Buffer.from(tunResp.response!.bodyBase64, "base64").toString("utf8"))).toEqual({
        ok: true,
        backend: "unix-socket-upstream",
      });
      unixClient.close();

      // 2. Endpoint firewall rejects unauthorized host & unauthorized port (403 FAIL_CLOSED)
      const badHost = await requestWithTlsCapture("http://localhost/.well-known/elysiumx2-pqc", {
        socketPath: sockPath,
        headers: { "x-forwarded-host": "rogue.attacker.tld", "x-forwarded-port": "443" },
      });
      expect(badHost.status).toBe(403);
      expect(badHost.body).toContain("FAIL_CLOSED");

      const badPort = await requestWithTlsCapture("http://localhost/.well-known/elysiumx2-pqc", {
        socketPath: sockPath,
        headers: { "x-forwarded-host": "unix.example.test", "x-forwarded-port": "9999" },
      });
      expect(badPort.status).toBe(403);
      expect(badPort.body).toContain("FAIL_CLOSED");

      // 3. verifyWrapperEndpoint behind HTTPS TLS terminator MUST pass Green-Lock Ready!
      const verified = await verifyWrapperEndpoint(`https://127.0.0.1:${tlsPort}`, { insecure: true });
      expect(verified.greenLockReady).toBe(true);
      expect(verified.pkTlsMatchesLiveCert).toBe(true);
      expect(verified.bindingSignatureValid).toBe(true);
      expect(verified.childDelegationValid).toBe(true);
      expect(verified.zkChallengeVerified).toBe(true);
      expect(verified.handshakeVerified).toBe(true);
      expect(verified.errors).toEqual([]);
    } finally {
      await new Promise<void>((r) => tlsProxy.close(() => r()));
      await wrapper.close();
      await new Promise<void>((r) => upstream.close(() => r()));
    }
  });
});
