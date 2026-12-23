import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import {
  HTTP01_CHALLENGE_PREFIX,
  LETSENCRYPT_PRODUCTION_DIRECTORY,
  LETSENCRYPT_STAGING_DIRECTORY,
  b64url,
  buildPkcs10CsrP384,
  checkLeafCertRenewal,
  detectWebrootForDomain,
  issueNativeLetsEncryptP384,
} from "../src/letsencrypt-native.js";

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

async function freePort(): Promise<number> {
  const s = http.createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", () => r()));
  const p = (s.address() as AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
  return p;
}

describe("Pure-Node PKCS#10 ECDSA P-384 CSR", () => {
  it("produces a DER CSR that openssl verifies (CN, SANs, P-384, ecdsa-with-SHA384)", () => {
    const dir = tmp("csr-");
    const csr = buildPkcs10CsrP384({ dnsNames: ["Example.com", "www.example.com", "api.example.com"] });
    const derPath = path.join(dir, "req.der");
    fs.writeFileSync(derPath, csr.der);
    const out = execFileSync("openssl", ["req", "-inform", "DER", "-in", derPath, "-text", "-noout", "-verify"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    const err = execFileSync("sh", ["-c", "openssl req -inform DER -in " + derPath + " -text -noout -verify 2>&1 1>/dev/null"], { encoding: "utf8" });
    expect(err + out).toContain("verify OK");
    expect(out).toContain("Subject: CN=example.com");
    expect(out).toContain("NIST CURVE: P-384");
    expect(out).toContain("Public-Key: (384 bit)");
    expect(out).toContain("DNS:example.com, DNS:www.example.com, DNS:api.example.com");
    expect(out).toContain("Signature Algorithm: ecdsa-with-SHA384");
    expect(csr.pem).toContain("-----BEGIN CERTIFICATE REQUEST-----");
    expect(csr.privateKeyPem).toContain("PRIVATE KEY");
  });

  it("rejects requests without a valid DNS name", () => {
    expect(() => buildPkcs10CsrP384({ dnsNames: ["", "not a domain"] })).toThrow();
  });
});

// ---------------------------------------------------------------- in-process mock Let's Encrypt

interface MockOptions {
  challengePort: number | (() => number);
  badNonceOnce?: boolean;
  invalidChallenge?: boolean;
  pollPendingRounds?: number;
}

async function startMockCa(opts: MockOptions) {
  const caDir = tmp("mockca-");
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-nodes", "-keyout", path.join(caDir, "ca.key"), "-out", path.join(caDir, "ca.pem"), "-days", "3650", "-subj", "/CN=Mock Public CA P384"], { stdio: "pipe" });
  const stats = { directory: 0, badNonceSent: 0, accounts: 0, orders: 0, verifiedJws: 0, jwkHeaderUses: 0, kidHeaderUses: 0, challengeFetches: 0, finalized: 0, tosAgreed: false, contact: [] as string[], algSeen: new Set<string>() };
  const accounts = new Map<string, crypto.KeyObject>();
  const nonces = new Set<string>();
  const orders = new Map<string, any>();
  const authzs = new Map<string, any>();
  const challenges = new Map<string, any>();
  const certs = new Map<string, string>();
  let base = "";
  const newNonce = () => {
    const n = crypto.randomBytes(16).toString("hex");
    nonces.add(n);
    return n;
  };
  let badNoncePending = opts.badNonceOnce === true;

  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks).toString("utf8");
    const url = base + (req.url ?? "");
    const send = (status: number, data: unknown, headers: Record<string, string> = {}) => {
      const payload = typeof data === "string" ? data : JSON.stringify(data);
      res.writeHead(status, { "content-type": typeof data === "string" ? "application/pem-certificate-chain" : "application/json", "replay-nonce": newNonce(), ...headers });
      res.end(payload);
    };
    if (req.method === "GET" && req.url === "/directory") {
      stats.directory++;
      return send(200, { newNonce: base + "/nonce", newAccount: base + "/new-account", newOrder: base + "/new-order" });
    }
    if (req.url === "/nonce") return send(200, "");
    if (req.method !== "POST") return send(405, { type: "urn:x:method" });
    const jws = JSON.parse(body);
    const header = JSON.parse(Buffer.from(jws.protected, "base64url").toString("utf8"));
    if (header.url !== url) return send(400, { type: "urn:x:url", detail: "url mismatch" });
    if (!nonces.delete(header.nonce)) return send(400, { type: "urn:ietf:params:acme:error:badNonce", detail: "unknown nonce" });
    if (badNoncePending && req.url === "/new-account") {
      badNoncePending = false;
      stats.badNonceSent++;
      return send(400, { type: "urn:ietf:params:acme:error:badNonce", detail: "simulated bad nonce" });
    }
    let pub: crypto.KeyObject;
    if (header.jwk) {
      stats.jwkHeaderUses++;
      pub = crypto.createPublicKey({ key: header.jwk, format: "jwk" });
    } else {
      stats.kidHeaderUses++;
      const k = accounts.get(header.kid);
      if (!k) return send(400, { type: "urn:x:account", detail: "unknown kid" });
      pub = k;
    }
    stats.algSeen.add(header.alg);
    const hash = header.alg === "ES384" ? "sha384" : "sha256";
    const ok = crypto.verify(hash, Buffer.from(jws.protected + "." + jws.payload), { key: pub, dsaEncoding: "ieee-p1363" }, Buffer.from(jws.signature, "base64url"));
    if (!ok) return send(400, { type: "urn:x:sig", detail: "bad signature" });
    stats.verifiedJws++;
    const payload = jws.payload === "" ? null : JSON.parse(Buffer.from(jws.payload, "base64url").toString("utf8"));

    if (req.url === "/new-account") {
      stats.accounts++;
      stats.tosAgreed = payload?.termsOfServiceAgreed === true;
      stats.contact = payload?.contact ?? [];
      const id = "acct-" + (accounts.size + 1);
      accounts.set(base + "/acct/" + id, pub);
      return send(201, { status: "valid" }, { location: base + "/acct/" + id });
    }
    if (req.url === "/new-order") {
      stats.orders++;
      const id = "order-" + (orders.size + 1);
      const authzUrls: string[] = [];
      for (const ident of payload.identifiers) {
        const aid = "authz-" + (authzs.size + 1);
        const token = crypto.randomBytes(16).toString("base64url");
        const ch = { type: "http-01", url: base + "/chall/" + token, token, status: "pending", ident: ident.value, aid };
        challenges.set(token, ch);
        authzs.set(aid, { identifier: ident, status: "pending", challenges: [ch], polls: 0, triggered: false });
        authzUrls.push(base + "/authz/" + aid);
      }
      const order = { status: "pending", identifiers: payload.identifiers, authorizations: authzUrls, finalize: base + "/finalize/" + id, id };
      orders.set(id, order);
      return send(201, order, { location: base + "/order/" + id });
    }
    let m = req.url!.match(/^\/authz\/(.+)$/);
    if (m) {
      const a = authzs.get(m[1]);
      if (a.triggered && a.status === "pending") {
        a.polls++;
        if (a.polls > (opts.pollPendingRounds ?? 1)) {
          const ch = a.challenges[0];
          const acctKey = [...accounts.values()][0];
          const jwk = acctKey.export({ format: "jwk" }) as { crv: string; x: string; y: string };
          const tp = b64url(crypto.createHash("sha256").update(JSON.stringify({ crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y })).digest());
          const port = typeof opts.challengePort === "function" ? opts.challengePort() : opts.challengePort;
          let got = "";
          try {
            const r = await fetch("http://127.0.0.1:" + port + HTTP01_CHALLENGE_PREFIX + ch.token);
            got = r.status === 200 ? (await r.text()).trim() : "";
          } catch {
            got = "";
          }
          stats.challengeFetches++;
          if (!opts.invalidChallenge && got === ch.token + "." + tp) {
            a.status = "valid";
            ch.status = "valid";
          } else {
            a.status = "invalid";
            ch.status = "invalid";
            ch.error = { type: "urn:x:unauthorized", detail: "Challenge response did not match" };
          }
        }
      }
      return send(200, { identifier: a.identifier, status: a.status, challenges: a.challenges.map((c: any) => ({ type: c.type, url: c.url, token: c.token, status: c.status, error: c.error })) });
    }
    m = req.url!.match(/^\/chall\/(.+)$/);
    if (m) {
      const ch = challenges.get(m[1]);
      authzs.get(ch.aid).triggered = true;
      return send(200, { type: ch.type, status: "pending", url: ch.url, token: ch.token });
    }
    m = req.url!.match(/^\/finalize\/(.+)$/);
    if (m) {
      const order = orders.get(m[1]);
      const der = Buffer.from(payload.csr, "base64url");
      const csrPath = path.join(caDir, "in.der");
      fs.writeFileSync(csrPath, der);
      execFileSync("openssl", ["req", "-inform", "DER", "-in", csrPath, "-verify", "-noout"], { stdio: "pipe" });
      const ext = path.join(caDir, "ext.cnf");
      const text = execFileSync("openssl", ["req", "-inform", "DER", "-in", csrPath, "-noout", "-text"], { encoding: "utf8" });
      const sans = [...text.matchAll(/DNS:([a-z0-9.-]+)/g)].map((x, i) => "DNS." + (i + 1) + " = " + x[1]).join("\n");
      fs.writeFileSync(ext, "basicConstraints=CA:FALSE\nsubjectAltName=@SAN\n[SAN]\n" + sans + "\n");
      const leafPath = path.join(caDir, "leaf.pem");
      execFileSync("openssl", ["x509", "-req", "-inform", "DER", "-in", csrPath, "-CA", path.join(caDir, "ca.pem"), "-CAkey", path.join(caDir, "ca.key"), "-set_serial", "0x" + crypto.randomBytes(8).toString("hex"), "-days", "90", "-sha384", "-extfile", ext, "-out", leafPath], { stdio: "pipe" });
      const chain = fs.readFileSync(leafPath, "utf8") + fs.readFileSync(path.join(caDir, "ca.pem"), "utf8");
      certs.set(order.id, chain);
      order.status = "valid";
      order.certificate = base + "/cert/" + order.id;
      stats.finalized++;
      return send(200, order);
    }
    m = req.url!.match(/^\/order\/(.+)$/);
    if (m) return send(200, orders.get(m[1]));
    m = req.url!.match(/^\/cert\/(.+)$/);
    if (m) return send(200, certs.get(m[1])!);
    return send(404, { type: "urn:x:notfound" });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  base = "http://127.0.0.1:" + (server.address() as AddressInfo).port;
  cleanups.push(() => new Promise<void>((r) => server.close(() => r())));
  return { directoryUrl: base + "/directory", stats, caPem: fs.readFileSync(path.join(caDir, "ca.pem"), "utf8") };
}

async function startWebrootServer(webroot: string): Promise<number> {
  const server = http.createServer((req, res) => {
    const f = path.join(webroot, (req.url ?? "").split("?")[0]);
    if (fs.existsSync(f) && fs.statSync(f).isFile()) {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end(fs.readFileSync(f));
    } else {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  cleanups.push(() => new Promise<void>((r) => server.close(() => r())));
  return (server.address() as AddressInfo).port;
}

describe("Built-in native Let's Encrypt issuer (mock public CA end-to-end)", () => {
  it("exposes production and staging directory URLs", () => {
    expect(LETSENCRYPT_PRODUCTION_DIRECTORY).toBe("https://acme-v02.api.letsencrypt.org/directory");
    expect(LETSENCRYPT_STAGING_DIRECTORY).toBe("https://acme-staging-v02.api.letsencrypt.org/directory");
  });

  it("requires explicit Terms of Service agreement", async () => {
    await expect(issueNativeLetsEncryptP384({ domain: "example.com", agreeTos: false, accountDir: tmp("acct-"), certDir: tmp("certs-") })).rejects.toThrow(/Terms of Service/);
  });

  it("issues an ECDSA P-384 certificate in standalone port-80 mode, retrying badNonce, and writes 0600 key + fullchain", async () => {
    const httpPort = await freePort();
    const ca = await startMockCa({ challengePort: httpPort, badNonceOnce: true });
    const work = tmp("issue-");
    const accountDir = path.join(work, "account");
    const certDir = path.join(work, "certs");
    const r = await issueNativeLetsEncryptP384({
      domain: "standalone.example.com",
      allowedHosts: ["www.standalone.example.com"],
      agreeTos: true,
      email: "admin@example.com",
      directoryUrl: ca.directoryUrl,
      accountDir,
      certDir,
      mode: "standalone",
      httpPort,
      httpHost: "127.0.0.1",
      pollIntervalMs: 20,
    });
    expect(r.ok).toBe(true);
    expect(r.challengeMode).toBe("standalone");
    expect(r.badNonceRetries).toBe(1);
    expect(ca.stats.badNonceSent).toBe(1);
    expect(ca.stats.directory).toBe(1);
    expect(ca.stats.tosAgreed).toBe(true);
    expect(ca.stats.contact).toEqual(["mailto:admin@example.com"]);
    expect(ca.stats.jwkHeaderUses).toBe(1);
    expect(ca.stats.kidHeaderUses).toBeGreaterThan(3);
    expect([...ca.stats.algSeen]).toEqual(["ES384"]);
    expect(ca.stats.challengeFetches).toBe(2);
    expect(r.certPath).toBe(path.join(certDir, "standalone.example.com", "fullchain.pem"));
    expect((fs.statSync(r.keyPath).mode & 0o777).toString(8)).toBe("600");
    expect((fs.statSync(r.certPath).mode & 0o777).toString(8)).toBe("644");
    expect((fs.statSync(path.join(accountDir, "letsencrypt-account.pem")).mode & 0o777).toString(8)).toBe("600");
    const chain = fs.readFileSync(r.certPath, "utf8");
    expect(chain.match(/BEGIN CERTIFICATE/g)!.length).toBe(2);
    const leaf = new crypto.X509Certificate(chain);
    expect(leaf.subjectAltName).toContain("DNS:www.standalone.example.com");
    expect(leaf.publicKey.asymmetricKeyDetails?.namedCurve).toBe("secp384r1");
    expect(leaf.verify(new crypto.X509Certificate(ca.caPem).publicKey)).toBe(true);
    const key = crypto.createPrivateKey(fs.readFileSync(r.keyPath, "utf8"));
    expect(leaf.checkPrivateKey(key)).toBe(true);
    // Standalone responder is shut down afterwards.
    await expect(fetch("http://127.0.0.1:" + httpPort + "/")).rejects.toThrow();

    const renewal = checkLeafCertRenewal(r.certPath);
    expect(renewal.renewalDue).toBe(false);
    expect(renewal.daysRemaining).toBeGreaterThan(80);
    expect(renewal.renewBeforeDays).toBe(30);
    const soon = checkLeafCertRenewal(r.certPath, 30, new Date(Date.now() + 65 * 86_400_000));
    expect(soon.renewalDue).toBe(true);
    expect(soon.daysRemaining).toBeLessThan(30);
  });

  it("issues in zero-downtime webroot mode and removes the challenge file afterwards", async () => {
    const webroot = tmp("webroot-");
    const servePort = await startWebrootServer(webroot);
    const ca = await startMockCa({ challengePort: servePort });
    const work = tmp("issue-w-");
    const r = await issueNativeLetsEncryptP384({
      domain: "webroot.example.com",
      agreeTos: true,
      directoryUrl: ca.directoryUrl,
      accountDir: path.join(work, "account"),
      certDir: path.join(work, "certs"),
      webroot,
      pollIntervalMs: 20,
    });
    expect(r.challengeMode).toBe("webroot");
    expect(r.webroot).toBe(webroot);
    expect(fs.existsSync(r.certPath)).toBe(true);
    expect((fs.statSync(r.keyPath).mode & 0o777).toString(8)).toBe("600");
    const chalDir = path.join(webroot, HTTP01_CHALLENGE_PREFIX);
    expect(fs.existsSync(chalDir) ? fs.readdirSync(chalDir) : []).toEqual([]);
  });

  it("reports a clear error when domain verification fails and still cleans up", async () => {
    const httpPort = await freePort();
    const ca = await startMockCa({ challengePort: httpPort, invalidChallenge: true });
    const work = tmp("issue-f-");
    await expect(
      issueNativeLetsEncryptP384({
        domain: "fail.example.com",
        agreeTos: true,
        directoryUrl: ca.directoryUrl,
        accountDir: path.join(work, "account"),
        certDir: path.join(work, "certs"),
        mode: "standalone",
        httpPort,
        httpHost: "127.0.0.1",
        pollIntervalMs: 20,
      }),
    ).rejects.toThrow(/domain verification failed/);
    expect(fs.existsSync(path.join(work, "certs", "fail.example.com", "fullchain.pem"))).toBe(false);
    await expect(fetch("http://127.0.0.1:" + httpPort + "/")).rejects.toThrow();
  });

  it("supports a P-256 account key (ES256) and reuses a saved account key", async () => {
    const httpPort = await freePort();
    const ca = await startMockCa({ challengePort: httpPort });
    const work = tmp("issue-p256-");
    const accountDir = path.join(work, "account");
    for (const domain of ["p256.example.com", "p256b.example.com"]) {
      const r = await issueNativeLetsEncryptP384({
        domain,
        agreeTos: true,
        directoryUrl: ca.directoryUrl,
        accountDir,
        accountCurve: "P-256",
        certDir: path.join(work, "certs"),
        mode: "standalone",
        httpPort,
        httpHost: "127.0.0.1",
        pollIntervalMs: 20,
      });
      expect(r.ok).toBe(true);
    }
    expect([...ca.stats.algSeen]).toEqual(["ES256"]);
    expect(ca.stats.accounts).toBe(2);
  });

  it("auto-detects a webroot from Nginx configuration", () => {
    const root = tmp("nginx-root-");
    fs.mkdirSync(path.join(root, "etc/nginx/sites-enabled"), { recursive: true });
    fs.mkdirSync(path.join(root, "srv/www/auto"), { recursive: true });
    fs.writeFileSync(path.join(root, "etc/nginx/sites-enabled/auto.conf"), "server {\n  listen 80;\n  server_name auto.example.com;\n  root /srv/www/auto;\n}\n");
    expect(detectWebrootForDomain("auto.example.com", root)).toBe(path.join(root, "srv/www/auto"));
    expect(detectWebrootForDomain("nothing.example.com", tmp("empty-root-"))).toBeNull();
  });
});

describe("Automatic 60-day renewal", () => {
  it("skips fresh certificates, renews due ones from renewal.json, and writes the daily timer units", async () => {
    const { renewNativeCertificatesIfDue, installRenewalTimer } = await import("../src/letsencrypt-native.js");
    const httpPort = await freePort();
    const ca = await startMockCa({ challengePort: httpPort });
    const work = tmp("renew-");
    const certDir = path.join(work, "certs");
    const common = {
      agreeTos: true,
      directoryUrl: ca.directoryUrl,
      accountDir: path.join(work, "account"),
      certDir,
      mode: "standalone" as const,
      httpPort,
      httpHost: "127.0.0.1",
      pollIntervalMs: 20,
    };
    const first = await issueNativeLetsEncryptP384({ ...common, domain: "renew.example.com" });
    expect(fs.existsSync(path.join(certDir, "renew.example.com", "renewal.json"))).toBe(true);
    const skip = await renewNativeCertificatesIfDue({ certBase: certDir });
    expect(skip).toEqual([expect.objectContaining({ domain: "renew.example.com", action: "skipped" })]);
    const before = fs.readFileSync(first.certPath, "utf8");
    const renewed = await renewNativeCertificatesIfDue({ certBase: certDir, now: new Date(Date.now() + 65 * 86_400_000) });
    expect(renewed[0].action).toBe("renewed");
    expect(fs.readFileSync(first.certPath, "utf8")).not.toBe(before);
    expect((fs.statSync(first.keyPath).mode & 0o777).toString(8)).toBe("600");
    const units = path.join(work, "units");
    const t = installRenewalTimer({ stateDir: work, unitDir: units });
    expect(fs.readFileSync(t.timerPath, "utf8")).toContain("OnCalendar=daily");
    expect(fs.readFileSync(t.servicePath, "utf8")).toContain("renew-public --state-dir " + work);
  });
});
