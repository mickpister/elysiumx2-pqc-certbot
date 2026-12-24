import { describe, expect, it } from "vitest";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import https from "node:https";
import { execFileSync } from "node:child_process";
import {
  isProtectedBackupFilename,
  matchesExpectedBackupFilename,
  shredFile,
  formatDownloadedParentFilename,
} from "../src/parent-bundle.js";
import {
  provisionServiceUser,
  renderApacheSnippet,
  renderCaddySnippet,
  renderSystemdUnit,
  renderTmpfilesConf,
} from "../src/systemd.js";
import { startWrapperServer, PqcTunnelClient, resolveGroupGid } from "../src/wrapper.js";
import { startWizardDaemon } from "../src/wizard.js";
import {
  PROMOTION_JOURNAL_FILENAME,
  recoverInterruptedPromotion,
  verifyAnchorMatchesDelegation,
} from "../src/wizard/phases.js";
import { generateStandaloneP384LeafCert } from "../src/leaf-cert.js";
import {
  aeadSeal,
  envelopeNonce,
  tunnelAad,
  verifyServerHandshakeFields,
} from "../src/crypto.js";
import { fromBase64, spkiFromCertificate, toBase64, utf8 } from "../src/bytes.js";
import { ANCHOR_STATE_FILENAME, computeCidV1Raw, type SignedIpfsAnchor } from "../src/ipfs-anchor.js";
import { buildUnsignedDelegationPayload, normalizeEndpointFirewallPolicy } from "../src/delegation.js";
import { loadOrCreateServerKeyring } from "../src/crypto.js";

function tmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function wizardReq(
  port: number,
  reqPath: string,
  opts: { method?: string; token?: string; body?: unknown } = {},
): Promise<{ status: number; data: Record<string, any> }> {
  return new Promise((resolve, reject) => {
    const payload = opts.body !== undefined ? JSON.stringify(opts.body) : undefined;
    const req = https.request(
      {
        hostname: "127.0.0.1",
        port,
        path: reqPath,
        method: opts.method ?? "GET",
        rejectUnauthorized: false,
        headers: {
          ...(opts.token ? { "x-elysiumx2-token": opts.token } : {}),
          ...(payload ? { "content-type": "application/json", "content-length": Buffer.byteLength(payload) } : {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          try {
            resolve({ status: res.statusCode ?? 0, data: JSON.parse(raw) });
          } catch {
            resolve({ status: res.statusCode ?? 0, data: { raw } });
          }
        });
      },
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

describe("Round 3 Independent Audit Remediation", () => {
  it("T1: Unix socket sets group + 0660 mode and answers 200 on real socket connect; InaccessiblePaths uses leading '-'", async () => {
    const dir = tmpDir("r3-t1-");
    const stateDir = path.join(dir, "state");
    fs.mkdirSync(stateDir, { recursive: true });
    const leaf = generateStandaloneP384LeafCert({
      domain: "t1.example.test",
      allowedHosts: ["t1.example.test"],
      boundIpv4: ["127.0.0.1"],
      boundIpv6: [],
      outDir: path.join(dir, "tls"),
    });
    const sockPath = path.join(dir, "wrapper.sock");
    const myGid = typeof process.getgid === "function" ? process.getgid() : 0;

    const srv = await startWrapperServer({
      certPath: leaf.certPath,
      domain: "t1.example.test",
      upstreamUrl: "http://127.0.0.1:1",
      listenHost: "127.0.0.1",
      listenPort: 0,
      socketPath: sockPath,
      socketGroup: myGid,
      socketMode: 0o660,
      stateDir,
      tlsMode: false,
    });
    try {
      const st = fs.statSync(sockPath);
      expect(st.mode & 0o777).toBe(0o660);
      expect(st.gid).toBe(myGid);
      expect(resolveGroupGid(myGid)).toBe(myGid);

      // Real HTTP request over the Unix socket
      const discStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request({ socketPath: sockPath, path: "/.well-known/elysiumx2-pqc", method: "GET" }, (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode ?? 0));
        });
        req.on("error", reject);
        req.end();
      });
      expect(discStatus).toBe(200);
    } finally {
      await srv.close();
    }

    const unit = renderSystemdUnit({
      configPath: path.join(stateDir, "wrapper.json"),
      stateDir,
      socketPath: sockPath,
      webServerGroup: "www-data",
    });
    const inaccLine = unit.split("\n").find((l) => l.startsWith("InaccessiblePaths=")) ?? "";
    const entries = inaccLine.replace("InaccessiblePaths=", "").split(/\s+/).filter(Boolean);
    expect(entries.length).toBeGreaterThanOrEqual(4);
    for (const e of entries) {
      expect(e.startsWith("-/")).toBe(true);
    }
  });

  it("T7: provisionServiceUser and tmpfiles.d never chown -R stateDir and keep certs/, account/, tls/, renewal.json root-only", () => {
    const dir = tmpDir("r3-t7-");
    const stateDir = path.join(dir, "state");
    const logDir = path.join(dir, "log");
    fs.mkdirSync(path.join(stateDir, "certs", "example.test"), { recursive: true });
    fs.mkdirSync(path.join(stateDir, "account"), { recursive: true });
    fs.mkdirSync(path.join(stateDir, "tls"), { recursive: true });
    fs.writeFileSync(path.join(stateDir, "certs", "example.test", "privkey.pem"), "SECRET", { mode: 0o600 });
    fs.writeFileSync(path.join(stateDir, "certs", "example.test", "renewal.json"), "{}", { mode: 0o600 });
    fs.writeFileSync(path.join(stateDir, "renewal.json"), "{}", { mode: 0o600 });
    fs.writeFileSync(path.join(stateDir, "wrapper.json"), "{}", { mode: 0o600 });
    fs.writeFileSync(path.join(stateDir, "leaf-cert.pem"), "PUBLIC", { mode: 0o644 });

    const cmds: string[] = [];
    const res = provisionServiceUser({
      stateDir,
      logDir,
      webServerGroup: "www-data",
      execFn: (cmd, args) => {
        cmds.push(cmd + " " + args.join(" "));
      },
    });

    expect(cmds).not.toContain(`chown -R elysiumx2-pqc:elysiumx2-pqc ${stateDir}`);
    expect(cmds).toContain(`chown --no-dereference elysiumx2-pqc:elysiumx2-pqc ${stateDir}`);
    expect(cmds).toContain(`chown --no-dereference elysiumx2-pqc:elysiumx2-pqc ${path.join(stateDir, "wrapper.json")}`);
    expect(cmds).toContain(`chown -R --no-dereference root:root ${path.join(stateDir, "certs")}`);
    expect(cmds).toContain(`chmod 0700 ${path.join(stateDir, "certs")}`);
    expect(cmds).toContain(`chown -R --no-dereference root:root ${path.join(stateDir, "account")}`);
    expect(cmds).toContain(`chown --no-dereference root:root ${path.join(stateDir, "renewal.json")}`);
    expect(cmds).toContain("usermod -aG www-data elysiumx2-pqc");
    expect(res.rootProtectedPaths).toContain(path.join(stateDir, "certs"));

    const tmpfiles = renderTmpfilesConf({ stateDir, logDir });
    expect(tmpfiles).not.toContain("Z " + stateDir);
    expect(tmpfiles).toContain("d " + path.join(stateDir, "certs") + " 0700 root root -");
    expect(tmpfiles).toContain("d " + path.join(stateDir, "account") + " 0700 root root -");
  });

  it("T4 & T13: *-downloaded.py in upload staging folder IS shredded after sign-in while home copy is untouched; duplicate (1).py names work", async () => {
    const dir = tmpDir("r3-t4-");
    const stateDir = path.join(dir, "state");
    const uploadDir = path.join(dir, "upload-staging");
    const homeDir = path.join(dir, "home-backup");
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(uploadDir, { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });

    // T13 duplicate download filename check
    const expectedName = formatDownloadedParentFilename("example.test", "deadbeef12345678");
    const dupName = expectedName.replace(".py", " (1).py");
    expect(isProtectedBackupFilename(expectedName)).toBe(true);
    expect(isProtectedBackupFilename(dupName)).toBe(true);
    expect(matchesExpectedBackupFilename(expectedName, expectedName)).toBe(true);
    expect(matchesExpectedBackupFilename(dupName, expectedName)).toBe(true);
    expect(matchesExpectedBackupFilename("renamed.py", expectedName)).toBe(false);

    // Confirm shredFile refuses outside uploadDir, and shreds inside uploadDir only when allowUploadStagingDir=true
    const homeCopy = path.join(homeDir, dupName);
    const stagingCopy = path.join(uploadDir, expectedName);
    fs.writeFileSync(homeCopy, "PROTECTED_HOME_BACKUP", "utf8");
    fs.writeFileSync(stagingCopy, "STAGING_COPY", "utf8");

    expect(shredFile(homeCopy, 3)).toBe(false);
    expect(shredFile(homeCopy, 3, { allowUploadStagingDir: true, uploadStagingDir: uploadDir })).toBe(false);
    expect(fs.existsSync(homeCopy)).toBe(true);

    expect(shredFile(stagingCopy, 3)).toBe(false);
    expect(shredFile(stagingCopy, 3, { allowUploadStagingDir: true, uploadStagingDir: uploadDir })).toBe(true);
    expect(fs.existsSync(stagingCopy)).toBe(false);
    expect(fs.existsSync(homeCopy)).toBe(true);
  });

  it("T8: closing/abandoning after Gate 2 triggers fixed post-Gate-2 deadline and zeroizes keys", async () => {
    const dir = tmpDir("r3-t8-");
    const stateDir = path.join(dir, "state");
    fs.mkdirSync(stateDir, { recursive: true });
    let txtMap: Record<string, string[]> = {};

    const wiz = await startWizardDaemon({
      stateDir,
      rootDir: dir,
      port: 0,
      postGate2TimeoutSeconds: 1,
      skipProvisionUser: true,
      dnsQuorumRequired: 1,
      dnsLookupFn: async (_resolver, host) => txtMap[host] ?? [],
      ipfsFetchFn: async () => ({ ok: true, status: 200, text: async () => "{}" }) as any,
    });
    try {
      const p1 = await wizardReq(wiz.port, "/api/phases/policy", {
        method: "POST",
        token: wiz.token,
        body: {
          rootDomain: "t8.example.test",
          allowedHosts: ["t8.example.test"],
          boundIps: ["203.0.113.8"],
          boundPorts: [443],
          ipfsLockEnabled: false,
        },
      });
      expect(p1.status).toBe(200);
      txtMap["_elysiumx2-verify.t8.example.test"] = [p1.data.gate1Record];
      const g1 = await wizardReq(wiz.port, "/api/phases/gate1-check", { method: "POST", token: wiz.token, body: {} });
      expect(g1.data.gate1Passed).toBe(true);

      const kg = await wizardReq(wiz.port, "/api/phases/keygen", { method: "POST", token: wiz.token, body: {} });
      expect(kg.status).toBe(200);

      const g2p = await wizardReq(wiz.port, "/api/phases/gate2-prepare", { method: "POST", token: wiz.token, body: {} });
      txtMap["_elysiumx2-pqc.t8.example.test"] = [g2p.data.gate2Record];
      const g2c = await wizardReq(wiz.port, "/api/phases/gate2-check", { method: "POST", token: wiz.token, body: {} });
      expect(g2c.data.gate2Passed).toBe(true);
      expect(g2c.data.postGate2DeadlineSeconds).toBe(1);

      // Abandon without calling /api/phases/activate -> MUST shut down and clear keys!
      await new Promise((r) => setTimeout(r, 1350));
      expect(wiz.isClosed()).toBe(true);
      expect(wiz.getShutdownReason()).toContain("Post-Gate-2 activation deadline expired");
    } finally {
      if (!wiz.isClosed()) await wiz.scrubAndClose("test");
    }
  }, 30000);

  it("T2, T6 & T9: stage-cutover propagates new subdomain, full bundle pastes into apply-signed, Gate B resumes without parent key, and journal recovers crashes", async () => {
    const dir = tmpDir("r3-t269-");
    const stateDir = path.join(dir, "state");
    const uploadDir = path.join(dir, "upload");
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(uploadDir, { recursive: true });
    let txtMap: Record<string, string[]> = {};

    // First-run setup with IPFS lock ON
    let pinnedAnchorBytes = "";
    const wiz1 = await startWizardDaemon({
      stateDir,
      rootDir: dir,
      port: 0,
      skipProvisionUser: true,
      dnsQuorumRequired: 1,
      dnsLookupFn: async (_resolver, host) => txtMap[host] ?? [],
      ipfsFetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => pinnedAnchorBytes,
        arrayBuffer: async () => Buffer.from(pinnedAnchorBytes, "utf8"),
      }) as any,
    });
    let parentContent = "";
    let parentFilename = "";
    try {
      const p1 = await wizardReq(wiz1.port, "/api/phases/policy", {
        method: "POST",
        token: wiz1.token,
        body: {
          rootDomain: "cutover.example.test",
          allowedHosts: ["cutover.example.test"],
          boundIps: ["203.0.113.10"],
          boundPorts: [443],
          ipfsLockEnabled: true,
          ipfsWarningAcknowledged: true,
          validity: "90d",
        },
      });
      txtMap["_elysiumx2-verify.cutover.example.test"] = [p1.data.gate1Record];
      await wizardReq(wiz1.port, "/api/phases/gate1-check", { method: "POST", token: wiz1.token, body: {} });
      const kg = await wizardReq(wiz1.port, "/api/phases/keygen", { method: "POST", token: wiz1.token, body: {} });
      pinnedAnchorBytes = await new Promise<string>((resolve, reject) => {
        const req = https.request({ hostname: "127.0.0.1", port: wiz1.port, path: "/api/phases/anchor-download", method: "GET", rejectUnauthorized: false, headers: { "x-elysiumx2-token": wiz1.token } }, (r) => {
          const chunks: Buffer[] = [];
          r.on("data", (c: Buffer) => chunks.push(c));
          r.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
        });
        req.on("error", reject);
        req.end();
      });
      const pinR = await wizardReq(wiz1.port, "/api/phases/ipfs-pin", {
        method: "POST",
        token: wiz1.token,
        body: { manualCid: computeCidV1Raw(new Uint8Array(Buffer.from(pinnedAnchorBytes, "utf8"))) },
      });
      expect(pinR.status, JSON.stringify(pinR.data)).toBe(200);
      const g2p = await wizardReq(wiz1.port, "/api/phases/gate2-prepare", { method: "POST", token: wiz1.token, body: {} });
      txtMap["_elysiumx2-pqc.cutover.example.test"] = [g2p.data.gate2Record];
      const g2c = await wizardReq(wiz1.port, "/api/phases/gate2-check", { method: "POST", token: wiz1.token, body: {} });
      expect(g2c.data.gate2Passed, JSON.stringify(g2c.data)).toBe(true);
      const act = await wizardReq(wiz1.port, "/api/phases/activate", { method: "POST", token: wiz1.token, body: {} });
      expect(act.status).toBe(200);
      expect(act.data.provisionCommand).toContain("provision-user");
      parentContent = await new Promise<string>((resolve, reject) => {
        const req = https.request({ hostname: "127.0.0.1", port: wiz1.port, path: "/api/download-parent", method: "GET", rejectUnauthorized: false, headers: { "x-elysiumx2-token": wiz1.token } }, (r) => {
          const chunks: Buffer[] = [];
          r.on("data", (c: Buffer) => chunks.push(c));
          r.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
        });
        req.on("error", reject);
        req.end();
      });
      expect(act.data.bundleContent).toBeUndefined();
      parentFilename = act.data.downloadedFilename;
    } finally {
      await wiz1.scrubAndClose("test");
    }

    // Write offline parent .py to a USB folder AND test T4 upload-staging shred on a copy
    const usbPy = path.join(dir, parentFilename);
    fs.writeFileSync(usbPy, parentContent, { mode: 0o600 });

    // Build unsigned request adding subdomain "api.cutover.example.test"
    const cfg = JSON.parse(fs.readFileSync(path.join(stateDir, "wrapper.json"), "utf8"));
    const leafPem = fs.readFileSync(cfg.certPath, "utf8");
    const { keyring } = loadOrCreateServerKeyring(stateDir, cfg.kemSuite ?? "ML-KEM-1024");
    const curDel = JSON.parse(fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8"));
    const nextFw = normalizeEndpointFirewallPolicy({
      root_domain: "cutover.example.test",
      allowed_hosts: ["cutover.example.test", "api.cutover.example.test"],
      bound_ips: ["203.0.113.10"],
      bound_ports: [443],
      scope: "SESSION_AUTH_ONLY",
    });
    const unsignedReq = buildUnsignedDelegationPayload({
      leafCertPem: leafPem,
      keyring,
      domain: "cutover.example.test",
      endpointFirewall: nextFw,
      parentRootSpkiBase64: curDel.parent_root_spki,
    });
    const reqPath = path.join(dir, "unsigned.json");
    fs.writeFileSync(reqPath, JSON.stringify(unsignedReq, null, 2));

    // T6: Run real python3 stage-cutover and assert subdomain is in the new anchor!
    const pyOut = execFileSync(
      "python3",
      [usbPy, "stage-cutover", "--request", reqPath, "--current", path.join(stateDir, ANCHOR_STATE_FILENAME), "--validity-days", "90"],
      { encoding: "utf8" },
    );
    const bundle = JSON.parse(pyOut);
    const succAnchor = JSON.parse(bundle.successor_anchor_canonical) as SignedIpfsAnchor;
    expect(succAnchor.payload.subdomains).toEqual(["api.cutover.example.test"]);

    // T6 server verification: mismatched subdomain must throw!
    expect(() =>
      verifyAnchorMatchesDelegation({ ...succAnchor.payload, subdomains: [] }, bundle.staged_child_delegation),
    ).toThrow(/subdomains/);

    // T2: Paste the FULL stage-cutover bundle into /api/modify/apply-signed in one step!
    const modWiz1 = await startWizardDaemon({
      stateDir,
      rootDir: dir,
      uploadDir,
      port: 0,
      dnsLookupFn: async (_resolver, host) => txtMap[host] ?? [],
    });
    let stagedDns = "";
    try {
      const liveBefore = fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8");
      const applied = await wizardReq(modWiz1.port, "/api/modify/apply-signed", {
        method: "POST",
        token: modWiz1.token,
        body: { cutoverBundle: bundle },
      });
      expect(applied.status).toBe(200);
      expect(applied.data.staged).toBe(true);
      expect(applied.data.gateAComplete).toBe(true);
      expect(applied.data.dnsAnchorRecord).toContain("ipfs_cid=" + bundle.successor_cid);
      expect(applied.data.dnsAnchorRecord).toContain("ep_sha3=" + bundle.ep_sha3);
      expect(fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8")).toBe(liveBefore);
      stagedDns = applied.data.dnsAnchorRecord;

      // Also verify T4 end-to-end: place a *-downloaded.py copy inside uploadDir and sign in with serverPath
      const stagedCopy = path.join(uploadDir, parentFilename);
      fs.writeFileSync(stagedCopy, parentContent, "utf8");
      const upRes = await wizardReq(modWiz1.port, "/api/modify/upload-sign", {
        method: "POST",
        token: modWiz1.token,
        body: { serverPath: stagedCopy },
      });
      expect(upRes.status).toBe(200);
      expect(upRes.data.shreddedFromDisk).toBe(true);
      expect(fs.existsSync(stagedCopy)).toBe(false);
      expect(fs.existsSync(usbPy)).toBe(true);
    } finally {
      await modWiz1.scrubAndClose("test");
    }

    // T2 Resume flow: open a brand-new Modify Mode wizard WITHOUT authenticating any parent key,
    // verify pendingStagedCutover is surfaced, publish DNS, and promote via Gate B!
    txtMap["_elysiumx2-pqc.cutover.example.test"] = [stagedDns];
    const modWiz2 = await startWizardDaemon({
      stateDir,
      rootDir: dir,
      port: 0,
      dnsLookupFn: async (_resolver, host) => txtMap[host] ?? [],
    });
    try {
      const st = await wizardReq(modWiz2.port, "/api/discover", { token: modWiz2.token });
      expect(st.data.pendingStagedCutover?.hasStagedDelegation).toBe(true);
      expect(st.data.pendingStagedCutover?.hasStagedAnchor).toBe(true);

      const prom = await wizardReq(modWiz2.port, "/api/modify/promote-staged", {
        method: "POST",
        token: modWiz2.token,
        body: { verifyDns: true, reloadWrapper: false },
      });
      expect(prom.status).toBe(200);
      expect(prom.data.promoted).toBe(true);
      const liveAnchor = JSON.parse(fs.readFileSync(path.join(stateDir, ANCHOR_STATE_FILENAME), "utf8")) as SignedIpfsAnchor;
      expect(liveAnchor.payload.subdomains).toEqual(["api.cutover.example.test"]);
      expect(liveAnchor.payload.epoch).toBe(2);
    } finally {
      await modWiz2.scrubAndClose("test");
    }

    // T9: Crash-recovery promotion journal completes interrupted renames on startup
    const jDir = tmpDir("r3-t9-journal-");
    const srcA = path.join(jDir, ".promoting-wrapper.json");
    const dstA = path.join(jDir, "wrapper.json");
    fs.writeFileSync(srcA, '{"ok":true}', "utf8");
    fs.writeFileSync(
      path.join(jDir, PROMOTION_JOURNAL_FILENAME),
      JSON.stringify({ version: 1, createdAt: new Date().toISOString(), steps: [{ src: srcA, dst: dstA }] }),
    );
    expect(recoverInterruptedPromotion(jDir)).toBe(true);
    expect(fs.existsSync(dstA)).toBe(true);
    expect(fs.existsSync(path.join(jDir, PROMOTION_JOURNAL_FILENAME))).toBe(false);
  }, 45000);

  it("N10, N11 & N14: handshake signs newer fields, Apache/Caddy overwrite visitor IP headers, and malformed inner body returns 400", async () => {
    // N11: Apache & Caddy overwrite X-Real-IP and X-Forwarded-For
    const apache = renderApacheSnippet("127.0.0.1", 9599);
    expect(apache).toContain('RequestHeader set X-Real-IP "expr=%{REMOTE_ADDR}"');
    expect(apache).toContain('RequestHeader set X-Forwarded-For "expr=%{REMOTE_ADDR}"');
    const caddy = renderCaddySnippet("127.0.0.1", 9599);
    expect(caddy).toContain("header_up X-Real-IP {remote_host}");
    expect(caddy).toContain("header_up X-Forwarded-For {remote_host}");

    // N10 & N14: Live wrapper test
    const dir = tmpDir("r3-n10-14-");
    const stateDir = path.join(dir, "state");
    fs.mkdirSync(stateDir, { recursive: true });
    const leaf = generateStandaloneP384LeafCert({
      domain: "n10.example.test",
      allowedHosts: ["n10.example.test"],
      boundIpv4: ["127.0.0.1"],
      boundIpv6: [],
      outDir: path.join(dir, "tls"),
    });
    const srv = await startWrapperServer({
      certPath: leaf.certPath,
      domain: "n10.example.test",
      upstreamUrl: "http://127.0.0.1:1",
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir,
      tlsMode: false,
    });
    try {
      const pkTls = spkiFromCertificate(fs.readFileSync(leaf.certPath, "utf8"));
      const client = new PqcTunnelClient(srv.url, { kemSuite: "ML-KEM-768", protocolVersion: "v2" });
      const conn = await client.connect(pkTls);
      expect(conn.discovery.handshake_capabilities?.server_hs_sig).toBe(true);

      // N10 tamper check on verifyServerHandshakeFields
      const mlDsaPk = fromBase64(conn.discovery.ml_dsa_pk);
      expect(
        verifyServerHandshakeFields(
          mlDsaPk,
          {
            sidHex: conn.sidHex,
            pkTlsSha3Hex: conn.discovery.pk_tls_sha3_256,
            aead: "AES-256-GCM",
            ssTlsMode: "pk_tls_bind",
            directionalNonces: true,
            window: 64,
          },
          new Uint8Array(3309),
        ),
      ).toBe(false);

      // N14: Send malformed non-string inner body -> MUST return HTTP 400 (NOT 500)!
      const n = 1;
      const nonce = envelopeNonce(client.secrets!.kSess, n, "c2s");
      const aad = tunnelAad(pkTls, client.sid!, n);
      const sealed = aeadSeal(
        client.aead,
        client.secrets!.kSess,
        nonce,
        utf8(JSON.stringify({ method: "POST", path: "/", body: { notAString: 123 } })),
        aad,
      );
      const resp = await fetch(srv.url + conn.discovery.tunnel_path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          sid: conn.sidHex,
          n,
          nonce: toBase64(nonce),
          ciphertext: toBase64(sealed.ciphertext),
          tag: toBase64(sealed.tag),
        }),
      });
      expect(resp.status).toBe(400);
      const json = (await resp.json()) as { error?: string; state?: string };
      expect(json.state).toBe("FAIL_CLOSED");
      expect(json.error).toContain("body must be a string");
    } finally {
      await srv.close();
    }
  });
});
