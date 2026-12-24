import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadOrCreateServerKeyring } from "../src/crypto.js";
import { endpointFirewallHash, normalizeEndpointFirewallPolicy } from "../src/delegation.js";
import { detectExistingInstallation } from "../src/discover.js";
import { computeCidV1Raw, encodeAnchorBytes, generateHybridParentRoot, signIpfsAnchor, ANCHOR_SIG_ALG, ANCHOR_PROTOCOL_VERSION } from "../src/ipfs-anchor.js";
import { buildTaprootMergeIssueOptions, generateStandaloneP384LeafCert } from "../src/leaf-cert.js";
import {
  checkLeafCertRenewal,
  computeSynchronizedRenewBeforeDays,
  issueNativeLetsEncryptP384,
  renewNativeCertificatesIfDue,
  sendRenewalNotification,
  tryReloadWebServer,
} from "../src/letsencrypt-native.js";
import {
  formatDownloadedParentFilename,
  isProtectedBackupFilename,
  shredFile,
} from "../src/parent-bundle.js";
import { generateParentalRootBundle } from "../src/parental-root.js";
import {
  detectWebServerGroup,
  generateWrapArtifacts,
  provisionServiceUser,
  renderSysusersConf,
  renderSystemdUnit,
  renderTmpfilesConf,
} from "../src/systemd.js";
import {
  checkTaprootKeyringCoherence,
  checkTaprootSubdomainBindingWarnings,
  p384UncompressedFromCertificate,
  verifyTaprootMerge,
} from "../src/taproot-merge.js";
import { renderWizardHtml } from "../src/wizard-ui.js";
import { cleanupOrphanedWizardTempDirs, startWizardDaemon, type RunningWizard } from "../src/wizard.js";

const cleanups: Array<() => Promise<void> | void> = [];
const txtVal = (rec: string) => rec.match(/"([^"]+)"/)?.[1] ?? rec;

function tmpDir(prefix: string): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  cleanups.push(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
}

afterEach(async () => {
  while (cleanups.length) {
    await cleanups.pop()!();
  }
});

function wizardReq(
  port: number,
  pathname: string,
  opts: { method?: string; token?: string; body?: unknown } = {},
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string; data: any }> {
  return new Promise((resolve, reject) => {
    const payload = opts.body !== undefined ? Buffer.from(JSON.stringify(opts.body), "utf8") : undefined;
    const req = https.request(
      {
        hostname: "127.0.0.1",
        port,
        path: pathname,
        method: opts.method ?? "GET",
        rejectUnauthorized: false,
        headers: {
          ...(opts.token ? { "x-elysiumx2-token": opts.token } : {}),
          ...(payload ? { "content-type": "application/json", "content-length": payload.length } : {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let data: any = null;
          try {
            data = JSON.parse(text);
          } catch {
            data = null;
          }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body: text, data });
        });
      },
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function makeSelfSignedCert(dir: string, domain = "remed.example.test", days = 90): { certPath: string; keyPath: string } {
  const certPath = path.join(dir, "cert.pem");
  const keyPath = path.join(dir, "key.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:secp384r1",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      String(days),
      "-nodes",
      "-subj",
      `/CN=${domain}`,
      "-addext",
      `subjectAltName=DNS:${domain},DNS:www.${domain}`,
    ],
    { stdio: "pipe" },
  );
  return { certPath, keyPath };
}

describe("Track 1: Zero-retention RAM-only parent key & protected *-downloaded.py custody", () => {
  it("isProtectedBackupFilename blocks shredFile from deleting *-downloaded.py while normal files shred cleanly", () => {
    const dir = tmpDir("pss109-protect-");
    const protectedName = formatDownloadedParentFilename("Example.COM", "a1b2c3d4deadbeef");
    expect(protectedName).toBe("parental_root_private_key-example.com-a1b2c3d4-downloaded.py");
    expect(isProtectedBackupFilename(protectedName)).toBe(true);
    expect(isProtectedBackupFilename("/usb/backup/" + protectedName)).toBe(true);
    expect(isProtectedBackupFilename("/tmp/parental_root_private_key.py")).toBe(false);

    const protPath = path.join(dir, protectedName);
    const tempPath = path.join(dir, "parental_root_private_key.py");
    fs.writeFileSync(protPath, "# protected backup\n", "utf8");
    fs.writeFileSync(tempPath, "# temp copy\n", "utf8");

    expect(shredFile(protPath, 3)).toBe(false);
    expect(fs.existsSync(protPath)).toBe(true);
    expect(fs.readFileSync(protPath, "utf8")).toBe("# protected backup\n");

    expect(shredFile(tempPath, 3)).toBe(true);
    expect(fs.existsSync(tempPath)).toBe(false);
  });

  it("cleanupOrphanedWizardTempDirs sweeps dead-PID orphaned dirs without touching active dirs or *-downloaded.py", () => {
    const fakeTmp = tmpDir("pss109-orphan-");
    const orphanDir = path.join(fakeTmp, "elysiumx2-wizard-tls-dead01");
    const liveDir = path.join(fakeTmp, "elysiumx2-wizard-tls-live01");
    fs.mkdirSync(orphanDir, { recursive: true });
    fs.mkdirSync(liveDir, { recursive: true });
    fs.writeFileSync(path.join(orphanDir, "wizard.pid"), "99999999", "utf8");
    fs.writeFileSync(path.join(orphanDir, "ephemeral.key"), "secret", "utf8");
    fs.writeFileSync(path.join(liveDir, "wizard.pid"), String(process.pid), "utf8");
    fs.writeFileSync(path.join(liveDir, "ephemeral.key"), "live-secret", "utf8");

    const cleaned = cleanupOrphanedWizardTempDirs(fakeTmp);
    expect(cleaned).toBe(1);
    expect(fs.existsSync(orphanDir)).toBe(false);
    expect(fs.existsSync(liveDir)).toBe(true);
  });

  it("starts hard scrub timer immediately at /api/phases/activate without /api/start-scrub-timer and keeps bundle RAM-only", async () => {
    const dir = tmpDir("pss109-hard-timer-");
    const stateDir = path.join(dir, "state");
    const { certPath } = makeSelfSignedCert(dir, "timer.example.test");
    const dnsRecords = new Map<string, string[]>();

    const wiz = await startWizardDaemon({
      stateDir,
      host: "127.0.0.1",
      certPath,
      scrubTimeoutSeconds: 1,
      dnsQuorumRequired: 1,
      dnsLookupFn: async (_resolver, hostname) => dnsRecords.get(hostname) ?? [],
    });
    cleanups.push(() => (wiz.isClosed() ? undefined : wiz.scrubAndClose("cleanup")));

    const pol = await wizardReq(wiz.port, "/api/phases/policy", {
      method: "POST",
      token: wiz.token,
      body: {
        rootDomain: "timer.example.test",
        allowedHosts: ["timer.example.test"],
        boundIps: ["203.0.113.50"],
        boundPorts: [443],
        ipfsLockEnabled: false,
        validity: "90d",
        disclaimerAccepted: true,
      },
    });
    expect(pol.status).toBe(200);
    dnsRecords.set("_elysiumx2-verify.timer.example.test", [txtVal(pol.data.gate1Record)]);
    expect((await wizardReq(wiz.port, "/api/phases/gate1-check", { method: "POST", token: wiz.token, body: {} })).status).toBe(200);
    expect((await wizardReq(wiz.port, "/api/phases/keygen", { method: "POST", token: wiz.token, body: {} })).status).toBe(200);
    const g2 = await wizardReq(wiz.port, "/api/phases/gate2-prepare", { method: "POST", token: wiz.token, body: {} });
    dnsRecords.set("_elysiumx2-pqc.timer.example.test", [txtVal(g2.data.gate2Record)]);
    expect((await wizardReq(wiz.port, "/api/phases/gate2-check", { method: "POST", token: wiz.token, body: {} })).status).toBe(200);

    const act = await wizardReq(wiz.port, "/api/phases/activate", { method: "POST", token: wiz.token, body: {} });
    expect(act.status).toBe(200);
    expect(act.data.downloadedFilename).toMatch(/^parental_root_private_key-timer\.example\.test-[a-f0-9]{8}-downloaded\.py$/);

    // RAM-only: NO .py file written to wizard.tempDir!
    const pyFilesOnDisk = fs.existsSync(wiz.tempDir) ? fs.readdirSync(wiz.tempDir).filter((f) => f.endsWith(".py")) : [];
    expect(pyFilesOnDisk).toEqual([]);

    // Never call /api/start-scrub-timer — hard timer MUST still fire and close the daemon!
    await new Promise((r) => setTimeout(r, 1400));
    expect(wiz.isClosed()).toBe(true);
    expect(wiz.getShutdownReason()).toContain("450-second");
  }, 30000);

  it("enforces 3-part /api/confirm-scrub proof gate (downloadCompleted + exact *-downloaded.py filename + exact SHA-256)", async () => {
    const dir = tmpDir("pss109-proof-gate-");
    const stateDir = path.join(dir, "state");
    const { certPath } = makeSelfSignedCert(dir, "gate.example.test");
    const dnsRecords = new Map<string, string[]>();

    const wiz = await startWizardDaemon({
      stateDir,
      host: "127.0.0.1",
      certPath,
      scrubTimeoutSeconds: 60,
      dnsQuorumRequired: 1,
      dnsLookupFn: async (_resolver, hostname) => dnsRecords.get(hostname) ?? [],
    });
    cleanups.push(() => (wiz.isClosed() ? undefined : wiz.scrubAndClose("cleanup")));

    const pol = await wizardReq(wiz.port, "/api/phases/policy", {
      method: "POST",
      token: wiz.token,
      body: {
        rootDomain: "gate.example.test",
        allowedHosts: ["gate.example.test"],
        boundIps: ["203.0.113.51"],
        boundPorts: [443],
        ipfsLockEnabled: false,
        validity: "90d",
        disclaimerAccepted: true,
      },
    });
    dnsRecords.set("_elysiumx2-verify.gate.example.test", [txtVal(pol.data.gate1Record)]);
    await wizardReq(wiz.port, "/api/phases/gate1-check", { method: "POST", token: wiz.token, body: {} });
    await wizardReq(wiz.port, "/api/phases/keygen", { method: "POST", token: wiz.token, body: {} });
    const g2 = await wizardReq(wiz.port, "/api/phases/gate2-prepare", { method: "POST", token: wiz.token, body: {} });
    dnsRecords.set("_elysiumx2-pqc.gate.example.test", [txtVal(g2.data.gate2Record)]);
    await wizardReq(wiz.port, "/api/phases/gate2-check", { method: "POST", token: wiz.token, body: {} });
    const act = await wizardReq(wiz.port, "/api/phases/activate", { method: "POST", token: wiz.token, body: {} });
    expect(act.status).toBe(200);

    // Part 1: Reject BEFORE download completes
    const preDl = await wizardReq(wiz.port, "/api/confirm-scrub", {
      method: "POST",
      token: wiz.token,
      body: { confirmed: true, verifiedFilename: act.data.downloadedFilename, verifiedSha256: act.data.bundleSha256 },
    });
    expect(preDl.status).toBe(400);
    expect(preDl.data.error).toContain("Download must complete");

    // Complete download
    const dl = await wizardReq(wiz.port, "/api/download-parent", { token: wiz.token });
    expect(dl.status).toBe(200);
    expect(String(dl.headers["content-disposition"])).toContain(act.data.downloadedFilename);

    // Part 2: Reject renamed filename
    const badName = await wizardReq(wiz.port, "/api/confirm-scrub", {
      method: "POST",
      token: wiz.token,
      body: { confirmed: true, verifiedFilename: "renamed.py", verifiedSha256: act.data.bundleSha256 },
    });
    expect(badName.status).toBe(400);
    expect(badName.data.error).toContain("Protected backup filename verification failed");

    // Part 3: Reject wrong SHA-256
    const badSha = await wizardReq(wiz.port, "/api/confirm-scrub", {
      method: "POST",
      token: wiz.token,
      body: { confirmed: true, verifiedFilename: act.data.downloadedFilename, verifiedSha256: "f".repeat(64) },
    });
    expect(badSha.status).toBe(400);

    // All 3 pass -> 200 and daemon scrubs & closes
    const ok = await wizardReq(wiz.port, "/api/confirm-scrub", {
      method: "POST",
      token: wiz.token,
      body: { confirmed: true, verifiedFilename: act.data.downloadedFilename, verifiedSha256: act.data.bundleSha256 },
    });
    expect(ok.status).toBe(200);
    await new Promise((r) => setTimeout(r, 150));
    expect(wiz.isClosed()).toBe(true);

    // Wizard HTML includes GUI modal pop-up warning
    const html = renderWizardHtml({ mode: "first-run", port: 9598, dnsTimeoutSeconds: 7200, scrubTimeoutSeconds: 450, modifyUploadTimeoutSeconds: 600 });
    expect(html).toContain("downloadCustodyModal");
    expect(html).toContain("DO NOT RENAME THIS FILE AFTER DOWNLOAD");
  }, 30000);
});

describe("Track 2 & 3: Staged Air-Gapped IPFS Cutover, Post-Auth Timer & Auto-Detect Re-Run Wizard", () => {
  it("stages air-gapped delegation without clobbering live, computes fresh DNS TXT in ipfs-successor, promotes atomically on Gate B, and runs post-auth hard timer", async () => {
    const dir = tmpDir("pss109-staged-ipfs-");
    const stateDir = path.join(dir, "state");
    const { certPath } = makeSelfSignedCert(dir, "cutover.example.test");
    const hybrid = generateHybridParentRoot();
    const fw1 = normalizeEndpointFirewallPolicy({
      root_domain: "cutover.example.test",
      allowed_hosts: ["cutover.example.test"],
      bound_ips: ["203.0.113.10"],
      bound_ports: [443],
    });
    const ep1 = endpointFirewallHash(fw1);

    // Create a real existing IPFS-locked install
    const bundle = generateParentalRootBundle({
      rootDomain: "cutover.example.test",
      endpointFirewall: fw1,
      outputDir: dir,
      hybridParent: hybrid,
      custody: {
        ipfsLockEnabled: true,
        currentCid: null,
        epoch: 1,
        issuedAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 90 * 86_400_000).toISOString(),
        validityDays: 90,
      },
    });
    const art = generateWrapArtifacts({
      certPath,
      standaloneParentKeyPem: bundle.parentKeyPem,
      domain: "cutover.example.test",
      upstreamUrl: "http://127.0.0.1:80",
      endpointFirewall: fw1,
      stateDir,
      kemSuite: "ML-KEM-1024",
    });
    const nowIso = new Date().toISOString();
    const expIso = new Date(Date.now() + 90 * 86_400_000).toISOString();
    const anchor1Obj = signIpfsAnchor(
      {
        alg_suite: ANCHOR_SIG_ALG,
        child_pub_fp: art.pkChildDsaSha3_256,
        domain: "cutover.example.test",
        ep_sha3: ep1,
        epoch: 1,
        expires_at: expIso,
        issued_at: nowIso,
        parent_mldsa65_pub_b64: bundle.hybridParentMldsaPubB64,
        parent_pub_b64: bundle.hybridParentPubB64,
        parent_pub_fp: bundle.hybridParentPubFp,
        prev_cid: null,
        protocol_version: ANCHOR_PROTOCOL_VERSION,
      },
      hybrid,
    );
    const anchor1Bytes = encodeAnchorBytes(anchor1Obj);
    const cid1 = computeCidV1Raw(anchor1Bytes);
    fs.writeFileSync(path.join(stateDir, "ipfs-anchor.json"), Buffer.from(anchor1Bytes));
    fs.writeFileSync(
      path.join(stateDir, "ipfs-lock-state.json"),
      JSON.stringify({
        alg_suite: ANCHOR_SIG_ALG,
        domain: "cutover.example.test",
        cid: cid1,
        epoch: 1,
        issued_at: nowIso,
        expires_at: expIso,
        validity_days: 90,
        parent_pub_b64: bundle.hybridParentPubB64,
        parent_mldsa65_pub_b64: bundle.hybridParentMldsaPubB64,
        parent_pub_fp: bundle.hybridParentPubFp,
      }),
    );

    // Track 3: Auto-detect existing install metadata
    const detected = detectExistingInstallation(stateDir);
    expect(detected.installed).toBe(true);
    expect(detected.kemSuite).toBe("ML-KEM-1024");
    expect(detected.leafCert?.validityDays).toBe(90);
    expect(detected.ipfsLock?.enabled).toBe(true);
    expect(detected.ipfsLock?.cid).toBe(cid1);
    expect(detected.expectedBackupFilename).toMatch(/^parental_root_private_key-cutover\.example\.test-[a-f0-9]{8}-downloaded\.py$/);

    const dnsRecords = new Map<string, string[]>();
    const modWiz = await startWizardDaemon({
      stateDir,
      host: "127.0.0.1",
      scrubTimeoutSeconds: 60,
      dnsLookupFn: async (_resolver, hostname) => dnsRecords.get(hostname) ?? [],
    });
    cleanups.push(() => (modWiz.isClosed() ? undefined : modWiz.scrubAndClose("cleanup")));
    expect(modWiz.mode).toBe("modify");

    // Request unsigned delegation with NEW IP (203.0.113.99) -> NEW ep_sha3
    const reqResp = await wizardReq(modWiz.port, "/api/modify/unsigned-request", {
      method: "POST",
      token: modWiz.token,
      body: {
        boundIps: ["203.0.113.99"],
        boundPorts: [443],
        allowedHosts: ["cutover.example.test"],
      },
    });
    expect(reqResp.status).toBe(200);
    const reqFile = path.join(dir, "unsigned-req.json");
    fs.writeFileSync(reqFile, JSON.stringify(reqResp.data.unsignedDelegation));

    // Run offline Python `stage-cutover` to sign matched staged delegation + epoch 2 IPFS successor anchor
    const pyOut = execFileSync(
      "python3",
      [bundle.filePath, "stage-cutover", "--request", reqFile, "--current", path.join(stateDir, "ipfs-anchor.json"), "--validity-days", "90"],
      { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] },
    );
    const cutoverBundle = JSON.parse(pyOut);
    expect(cutoverBundle.cutover_version).toBe("elysiumx2-staged-cutover-v1");
    expect(cutoverBundle.next_epoch).toBe(2);
    expect(cutoverBundle.prev_cid).toBe(cid1);
    expect(cutoverBundle.ep_sha3).not.toBe(ep1);

    // Step 1: /api/modify/apply-signed MUST stage without overwriting live child-delegation.json!
    const applyResp = await wizardReq(modWiz.port, "/api/modify/apply-signed", {
      method: "POST",
      token: modWiz.token,
      body: { signedDelegation: cutoverBundle.staged_child_delegation },
    });
    expect(applyResp.status).toBe(200);
    expect(applyResp.data.staged).toBe(true);
    const liveDelBefore = JSON.parse(fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8"));
    expect(liveDelBefore.ep_sha3).toBe(ep1); // Live site still GREEN on epoch 1!
    expect(fs.existsSync(path.join(stateDir, "staged-child-delegation.json"))).toBe(true);

    // Step 2 (Gate A): /api/modify/ipfs-successor verifies & stages successor anchor and returns NEW ep_sha3 + NEW cid + epoch 2!
    const succResp = await wizardReq(modWiz.port, "/api/modify/ipfs-successor", {
      method: "POST",
      token: modWiz.token,
      body: { successorAnchor: cutoverBundle.successor_anchor_canonical },
    });
    expect(succResp.status).toBe(200);
    expect(succResp.data.staged).toBe(true);
    expect(succResp.data.epoch).toBe(2);
    expect(succResp.data.epSha3).toBe(cutoverBundle.ep_sha3);
    expect(succResp.data.dnsAnchorRecord).toContain(cutoverBundle.ep_sha3);
    expect(succResp.data.dnsAnchorRecord).toContain(cutoverBundle.successor_cid);
    expect(succResp.data.dnsAnchorRecord).toContain("ipfs_epoch=2");
    expect(succResp.data.dnsAnchorRecord).not.toContain(ep1);

    // Step 3 (Gate B): Promote BEFORE DNS propagates -> rejected 409, live still untouched!
    const earlyPromote = await wizardReq(modWiz.port, "/api/modify/promote-staged", {
      method: "POST",
      token: modWiz.token,
      body: { verifyDns: true, reloadWrapper: false },
    });
    expect(earlyPromote.status).toBe(409);
    expect(JSON.parse(fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8")).ep_sha3).toBe(ep1);

    // Publish DNS TXT -> Gate B passes and atomically promotes staged -> live!
    dnsRecords.set("_elysiumx2-pqc.cutover.example.test", [succResp.data.dnsAnchorRecord]);
    const promoteResp = await wizardReq(modWiz.port, "/api/modify/promote-staged", {
      method: "POST",
      token: modWiz.token,
      body: { verifyDns: true, reloadWrapper: false },
    });
    expect(promoteResp.status).toBe(200);
    expect(promoteResp.data.promoted).toBe(true);
    expect(promoteResp.data.epoch).toBe(2);
    expect(JSON.parse(fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8")).ep_sha3).toBe(cutoverBundle.ep_sha3);
    expect(JSON.parse(fs.readFileSync(path.join(stateDir, "ipfs-lock-state.json"), "utf8")).cid).toBe(cutoverBundle.successor_cid);
    expect(fs.existsSync(path.join(stateDir, "staged-child-delegation.json"))).toBe(false);

    // Test Modify Mode post-auth hard timer expires and closes if Finish is never pressed
    await modWiz.scrubAndClose("done");
    const modWiz2 = await startWizardDaemon({
      stateDir,
      host: "127.0.0.1",
      scrubTimeoutSeconds: 1,
      modifyUploadTimeoutSeconds: 60,
    });
    cleanups.push(() => (modWiz2.isClosed() ? undefined : modWiz2.scrubAndClose("cleanup")));
    const up = await wizardReq(modWiz2.port, "/api/modify/upload-sign", {
      method: "POST",
      token: modWiz2.token,
      body: { filename: "backup-downloaded.py", content: bundle.content },
    });
    expect(up.status).toBe(200);
    // T3: Method B apply-action stages both delegation + matching epoch+1 successor anchor without clobbering live,
    // and prints a DNS TXT with BOTH the NEW ep_sha3 and NEW ipfs_cid (epoch 3) together!
    const liveBeforeUpload = fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8");
    const actB = await wizardReq(modWiz2.port, "/api/modify/apply-action", {
      method: "POST",
      token: modWiz2.token,
      body: { action: "ports", boundPorts: [443, 8443] },
    });
    expect(actB.status).toBe(200);
    expect(actB.data.staged).toBe(true);
    expect(actB.data.gateAComplete).toBe(true);
    expect(actB.data.cid).not.toBe(cutoverBundle.successor_cid);
    expect(actB.data.dnsAnchorRecord).toContain("ep_sha3=" + actB.data.epSha3);
    expect(actB.data.dnsAnchorRecord).toContain("ipfs_cid=" + actB.data.cid);
    expect(actB.data.dnsAnchorRecord).toContain("ipfs_epoch=3");
    // Live child-delegation.json MUST remain untouched until Gate B!
    expect(fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8")).toBe(liveBeforeUpload);

    // Do NOT call /api/modify/finish -> post-auth hard timer MUST close the daemon!
    await new Promise((r) => setTimeout(r, 1400));
    expect(modWiz2.isClosed()).toBe(true);
    expect(modWiz2.getShutdownReason()).toContain("Modify Mode post-auth hard timeout");
  }, 45000);
});

describe("Track 4: Systemd user provisioning, ReadWritePaths & SupplementaryGroups", () => {
  it("renders sysusers.d, tmpfiles.d, Port Shield ReadWritePaths, detects web server group, and provisions user idempotently", () => {
    const dir = tmpDir("pss109-systemd-");
    const fakeRoot = path.join(dir, "root");
    fs.mkdirSync(path.join(fakeRoot, "etc"), { recursive: true });
    fs.writeFileSync(path.join(fakeRoot, "etc/group"), "root:x:0:\nwww-data:x:33:\n", "utf8");

    expect(detectWebServerGroup(fakeRoot)).toBe("www-data");
    const unit = renderSystemdUnit({
      configPath: "/etc/elysiumx2-pqc/wrapper.json",
      stateDir: "/etc/elysiumx2-pqc",
      socketPath: "/run/elysiumx2-pqc/wrapper.sock",
      webServerGroup: "www-data",
    });
    expect(unit).toContain("ReadWritePaths=/etc/elysiumx2-pqc /var/log/elysiumx2-pqc /run/elysiumx2-pqc");
    expect(unit).toContain("SupplementaryGroups=www-data");
    expect(unit).not.toContain("DynamicUser=yes");

    expect(renderSysusersConf()).toContain("u elysiumx2-pqc -");
    expect(renderTmpfilesConf({ stateDir: "/etc/elysiumx2-pqc" })).toContain("/var/log/elysiumx2-pqc 0750 elysiumx2-pqc elysiumx2-pqc");

    const cmds: string[] = [];
    const stateDir = path.join(dir, "state");
    const logDir = path.join(dir, "log");
    const res = provisionServiceUser({
      stateDir,
      logDir,
      execFn: (cmd, args) => {
        cmds.push(cmd + " " + args.join(" "));
        if (cmd === "getent" || cmd === "id") throw new Error("not found");
      },
    });
    expect(res.groupCreated).toBe(true);
    expect(res.userCreated).toBe(true);
    expect(res.chownedPaths).toEqual([stateDir, logDir]);
    expect(cmds).toContain("groupadd --system elysiumx2-pqc");
    expect(cmds.some((c) => c.startsWith("useradd --system"))).toBe(true);
    expect(cmds).toContain(`chown --no-dereference elysiumx2-pqc:elysiumx2-pqc ${stateDir}`);
    expect(cmds).not.toContain(`chown -R elysiumx2-pqc:elysiumx2-pqc ${stateDir}`);
    expect(cmds).toContain(`chown -R elysiumx2-pqc:elysiumx2-pqc ${logDir}`);
  });
});

describe("Track 5: Taproot ML-KEM-1024 coherence lock in BOTH orders", () => {
  it("refuses silent keyring overwrite on suite mismatch and verifies Taproot + ML-KEM-1024 in bootstrap-first and policy-first orders", () => {
    const dir = tmpDir("pss109-taproot-");

    // Order A: bootstrap-first (Taproot builds keyring with default ML-KEM-1024, then wrapper loads ML-KEM-1024)
    const stateA = path.join(dir, "stateA");
    const tmA = buildTaprootMergeIssueOptions({
      domain: "ordera.example.test",
      ipv4: "203.0.113.10",
      port: 443,
      stateDir: stateA,
    });
    const genA = generateStandaloneP384LeafCert({
      domain: "ordera.example.test",
      boundIpv4: ["203.0.113.10"],
      outDir: path.join(dir, "tlsA"),
      taprootMerge: tmA,
    });
    // Attempting to load with ML-KEM-768 MUST throw instead of silently overwriting!
    expect(() => loadOrCreateServerKeyring(stateA, "ML-KEM-768")).toThrow(/KEM suite mismatch/);
    const { keyring: krA } = loadOrCreateServerKeyring(stateA, "ML-KEM-1024");
    expect(checkTaprootKeyringCoherence(stateA, krA, genA.certPath).ok).toBe(true);
    const vA = verifyTaprootMerge(genA.taprootMerge!, {
      domain: "ordera.example.test",
      ipv4: "203.0.113.10",
      ipv6: "",
      port: 443,
      pqcMldsa65PubSha256: crypto.createHash("sha256").update(krA.mlDsaPublic).digest("hex"),
      pqcMlkem768PubSha256: crypto.createHash("sha256").update(krA.mlKemPublic).digest("hex"),
      liveLeafPubKeyHex: p384UncompressedFromCertificate(fs.readFileSync(genA.certPath, "utf8")),
    });
    expect(vA.valid).toBe(true);

    // Order B: policy-first (keyring created first with ML-KEM-1024, then Taproot binds to it)
    const stateB = path.join(dir, "stateB");
    const { keyring: krB } = loadOrCreateServerKeyring(stateB, "ML-KEM-1024");
    const tmB = buildTaprootMergeIssueOptions({
      domain: "orderb.example.test",
      ipv4: "203.0.113.20",
      port: 443,
      stateDir: stateB,
      kemSuite: "ML-KEM-1024",
    });
    const genB = generateStandaloneP384LeafCert({
      domain: "orderb.example.test",
      boundIpv4: ["203.0.113.20"],
      outDir: path.join(dir, "tlsB"),
      taprootMerge: tmB,
    });
    expect(checkTaprootKeyringCoherence(stateB, krB, genB.certPath).ok).toBe(true);

    // Subdomain mismatch warning (www.)
    const warnings = checkTaprootSubdomainBindingWarnings(
      genB.taprootMerge!,
      ["orderb.example.test", "www.orderb.example.test"],
      ["203.0.113.20"],
    );
    expect(warnings.length).toBe(1);
    expect(warnings[0]).toContain("www.orderb.example.test");
  });
});

describe("Track 6: Synchronized renewal window, web server + wrapper reload & server notifications", () => {
  it("computes tier-synchronized renewal windows (14d for 90d, 30d for 180d, 45d for 365d, 2d for 6d)", () => {
    const t0 = new Date("2026-01-01T00:00:00Z");
    const addDays = (d: number) => new Date(t0.getTime() + d * 86_400_000);
    expect(computeSynchronizedRenewBeforeDays(t0, addDays(6))).toBe(2);
    expect(computeSynchronizedRenewBeforeDays(t0, addDays(90))).toBe(14);
    expect(computeSynchronizedRenewBeforeDays(t0, addDays(180))).toBe(30);
    expect(computeSynchronizedRenewBeforeDays(t0, addDays(365))).toBe(45);
    expect(computeSynchronizedRenewBeforeDays(t0, addDays(90), 21)).toBe(21);
  });

  it("reloads web server + elysiumx2-pqc.service and emits structured renewal-alerts.log + syslog + mail", () => {
    const dir = tmpDir("pss109-notify-");
    const ran: string[] = [];
    const rel = tryReloadWebServer({
      reloadWrapper: true,
      execFn: (cmd, args) => {
        ran.push(cmd + " " + args.join(" "));
        if (cmd === "nginx") throw new Error("not nginx");
      },
    });
    expect(rel.webServer).toBe("systemctl reload nginx");
    expect(rel.wrapper).toBe("systemctl reload-or-restart elysiumx2-pqc-wrapper.service");

    const logPath = path.join(dir, "renewal-alerts.log");
    const notifyCmds: string[] = [];
    const n = sendRenewalNotification(
      {
        domain: "notify.example.test",
        action: "renewed",
        daysRemaining: 12,
        validityDays: 90,
        renewBeforeDays: 14,
        certPath: "/etc/elysiumx2-pqc/certs/notify.example.test/fullchain.pem",
        offlineSigningRequired: true,
        ipfsLockActive: true,
        expectedBackupFilename: "parental_root_private_key-notify.example.test-a1b2c3d4-downloaded.py",
      },
      {
        logPath,
        mailTo: "admin@notify.example.test",
        execFn: (cmd, args) => {
          notifyCmds.push(cmd + " " + args.join(" "));
        },
      },
    );
    expect(n.logPath).toBe(logPath);
    expect(n.syslogSent).toBe(true);
    expect(n.mailSent).toBe(true);
    expect(fs.readFileSync(logPath, "utf8")).toContain("parental_root_private_key-notify.example.test-a1b2c3d4-downloaded.py");
    expect(notifyCmds.some((c) => c.startsWith("logger "))).toBe(true);
    expect(notifyCmds.some((c) => c.startsWith("sendmail "))).toBe(true);
  });
});
