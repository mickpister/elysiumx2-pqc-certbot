import { describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { chownNoFollow, provisionServiceUser, restoreWrapperRuntimeOwnership } from "../src/systemd.js";
import { recoverPromotionOrRefuse } from "../src/wizard/phases.js";
import https from "node:https";
import { startWizardDaemon } from "../src/wizard.js";
import { computeCidV1Raw } from "../src/ipfs-anchor.js";

const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
const tmpDir = (p: string) => fs.mkdtempSync(path.join(os.tmpdir(), p));

function wizardReq(port: number, reqPath: string, opts: { method?: string; token?: string; body?: unknown } = {}) {
  return new Promise<{ status: number; data: Record<string, any> }>((resolve, reject) => {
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

function getText(port: number, reqPath: string, token: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = https.request(
      { hostname: "127.0.0.1", port, path: reqPath, method: "GET", rejectUnauthorized: false, headers: { "x-elysiumx2-token": token } },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      },
    );
    req.on("error", reject);
    req.end();
  });
}

const txtVal = (rec: string) => rec.match(/"([^"]+)"/)?.[1] ?? rec;

describe("Wave 1.5A hardening", () => {
  it("provisionServiceUser and restoreWrapperRuntimeOwnership never chown through a symlink planted inside stateDir", () => {
    const dir = tmpDir("w15a-symlink-");
    const stateDir = path.join(dir, "state");
    const outside = path.join(dir, "outside");
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(outside, { recursive: true });
    const victim = path.join(outside, "root-owned-victim");
    fs.writeFileSync(victim, "victim", { mode: 0o600 });
    if (isRoot) fs.chownSync(victim, 0, 0);
    const before = fs.statSync(victim);
    // Planted symlinks: runtime file + leaf cert name pointing outside stateDir
    fs.symlinkSync(victim, path.join(stateDir, "wrapper.json"));
    fs.symlinkSync(victim, path.join(stateDir, "server-keyring.json"));
    fs.writeFileSync(path.join(stateDir, "leaf-cert.pem"), "PUBLIC");

    const cmds: string[] = [];
    const res = provisionServiceUser({
      stateDir,
      logDir: path.join(dir, "log"),
      execFn: (cmd, args) => {
        cmds.push(cmd + " " + args.join(" "));
      },
    });
    expect(cmds.some((c) => c.includes(path.join(stateDir, "wrapper.json")))).toBe(false);
    expect(cmds.some((c) => c.includes(path.join(stateDir, "server-keyring.json")))).toBe(false);
    expect(res.chownedPaths).not.toContain(path.join(stateDir, "wrapper.json"));
    expect(res.warnings.some((w) => w.includes("skip symlink") && w.includes("wrapper.json"))).toBe(true);
    let after = fs.statSync(victim);
    expect(after.uid).toBe(before.uid);
    expect(after.gid).toBe(before.gid);

    const rr = restoreWrapperRuntimeOwnership(stateDir);
    if (isRoot) {
      expect(rr.warnings.some((w) => w.includes("skip symlink") && w.includes("wrapper.json"))).toBe(true);
      expect(rr.restoredPaths).not.toContain(path.join(stateDir, "wrapper.json"));
    }
    after = fs.statSync(victim);
    expect(after.uid).toBe(before.uid);
    expect(after.gid).toBe(before.gid);
    // Symlinks are left intact (not replaced) and the victim content is untouched
    expect(fs.lstatSync(path.join(stateDir, "wrapper.json")).isSymbolicLink()).toBe(true);
    expect(fs.readFileSync(victim, "utf8")).toBe("victim");

    // chownNoFollow refuses symlinks directly
    expect(chownNoFollow(path.join(stateDir, "wrapper.json"), before.uid, before.gid)).toBe(false);
    if (isRoot) {
      const svcUid = Number(execFileSync("id", ["-u", "elysiumx2-pqc"], { encoding: "utf8" }).trim());
      expect(fs.statSync(path.join(stateDir, "leaf-cert.pem")).uid).toBe(svcUid);
    }
  });

  it("refuses to serve/start when .promoting-* leftovers exist without promotion-journal.json (deleted journal cannot hide half-promotion)", async () => {
    const stateDir = tmpDir("w15a-journal-");
    fs.writeFileSync(path.join(stateDir, "wrapper.json"), "{}");
    fs.writeFileSync(path.join(stateDir, ".promoting-wrapper.json"), "{\"half\":true}");
    expect(() => recoverPromotionOrRefuse(stateDir, "serve")).toThrow(/FAIL_CLOSED.*\.promoting-wrapper\.json.*promotion-journal\.json is missing/s);
    await expect(startWizardDaemon({ stateDir, port: 0 })).rejects.toThrow(/FAIL_CLOSED/);

    // serve CLI path refuses too
    const cfgPath = path.join(stateDir, "wrapper.json");
    fs.writeFileSync(cfgPath, JSON.stringify({ stateDir, certPath: "/nonexistent", upstreamUrl: "http://127.0.0.1:80" }));
    let serveErr = "";
    try {
      execFileSync(process.execPath, [path.resolve("dist/cli.js"), "serve", "--config", cfgPath], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 15000 });
    } catch (err) {
      const e = err as { stderr?: string; stdout?: string };
      serveErr = String(e.stderr ?? "") + String(e.stdout ?? "");
    }
    // wrapper.json here is not a full config; the refusal must happen at the promotion guard when stateDir is known.
    expect(serveErr).toContain("FAIL_CLOSED: serve refused to start: leftover staged promotion files");

    // Clean state (no leftovers, no journal) starts normally
    fs.unlinkSync(path.join(stateDir, ".promoting-wrapper.json"));
    expect(recoverPromotionOrRefuse(stateDir, "serve").status).toBe("none");

    // Leftovers WITH a valid journal are recovered, not refused
    fs.writeFileSync(path.join(stateDir, ".promoting-wrapper.json"), "{\"ok\":true}");
    fs.writeFileSync(
      path.join(stateDir, "promotion-journal.json"),
      JSON.stringify({ version: 1, createdAt: "", steps: [{ src: ".promoting-wrapper.json", dst: "wrapper.json" }], cleanup: [] }),
    );
    expect(recoverPromotionOrRefuse(stateDir, "serve").status).toBe("recovered");
    expect(fs.readFileSync(path.join(stateDir, "wrapper.json"), "utf8")).toBe("{\"ok\":true}");
  });
});

describe("Wave 1.5A Gate B default DNS verification + Gate A IPv6 record", () => {
  it("Gate A /api/modify/ipfs-successor returns the updated _elysiumx2-pqc-v6 record; Gate B verifies DNS by default unless skipDnsCheck: true", async () => {
    const dir = tmpDir("w15a-gateb-");
    const stateDir = path.join(dir, "state");
    const uploadDir = path.join(dir, "upload");
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(uploadDir, { recursive: true });
    const iface = (address: string, family: "IPv4" | "IPv6", internal = false) =>
      ({ address, family, internal, netmask: family === "IPv6" ? "ffff:ffff:ffff:ffff::" : "255.255.255.0", mac: "00:00:00:00:00:00", cidr: null, scopeid: 0 }) as os.NetworkInterfaceInfo;
    const v6opts = {
      networkInterfaces: { lo: [iface("::1", "IPv6", true)], eth1: [iface("2001:db8:1234::10", "IPv6")] },
      aaaaLookupFn: async () => ["2001:db8:1234::10"],
    };
    const txtMap: Record<string, string[]> = {};
    let pinnedAnchorBytes = "";
    const dom = "w15av6.example.test";
    const lookup = async (_r: string, host: string) => txtMap[host] ?? [];
    const wiz1 = await startWizardDaemon({
      stateDir, rootDir: dir, port: 0, skipProvisionUser: true, dnsQuorumRequired: 1,
      dnsLookupFn: lookup,
      ipfsFetchFn: async () => ({ ok: true, status: 200, text: async () => pinnedAnchorBytes, arrayBuffer: async () => Buffer.from(pinnedAnchorBytes, "utf8") }) as any,
      ...v6opts,
    });
    let parentContent = "";
    let parentFilename = "";
    try {
      const p1 = await wizardReq(wiz1.port, "/api/phases/policy", {
        method: "POST", token: wiz1.token,
        body: { rootDomain: dom, allowedHosts: [dom], boundIps: ["203.0.113.10"], boundPorts: [443], enableIpv6: true, boundIpv6: ["2001:db8:1234::10"], boundTcp6Ports: [443], ipfsLockEnabled: true, ipfsWarningAcknowledged: true, validity: "90d" },
      });
      expect(p1.status, JSON.stringify(p1.data)).toBe(200);
      txtMap["_elysiumx2-verify." + dom] = [txtVal(p1.data.gate1Record)];
      await wizardReq(wiz1.port, "/api/phases/gate1-check", { method: "POST", token: wiz1.token, body: {} });
      await wizardReq(wiz1.port, "/api/phases/keygen", { method: "POST", token: wiz1.token, body: {} });
      pinnedAnchorBytes = await getText(wiz1.port, "/api/phases/anchor-download", wiz1.token);
      const pinR = await wizardReq(wiz1.port, "/api/phases/ipfs-pin", { method: "POST", token: wiz1.token, body: { manualCid: computeCidV1Raw(new Uint8Array(Buffer.from(pinnedAnchorBytes, "utf8"))) } });
      expect(pinR.status, JSON.stringify(pinR.data)).toBe(200);
      const g2p = await wizardReq(wiz1.port, "/api/phases/gate2-prepare", { method: "POST", token: wiz1.token, body: {} });
      txtMap["_elysiumx2-pqc." + dom] = [txtVal(g2p.data.gate2Record)];
      if (g2p.data.gate2Ipv6Record) txtMap["_elysiumx2-pqc-v6." + dom] = [txtVal(g2p.data.gate2Ipv6Record)];
      const g2c = await wizardReq(wiz1.port, "/api/phases/gate2-check", { method: "POST", token: wiz1.token, body: {} });
      expect(g2c.data.gate2Passed, JSON.stringify(g2c.data)).toBe(true);
      const act = await wizardReq(wiz1.port, "/api/phases/activate", { method: "POST", token: wiz1.token, body: {} });
      expect(act.status, JSON.stringify(act.data)).toBe(200);
      parentContent = await getText(wiz1.port, "/api/download-parent", wiz1.token);
      parentFilename = act.data.downloadedFilename;
    } finally {
      await wiz1.scrubAndClose("test");
    }

    const mod = await startWizardDaemon({ stateDir, rootDir: dir, uploadDir, port: 0, dnsLookupFn: lookup, ...v6opts });
    let dnsRecord = "";
    let v6Record = "";
    try {
      const auth = await wizardReq(mod.port, "/api/modify/upload-sign", { method: "POST", token: mod.token, body: { filename: parentFilename, content: parentContent } });
      expect(auth.status, JSON.stringify(auth.data)).toBe(200);
      const r = await wizardReq(mod.port, "/api/modify/apply-action", { method: "POST", token: mod.token, body: { action: "subdomains", allowedHosts: [dom, "api." + dom] } });
      expect(r.status, JSON.stringify(r.data)).toBe(200);
      expect(r.data.staged).toBe(true);

      // Gate A via /api/modify/ipfs-successor (re-submitting the staged successor anchor) must return the v6 record with successor CID
      const stagedAnchor = fs.readFileSync(path.join(stateDir, "staged-ipfs-anchor.json"), "utf8");
      const ga = await wizardReq(mod.port, "/api/modify/ipfs-successor", { method: "POST", token: mod.token, body: { successorAnchor: stagedAnchor } });
      expect(ga.status, JSON.stringify(ga.data)).toBe(200);
      expect(ga.data.dnsAnchorRecordV6, JSON.stringify(ga.data)).toBeTruthy();
      expect(ga.data.dnsAnchorRecordV6).toContain("_elysiumx2-pqc-v6." + dom);
      expect(ga.data.dnsAnchorRecordV6).toContain("ipv6_sha3=");
      expect(ga.data.dnsAnchorRecordV6).toContain("ipfs_cid=" + ga.data.cid);
          v6Record = ga.data.dnsAnchorRecordV6;

      // Gate B with NO verifyDns flag and DNS not yet updated -> default verification refuses (409)
      const def = await wizardReq(mod.port, "/api/modify/promote-staged", { method: "POST", token: mod.token, body: { reloadWrapper: false } });
      expect(def.status, JSON.stringify(def.data)).toBe(409);
      expect(def.data.error).toContain("Gate B DNS verification failed");

      // Explicit skipDnsCheck: true is the only way to bypass verification while DNS is not yet updated
      const skip = await wizardReq(mod.port, "/api/modify/promote-staged", { method: "POST", token: mod.token, body: { skipDnsCheck: true, reloadWrapper: false } });
      expect(skip.status, JSON.stringify(skip.data)).toBe(200);
      expect(skip.data.promoted).toBe(true);

    } finally {
      if (!mod.isClosed()) await mod.scrubAndClose("test");
    }
  }, 90000);
});
