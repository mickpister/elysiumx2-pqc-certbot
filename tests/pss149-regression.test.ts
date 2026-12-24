import { describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import https from "node:https";
import { execFileSync } from "node:child_process";
import {
  WRAPPER_RUNTIME_FILES,
  generateWrapArtifacts,
  renderApacheSnippet,
  restoreWrapperRuntimeOwnership,
} from "../src/systemd.js";
import { startWrapperServer } from "../src/wrapper.js";
import { startWizardDaemon } from "../src/wizard.js";
import {
  PROMOTION_JOURNAL_FILENAME,
  recoverInterruptedPromotionDetailed,
  recoverPromotionOrRefuse,
} from "../src/wizard/phases.js";
import { generateStandaloneP384LeafCert } from "../src/leaf-cert.js";
import { generateParentBundle } from "../src/parent-bundle.js";
import { normalizeEndpointFirewallPolicy } from "../src/delegation.js";
import { ANCHOR_STATE_FILENAME, computeCidV1Raw, type SignedIpfsAnchor } from "../src/ipfs-anchor.js";
import { buildUnsignedDelegationPayload } from "../src/delegation.js";
import { loadOrCreateServerKeyring } from "../src/crypto.js";

const isRoot = typeof process.getuid === "function" && process.getuid() === 0;

function tmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function wizardReq(port: number, reqPath: string, opts: { method?: string; token?: string; body?: unknown } = {}) {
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
    const req = https.request({ hostname: "127.0.0.1", port, path: reqPath, method: "GET", rejectUnauthorized: false, headers: { "x-elysiumx2-token": token } }, (r) => {
      const chunks: Buffer[] = [];
      r.on("data", (c: Buffer) => chunks.push(c));
      r.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    });
    req.on("error", reject);
    req.end();
  });
}

describe("PSS-149 holistic regression & integration fixes", () => {
  it("(a) WRAPPER_RUNTIME_FILES names real runtime files and ownership restoration after Gate B promotion never touches certs/, account/, tls/", async () => {
    expect(WRAPPER_RUNTIME_FILES).toContain("hybrid-parent-pub.json");
    expect(WRAPPER_RUNTIME_FILES as readonly string[]).not.toContain("parent-hybrid-pub.json");
    expect(WRAPPER_RUNTIME_FILES as readonly string[]).not.toContain("parent-hybrid-state.json");

    const dir = tmpDir("pss149-own-");
    const stateDir = path.join(dir, "state");
    const uploadDir = path.join(dir, "upload");
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(uploadDir, { recursive: true });
    let txtMap: Record<string, string[]> = {};
    let pinnedAnchorBytes = "";
    const wiz1 = await startWizardDaemon({
      stateDir,
      rootDir: dir,
      port: 0,
      skipProvisionUser: true,
      dnsQuorumRequired: 1,
      dnsLookupFn: async (_r, host) => txtMap[host] ?? [],
      ipfsFetchFn: async () => ({ ok: true, status: 200, text: async () => pinnedAnchorBytes, arrayBuffer: async () => Buffer.from(pinnedAnchorBytes, "utf8") }) as any,
    });
    let parentContent = "";
    let parentFilename = "";
    let stagedDns = "";
    try {
      const p1 = await wizardReq(wiz1.port, "/api/phases/policy", {
        method: "POST",
        token: wiz1.token,
        body: { rootDomain: "own.example.test", allowedHosts: ["own.example.test"], boundIps: ["203.0.113.10"], boundPorts: [443], ipfsLockEnabled: true, ipfsWarningAcknowledged: true, validity: "90d" },
      });
      txtMap["_elysiumx2-verify.own.example.test"] = [p1.data.gate1Record];
      await wizardReq(wiz1.port, "/api/phases/gate1-check", { method: "POST", token: wiz1.token, body: {} });
      await wizardReq(wiz1.port, "/api/phases/keygen", { method: "POST", token: wiz1.token, body: {} });
      pinnedAnchorBytes = await getText(wiz1.port, "/api/phases/anchor-download", wiz1.token);
      const pinR = await wizardReq(wiz1.port, "/api/phases/ipfs-pin", { method: "POST", token: wiz1.token, body: { manualCid: computeCidV1Raw(new Uint8Array(Buffer.from(pinnedAnchorBytes, "utf8"))) } });
      expect(pinR.status, JSON.stringify(pinR.data)).toBe(200);
      const g2p = await wizardReq(wiz1.port, "/api/phases/gate2-prepare", { method: "POST", token: wiz1.token, body: {} });
      txtMap["_elysiumx2-pqc.own.example.test"] = [g2p.data.gate2Record];
      const g2c = await wizardReq(wiz1.port, "/api/phases/gate2-check", { method: "POST", token: wiz1.token, body: {} });
      expect(g2c.data.gate2Passed, JSON.stringify(g2c.data)).toBe(true);
      const act = await wizardReq(wiz1.port, "/api/phases/activate", { method: "POST", token: wiz1.token, body: {} });
      expect(act.status).toBe(200);
      expect(act.data.bundleContent).toBeUndefined();
      expect(typeof act.data.bundleSha256).toBe("string");
      parentContent = await getText(wiz1.port, "/api/download-parent", wiz1.token);
      parentFilename = act.data.downloadedFilename;
    } finally {
      await wiz1.scrubAndClose("test");
    }
    expect(fs.existsSync(path.join(stateDir, "hybrid-parent-pub.json"))).toBe(true);

    const usbPy = path.join(dir, parentFilename);
    fs.writeFileSync(usbPy, parentContent, { mode: 0o600 });
    const cfg = JSON.parse(fs.readFileSync(path.join(stateDir, "wrapper.json"), "utf8"));
    const leafPem = fs.readFileSync(cfg.certPath, "utf8");
    const { keyring } = loadOrCreateServerKeyring(stateDir, cfg.kemSuite ?? "ML-KEM-1024");
    const curDel = JSON.parse(fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8"));
    const nextFw = normalizeEndpointFirewallPolicy({ root_domain: "own.example.test", allowed_hosts: ["own.example.test", "api.own.example.test"], bound_ips: ["203.0.113.10"], bound_ports: [443], scope: "SESSION_AUTH_ONLY" });
    const unsignedReq = buildUnsignedDelegationPayload({ leafCertPem: leafPem, keyring, domain: "own.example.test", endpointFirewall: nextFw, parentRootSpkiBase64: curDel.parent_root_spki });
    const reqPath = path.join(dir, "unsigned.json");
    fs.writeFileSync(reqPath, JSON.stringify(unsignedReq, null, 2));
    const bundle = JSON.parse(execFileSync("python3", [usbPy, "stage-cutover", "--request", reqPath, "--current", path.join(stateDir, ANCHOR_STATE_FILENAME), "--validity-days", "90"], { encoding: "utf8" }));

    const modWiz1 = await startWizardDaemon({ stateDir, rootDir: dir, uploadDir, port: 0, dnsLookupFn: async (_r, host) => txtMap[host] ?? [] });
    try {
      const applied = await wizardReq(modWiz1.port, "/api/modify/apply-signed", { method: "POST", token: modWiz1.token, body: { cutoverBundle: bundle } });
      expect(applied.status, JSON.stringify(applied.data)).toBe(200);
      expect(applied.data.staged).toBe(true);
      stagedDns = applied.data.dnsAnchorRecord;
    } finally {
      await modWiz1.scrubAndClose("test");
    }

    // Simulate root-written runtime files + root-only secrets before Gate B resume
    for (const sub of ["certs", "account", "tls"]) fs.mkdirSync(path.join(stateDir, sub), { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(stateDir, "certs", "privkey.pem"), "SECRET", { mode: 0o600 });
    fs.writeFileSync(path.join(stateDir, "renewal.json"), "{}", { mode: 0o600 });
    if (isRoot) {
      for (const f of ["wrapper.json", "staged-child-delegation.json", "ipfs-lock-state.json", "child-delegation.json"]) {
        const p = path.join(stateDir, f);
        if (fs.existsSync(p)) fs.chownSync(p, 0, 0);
      }
    }

    txtMap["_elysiumx2-pqc.own.example.test"] = [stagedDns];
    // Resume on a later wizard run: keyless Gate B must NOT be killed by the Modify auth timer
    const modWiz2 = await startWizardDaemon({ stateDir, rootDir: dir, uploadDir, port: 0, modifyUploadTimeoutSeconds: 1, dnsLookupFn: async (_r, host) => txtMap[host] ?? [] });
    try {
      const st = await wizardReq(modWiz2.port, "/api/discover", { token: modWiz2.token });
      expect(st.data.pendingStagedCutover?.hasStagedDelegation).toBe(true);
      await new Promise((r) => setTimeout(r, 1600));
      expect(modWiz2.isClosed(), "keyless Gate B resume must survive the Modify auth timer").toBe(false);
      const prom = await wizardReq(modWiz2.port, "/api/modify/promote-staged", { method: "POST", token: modWiz2.token, body: { verifyDns: true, reloadWrapper: false } });
      expect(prom.status, JSON.stringify(prom.data)).toBe(200);
      expect(prom.data.promoted).toBe(true);
    } finally {
      if (!modWiz2.isClosed()) await modWiz2.scrubAndClose("test");
    }
    const liveAnchor = JSON.parse(fs.readFileSync(path.join(stateDir, ANCHOR_STATE_FILENAME), "utf8")) as SignedIpfsAnchor;
    expect(liveAnchor.payload.epoch).toBe(2);
    expect(fs.existsSync(path.join(stateDir, PROMOTION_JOURNAL_FILENAME))).toBe(false);

    const res = restoreWrapperRuntimeOwnership(stateDir);
    if (isRoot) {
      const svc = os.userInfo; void svc;
      const uid = Number(execFileSync("id", ["-u", "elysiumx2-pqc"], { encoding: "utf8" }).trim());
      for (const f of ["wrapper.json", "child-delegation.json", "ipfs-lock-state.json", ANCHOR_STATE_FILENAME]) {
        const p = path.join(stateDir, f);
        if (fs.existsSync(p)) expect(fs.statSync(p).uid, f + " should be owned by service user").toBe(uid);
      }
      expect(fs.statSync(stateDir).uid).toBe(uid);
      expect(res.attempted).toBe(true);
    }
    // Round 3 isolation preserved: certs/, account/, tls/, renewal.json stay root-owned (or untouched)
    for (const sub of ["certs", "account", "tls"]) expect(fs.statSync(path.join(stateDir, sub)).uid).toBe(isRoot ? 0 : process.getuid!());
    expect(fs.readFileSync(path.join(stateDir, "certs", "privkey.pem"), "utf8")).toBe("SECRET");
    expect(fs.statSync(path.join(stateDir, "certs")).mode & 0o777).toBe(0o700);
  }, 60000);

  it("(b) recoverInterruptedPromotion confines journal paths to stateDir and the runtime allowlist", () => {
    const outside = tmpDir("pss149-outside-");
    const victim = path.join(outside, "wrapper.json");
    fs.writeFileSync(victim, "victim");

    const mk = (journal: unknown) => {
      const d = tmpDir("pss149-journal-");
      fs.writeFileSync(path.join(d, PROMOTION_JOURNAL_FILENAME), JSON.stringify(journal));
      return d;
    };

    // Legitimate journal still recovers
    const ok = mk({ version: 1, createdAt: "", steps: [{ src: ".promoting-wrapper.json", dst: "wrapper.json" }], cleanup: [] });
    fs.writeFileSync(path.join(ok, ".promoting-wrapper.json"), "{}");
    expect(recoverInterruptedPromotionDetailed(ok).status).toBe("recovered");
    expect(fs.existsSync(path.join(ok, "wrapper.json"))).toBe(true);

    // Absolute path outside stateDir
    const a = mk({ version: 1, steps: [{ src: victim, dst: path.join(outside, "child-delegation.json") }] });
    expect(recoverInterruptedPromotionDetailed(a).status).toBe("rejected");
    expect(fs.readFileSync(victim, "utf8")).toBe("victim");
    expect(fs.existsSync(path.join(a, "promotion-journal.rejected.json"))).toBe(true);
    expect(() => recoverPromotionOrRefuse(a, "serve")).toThrow(/FAIL_CLOSED/);

    // Traversal with ..
    const b = mk({ version: 1, steps: [{ src: ".promoting-wrapper.json", dst: "../wrapper.json" }] });
    expect(recoverInterruptedPromotionDetailed(b).status).toBe("rejected");

    // Non-allowlisted filename inside stateDir
    const c = mk({ version: 1, steps: [{ src: ".promoting-wrapper.json", dst: "renewal.json" }] });
    fs.writeFileSync(path.join(c, ".promoting-wrapper.json"), "{}");
    expect(recoverInterruptedPromotionDetailed(c).status).toBe("rejected");
    expect(fs.existsSync(path.join(c, "renewal.json"))).toBe(false);

    // Subdirectory (certs/) target
    const e = mk({ version: 1, steps: [], cleanup: ["certs/privkey.pem"] });
    fs.mkdirSync(path.join(e, "certs"));
    fs.writeFileSync(path.join(e, "certs", "privkey.pem"), "k");
    expect(recoverInterruptedPromotionDetailed(e).status).toBe("rejected");
    expect(fs.existsSync(path.join(e, "certs", "privkey.pem"))).toBe(true);

    // Symlink source
    const f = mk({ version: 1, steps: [{ src: ".promoting-wrapper.json", dst: "wrapper.json" }] });
    fs.symlinkSync(victim, path.join(f, ".promoting-wrapper.json"));
    expect(recoverInterruptedPromotionDetailed(f).status).toBe("rejected");
    expect(fs.readFileSync(victim, "utf8")).toBe("victim");

    // Symlinked destination
    const g = mk({ version: 1, steps: [{ src: ".promoting-wrapper.json", dst: "wrapper.json" }] });
    fs.writeFileSync(path.join(g, ".promoting-wrapper.json"), "{}");
    fs.symlinkSync(victim, path.join(g, "wrapper.json"));
    expect(recoverInterruptedPromotionDetailed(g).status).toBe("rejected");
    expect(fs.readFileSync(victim, "utf8")).toBe("victim");
  });

  it("(c) Apache snippet uses expr=%{REMOTE_ADDR} and shieldClientIp ignores (null)/invalid forwarded IPs", async () => {
    const apache = renderApacheSnippet("127.0.0.1", 9599);
    expect(apache).toContain('RequestHeader set X-Real-IP "expr=%{REMOTE_ADDR}"');
    expect(apache).toContain('RequestHeader set X-Forwarded-For "expr=%{REMOTE_ADDR}"');
    expect(apache).not.toContain('"%{REMOTE_ADDR}s"');

    const dir = tmpDir("pss149-shield-");
    const stateDir = path.join(dir, "state");
    fs.mkdirSync(stateDir, { recursive: true });
    const leaf = generateStandaloneP384LeafCert({ domain: "shield.example.test", allowedHosts: ["shield.example.test"], boundIpv4: ["127.0.0.1"], boundIpv6: [], outDir: path.join(dir, "tls") });
    const log = path.join(dir, "bans.log");
    const srv = await startWrapperServer({
      certPath: leaf.certPath,
      domain: "shield.example.test",
      upstreamUrl: "http://127.0.0.1:1",
      listenHost: "127.0.0.1",
      listenPort: 0,
      stateDir,
      tlsMode: false,
      endpointFirewall: { root_domain: "shield.example.test", allowed_hosts: ["shield.example.test"], bound_ips: [], bound_ports: [443] } as any,
      port_shield: { enabled: true, strike_threshold: 3, ban_minutes: 10, ban_log_path: log },
    });
    try {
      const hs = "/.well-known/elysiumx2-pqc/handshake";
      const post = (headers: Record<string, string>) => fetch(srv.url + hs, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: "{not json" });
      for (let i = 0; i < 3; i++) expect((await post({ "x-real-ip": "(null)", "x-forwarded-for": "%{REMOTE_ADDR}s", "x-forwarded-port": "443" })).status).toBe(400);
      const banned = await fetch(srv.url + "/.well-known/elysiumx2-pqc/zk-challenge", { method: "POST", headers: { "content-type": "application/json", "x-real-ip": "(null)", "x-forwarded-port": "443" }, body: JSON.stringify({ sid: "00", challenge: "00" }) });
      expect(banned.status).toBe(429);
      // The loopback address (not "(null)") was banned, so a request with no forwarded header is banned too
      expect((await fetch(srv.url + "/.well-known/elysiumx2-pqc/zk-challenge", { method: "POST", headers: { "content-type": "application/json", "x-forwarded-port": "443" }, body: JSON.stringify({ sid: "00", challenge: "00" }) })).status).toBe(429);
      const lines = fs.readFileSync(log, "utf8");
      expect(lines).not.toContain("(null)");
      expect(lines).toMatch(/ip=(127\.0\.0\.1|::1|::ffff:127\.0\.0\.1) /);
    } finally {
      await srv.close();
    }
    // close() zeroizes the server keyring secrets
    expect(srv.keyring.mlKemSecret.every((b) => b === 0)).toBe(true);
    expect(srv.keyring.zkSecretScalar.every((b) => b === 0)).toBe(true);
  });

  it("(e) socketGroup: explicit null is respected and rootDir is used for web server group detection", () => {
    const dir = tmpDir("pss149-sockgrp-");
    fs.mkdirSync(path.join(dir, "etc"), { recursive: true });
    fs.writeFileSync(path.join(dir, "etc", "group"), "root:x:0:\nwww-data:x:33:\n");
    const mk = (name: string, extra: Record<string, unknown>) => {
      const certPath = path.join(dir, name + ".crt");
      execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "5", "-subj", "/CN=" + name + ".example.test", "-keyout", path.join(dir, name + ".key"), "-out", certPath], { stdio: "ignore" });
      const bundle = generateParentBundle({ rootDomain: name + ".example.test", endpointFirewall: normalizeEndpointFirewallPolicy({ root_domain: name + ".example.test", allowed_hosts: [name + ".example.test"], bound_ips: ["203.0.113.10"], bound_ports: [443], scope: "SESSION_AUTH_ONLY" }), outputDir: dir });
      const stateDir = path.join(dir, "state-" + name);
      generateWrapArtifacts({ certPath, standaloneParentKeyPem: bundle.parentKeyPem, domain: name + ".example.test", upstreamUrl: "http://127.0.0.1:80", socketPath: "/run/elysiumx2-pqc/wrapper.sock", stateDir, rootDir: dir, ...extra } as any);
      return JSON.parse(fs.readFileSync(path.join(stateDir, "wrapper.json"), "utf8"));
    };
    expect(mk("auto", {}).socketGroup).toBe("www-data");
    expect(mk("nul", { webServerGroup: null }).socketGroup).toBeUndefined();
    expect(mk("expl", { webServerGroup: "nginx" }).socketGroup).toBe("nginx");
  });

  it("(d) Modify Mode upload path with IPFS lock active keeps ipfs_cid on the IPv6 DNS record; Gate B verifies _elysiumx2-pqc-v6", async () => {
    const dir = tmpDir("pss149-v6-");
    const stateDir = path.join(dir, "state");
    const uploadDir = path.join(dir, "upload");
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(uploadDir, { recursive: true });
    const iface = (address: string, family: "IPv4" | "IPv6", internal = false) => ({ address, family, internal, netmask: family === "IPv6" ? "ffff:ffff:ffff:ffff::" : "255.255.255.0", mac: "00:00:00:00:00:00", cidr: null, scopeid: 0 }) as os.NetworkInterfaceInfo;
    const V6_IFACES = { lo: [iface("::1", "IPv6", true)], eth1: [iface("2001:db8:1234::10", "IPv6")] };
    const v6opts = { networkInterfaces: V6_IFACES, aaaaLookupFn: async () => ["2001:db8:1234::10"] };
    let txtMap: Record<string, string[]> = {};
    let pinnedAnchorBytes = "";
    const dom = "v6lock.example.test";
    const wiz1 = await startWizardDaemon({
      stateDir, rootDir: dir, port: 0, skipProvisionUser: true, dnsQuorumRequired: 1,
      dnsLookupFn: async (_r, host) => txtMap[host] ?? [],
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
      txtMap["_elysiumx2-verify." + dom] = [p1.data.gate1Record];
      await wizardReq(wiz1.port, "/api/phases/gate1-check", { method: "POST", token: wiz1.token, body: {} });
      await wizardReq(wiz1.port, "/api/phases/keygen", { method: "POST", token: wiz1.token, body: {} });
      pinnedAnchorBytes = await getText(wiz1.port, "/api/phases/anchor-download", wiz1.token);
      const pinR = await wizardReq(wiz1.port, "/api/phases/ipfs-pin", { method: "POST", token: wiz1.token, body: { manualCid: computeCidV1Raw(new Uint8Array(Buffer.from(pinnedAnchorBytes, "utf8"))) } });
      expect(pinR.status, JSON.stringify(pinR.data)).toBe(200);
      const g2p = await wizardReq(wiz1.port, "/api/phases/gate2-prepare", { method: "POST", token: wiz1.token, body: {} });
      txtMap["_elysiumx2-pqc." + dom] = [g2p.data.gate2Record];
      if (g2p.data.gate2Ipv6Record) txtMap["_elysiumx2-pqc-v6." + dom] = [g2p.data.gate2Ipv6Record];
      const g2c = await wizardReq(wiz1.port, "/api/phases/gate2-check", { method: "POST", token: wiz1.token, body: {} });
      expect(g2c.data.gate2Passed, JSON.stringify(g2c.data) + JSON.stringify(g2p.data)).toBe(true);
      const act = await wizardReq(wiz1.port, "/api/phases/activate", { method: "POST", token: wiz1.token, body: {} });
      expect(act.status, JSON.stringify(act.data)).toBe(200);
      parentContent = await getText(wiz1.port, "/api/download-parent", wiz1.token);
      parentFilename = act.data.downloadedFilename;
    } finally {
      await wiz1.scrubAndClose("test");
    }
    const del0 = JSON.parse(fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8"));
    expect(del0.endpoint_firewall?.ep_v6_sha3, "first run should bind IPv6").toBeTruthy();

    const mod = await startWizardDaemon({ stateDir, rootDir: dir, uploadDir, port: 0, dnsLookupFn: async (_r, host) => txtMap[host] ?? [], ...v6opts });
    let v6Record = "";
    let dnsRecord = "";
    let newV6 = "";
    try {
      const auth = await wizardReq(mod.port, "/api/modify/upload-sign", { method: "POST", token: mod.token, body: { filename: parentFilename, content: parentContent } });
      expect(auth.status, JSON.stringify(auth.data)).toBe(200);
      const r = await wizardReq(mod.port, "/api/modify/apply-action", { method: "POST", token: mod.token, body: { action: "subdomains", allowedHosts: [dom, "api." + dom] } });
      expect(r.status, JSON.stringify(r.data)).toBe(200);
      expect(r.data.staged).toBe(true);
      expect(r.data.gateAComplete, JSON.stringify(r.data)).toBe(true);
      dnsRecord = r.data.dnsAnchorRecord;
      v6Record = r.data.dnsAnchorRecordV6;
      expect(v6Record).toContain("_elysiumx2-pqc-v6." + dom);
      expect(v6Record).toContain("ipfs_cid=" + r.data.cid);
      newV6 = r.data.epV6Sha3;
    } finally {
      await mod.scrubAndClose("test");
    }

    // Gate B resume: v4 published but v6 missing -> refused; then v6 published -> promoted
    txtMap["_elysiumx2-pqc." + dom] = [dnsRecord];
    const resume = await startWizardDaemon({ stateDir, rootDir: dir, uploadDir, port: 0, modifyUploadTimeoutSeconds: 1, dnsLookupFn: async (_r, host) => txtMap[host] ?? [], ...v6opts });
    try {
      await new Promise((r) => setTimeout(r, 1500));
      expect(resume.isClosed()).toBe(false);
      const bad = await wizardReq(resume.port, "/api/modify/promote-staged", { method: "POST", token: resume.token, body: { verifyDns: true, reloadWrapper: false } });
      expect(bad.status, JSON.stringify(bad.data)).toBe(409);
      expect(bad.data.expectedIpv6Sha3).toBe(newV6);
      txtMap["_elysiumx2-pqc-v6." + dom] = [v6Record];
      const ok = await wizardReq(resume.port, "/api/modify/promote-staged", { method: "POST", token: resume.token, body: { verifyDns: true, reloadWrapper: false } });
      expect(ok.status, JSON.stringify(ok.data)).toBe(200);
    } finally {
      if (!resume.isClosed()) await resume.scrubAndClose("test");
    }
  }, 60000);
});
