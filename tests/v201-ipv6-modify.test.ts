import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { spkiFromCertificate } from "../src/bytes.js";
import {
  endpointFirewallHash,
  normalizeEndpointFirewallPolicy,
  verifyChildDelegation,
  type ChildDelegation,
  type EndpointFirewallPolicy,
} from "../src/delegation.js";
import {
  IPV6_NOT_DETECTED_MESSAGE,
  detectGlobalIpv6Addresses,
  detectIpv6Status,
  detectTcp6ListeningPorts,
} from "../src/discover.js";
import { checkIpv6ParallelVerification } from "../src/dns-verify.js";
import { generateParentBundle } from "../src/parent-bundle.js";
import { generateWrapArtifacts } from "../src/systemd.js";
import { startWizardDaemon } from "../src/wizard.js";
import { startWrapperServer } from "../src/wrapper.js";

const tempDirs: string[] = [];
function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
function makeCert(dir: string, cn: string): string {
  const certPath = path.join(dir, "leaf.crt");
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
    "-days", "30", "-subj", "/CN=" + cn, "-keyout", path.join(dir, "leaf.key"), "-out", certPath], { stdio: "ignore" });
  return certPath;
}
function wizardRequest(port: number, reqPath: string, options: { method?: string; token?: string; body?: unknown } = {}) {
  return new Promise<{ status: number; body: string }>((resolve, reject) => {
    const payload = options.body !== undefined ? JSON.stringify(options.body) : undefined;
    const req = https.request({
      hostname: "127.0.0.1", port, path: reqPath, method: options.method ?? "GET", rejectUnauthorized: false,
      headers: {
        ...(options.token ? { "x-elysiumx2-token": options.token } : {}),
        ...(payload ? { "content-type": "application/json", "content-length": String(Buffer.byteLength(payload)) } : {}),
      },
    }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}
const iface = (address: string, family: "IPv4" | "IPv6", internal = false): os.NetworkInterfaceInfo =>
  ({ address, family, internal, netmask: "", mac: "00:00:00:00:00:00", cidr: null,
     ...(family === "IPv6" ? { scopeid: 0 } : {}) }) as os.NetworkInterfaceInfo;

const NO_V6_IFACES = { lo: [iface("::1", "IPv6", true)], eth0: [iface("fe80::1", "IPv6"), iface("203.0.113.10", "IPv4")] };
const V6_IFACES = { ...NO_V6_IFACES, eth1: [iface("2001:db8:1234::10", "IPv6")] };

afterEach(() => {
  while (tempDirs.length > 0) fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

describe("v2.0.1 Strict IPv6 Auto-Detection Gate, Parallel IPv6 Authorization & Modify Actions Panel", () => {
  it("detects global IPv6 (excluding ::1 / fe80::/10), AAAA and tcp6 ports, and reports not-detected otherwise", async () => {
    expect(detectGlobalIpv6Addresses(NO_V6_IFACES)).toEqual([]);
    expect(detectGlobalIpv6Addresses(V6_IFACES)).toEqual(["2001:0db8:1234:0000:0000:0000:0000:0010"]);
    expect(Array.isArray(detectTcp6ListeningPorts("/"))).toBe(true);

    const absent = await detectIpv6Status({ rootDomain: "nov6.example.test", interfaces: NO_V6_IFACES, aaaaLookupFn: async () => [] });
    expect(absent.detected).toBe(false);
    expect(absent.message).toBe(IPV6_NOT_DETECTED_MESSAGE);
    expect(IPV6_NOT_DETECTED_MESSAGE).toBe(
      "No IPv6 detected on this server/domain — ensure IPv6 and an AAAA record are running before attempting to add IPv6 authorization.",
    );

    // Global IPv6 on host but no AAAA for the domain -> still barred
    const noAaaa = await detectIpv6Status({ rootDomain: "nov6.example.test", interfaces: V6_IFACES, aaaaLookupFn: async () => [] });
    expect(noAaaa.detected).toBe(false);

    const present = await detectIpv6Status({
      rootDomain: "v6.example.test", interfaces: V6_IFACES, aaaaLookupFn: async () => ["2001:db8:1234::10"],
    });
    expect(present.detected).toBe(true);
    expect(present.aaaaRecords).toEqual(["2001:0db8:1234:0000:0000:0000:0000:0010"]);
    expect(present.globalAddresses.length).toBe(1);
    expect(Array.isArray(present.tcp6Ports)).toBe(true);
  });

  it("keeps v2.0.0 canonical ep_sha3 for IPv4-only policies and binds bound_ipv6/bound_tcp6_ports/ep_v6_sha3 when enabled", () => {
    const v4: EndpointFirewallPolicy = {
      root_domain: "example.test", allowed_hosts: ["example.test"], bound_ips: ["203.0.113.10"], bound_ports: [443, 80],
      scope: "SESSION_AUTH_ONLY",
    };
    const norm = normalizeEndpointFirewallPolicy(v4);
    expect(norm.bound_ipv6).toBeUndefined();
    expect(norm.ep_v6_sha3).toBeUndefined();
    const withV6 = normalizeEndpointFirewallPolicy({ ...v4, bound_ipv6: ["2001:db8::10"], bound_tcp6_ports: [443, 8443] });
    expect(withV6.bound_ipv6).toEqual(["2001:0db8:0000:0000:0000:0000:0000:0010"]);
    expect(withV6.bound_tcp6_ports).toEqual([443, 8443]);
    expect(withV6.ep_v6_sha3).toMatch(/^[0-9a-f]{64}$/);
    expect(endpointFirewallHash(withV6)).not.toBe(endpointFirewallHash(norm));
  });

  it("first-run: bars IPv6 in UI + API (HTTP 400) when absent; when detected requires parallel AAAA + _elysiumx2-pqc-v6 and binds IPv6", async () => {
    // --- Absent ---
    const dirA = makeTempDir("elysiumx2-v201-nov6-");
    const wizA = await startWizardDaemon({
      stateDir: path.join(dirA, "state"), host: "127.0.0.1", port: 0,
      networkInterfaces: NO_V6_IFACES, aaaaLookupFn: async () => [],
    });
    try {
      const disc = JSON.parse((await wizardRequest(wizA.port, "/api/discover?domain=nov6.example.test", { token: wizA.token })).body);
      expect(disc.ipv6Status.detected).toBe(false);
      const html = (await wizardRequest(wizA.port, "/?token=" + wizA.token)).body;
      expect(html).toContain("No IPv6 detected on this server/domain — ensure IPv6 and an AAAA record are running before attempting to add IPv6 authorization.");
      expect(html).toContain('id="ipv6EnableToggle" onchange="onIpv6Toggle()" disabled');
      expect(html).toContain("toggle.disabled = !status.detected");

      for (const extra of [{ enableIpv6: true }, { boundIpv6: ["2001:db8::10"] }, { boundIps: ["203.0.113.10", "2001:db8::10"] }]) {
        const rej = await wizardRequest(wizA.port, "/api/prepare-dns", {
          method: "POST", token: wizA.token,
          body: { rootDomain: "nov6.example.test", boundIps: ["203.0.113.10"], boundPorts: [80, 443], ...extra },
        });
        expect(rej.status).toBe(400);
        expect(JSON.parse(rej.body).error).toBe(IPV6_NOT_DETECTED_MESSAGE);
      }
      // IPv4-only still works
      const ok = await wizardRequest(wizA.port, "/api/prepare-dns", {
        method: "POST", token: wizA.token, body: { rootDomain: "nov6.example.test", boundIps: ["203.0.113.10"], boundPorts: [80, 443] },
      });
      expect(ok.status).toBe(200);
      expect(JSON.parse(ok.body).ipv6Enabled).toBe(false);
    } finally {
      await wizA.scrubAndClose("test cleanup");
    }

    // --- Detected: parallel IPv6 ---
    const dirB = makeTempDir("elysiumx2-v201-v6-");
    const stateDir = path.join(dirB, "state");
    const txtMap: Record<string, string[]> = {};
    let aaaaPropagated = false;
    const wizB = await startWizardDaemon({
      stateDir, host: "127.0.0.1", port: 0,
      networkInterfaces: V6_IFACES,
      aaaaLookupFn: async () => ["2001:db8:1234::10"],
      aaaaResolverLookupFn: async () => (aaaaPropagated ? ["2001:db8:1234::10"] : []),
      dnsLookupFn: async (_ip, host) => txtMap[host] ?? [],
    });
    try {
      const disc = JSON.parse((await wizardRequest(wizB.port, "/api/discover?domain=v6.example.test", { token: wizB.token })).body);
      expect(disc.ipv6Status.detected).toBe(true);
      const prep = await wizardRequest(wizB.port, "/api/prepare-dns", {
        method: "POST", token: wizB.token,
        body: {
          mode: "standalone", rootDomain: "v6.example.test", allowedHosts: ["v6.example.test"],
          boundIps: ["203.0.113.10"], boundPorts: [80, 443], enableIpv6: true,
          boundIpv6: ["2001:db8:1234::10"], boundTcp6Ports: [80, 443], transport: "unix",
          transportValue: path.join(dirB, "rt.sock"),
        },
      });
      expect(prep.status).toBe(200);
      const pd = JSON.parse(prep.body);
      expect(pd.ipv6Enabled).toBe(true);
      expect(pd.gate2Ipv6Host).toBe("_elysiumx2-pqc-v6.v6.example.test");
      expect(pd.gate2Ipv6Record).toContain("v=elysiumx2-pqc-v2-ipv6; ipv6_sha3=");
      expect(pd.gate2Ipv6Record).toContain("tcp6_ports=80,443");
      expect(pd.gate2Ipv6Links.mxToolbox).toContain("mxtoolbox.com");
      expect(pd.aaaaLinks.mxToolbox).toContain("aaaa");
      expect(pd.endpointFirewall.bound_ipv6).toEqual(["2001:0db8:1234:0000:0000:0000:0000:0010"]);
      expect(pd.endpointFirewall.ep_v6_sha3).toMatch(/^[0-9a-f]{64}$/);

      txtMap[pd.gate1Host] = ["v=elysiumx2-verify-v2; token=" + pd.verifyToken];
      txtMap[pd.gate2Host] = ["v=elysiumx2-pqc-v2; child_dsa_sha3=" + pd.childDsaSha3 + "; ep_sha3=" + pd.epSha3];
      const check = async () => JSON.parse((await wizardRequest(wizB.port, "/api/dns-check", { method: "POST", token: wizB.token, body: {} })).body);
      let c = await check();
      expect(c.gate1Passed && c.gate2Passed).toBe(true);
      expect(c.ipv6Required).toBe(true);
      expect(c.allPassed).toBe(false); // AAAA + v6 TXT still missing -> Next stays locked
      expect((await wizardRequest(wizB.port, "/api/issue", { method: "POST", token: wizB.token, body: {} })).status).toBe(403);

      aaaaPropagated = true;
      c = await check();
      expect(c.ipv6.aaaaPassed).toBe(true);
      expect(c.ipv6.txtV6Passed).toBe(false);
      expect(c.allPassed).toBe(false);

      txtMap[pd.gate2Ipv6Host] = [
        "v=elysiumx2-pqc-v2-ipv6; ipv6_sha3=" + pd.endpointFirewall.ep_v6_sha3 + "; tcp6_ports=80,443; child_dsa_sha3=" + pd.childDsaSha3,
      ];
      c = await check();
      expect(c.ipv6.passed).toBe(true);
      expect(c.allPassed).toBe(true);

      const issue = await wizardRequest(wizB.port, "/api/issue", { method: "POST", token: wizB.token, body: {} });
      expect(issue.status).toBe(200);
      const delegation = JSON.parse(fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8")) as ChildDelegation;
      expect(delegation.endpoint_firewall?.bound_ipv6).toEqual(["2001:0db8:1234:0000:0000:0000:0000:0010"]);
      expect(delegation.endpoint_firewall?.bound_tcp6_ports).toEqual([80, 443]);
      expect(delegation.endpoint_firewall?.ep_v6_sha3).toBe(pd.endpointFirewall.ep_v6_sha3);
      const cfg = JSON.parse(fs.readFileSync(path.join(stateDir, "wrapper.json"), "utf8"));
      const leaf = fs.readFileSync(cfg.certPath, "utf8");
      expect(verifyChildDelegation(delegation, spkiFromCertificate(leaf), Date.now(), {
        trustedParentSpki: new Uint8Array(Buffer.from(delegation.parent_root_spki!, "base64")),
      }).valid).toBe(true);

      // Live responder enforces the parallel IPv6 certificate-firewall
      const sock = path.join(dirB, "live.sock");
      const server = await startWrapperServer({ ...cfg, socketPath: sock, tlsMode: false });
      try {
        const zk = async (endpoint_ip: string, endpoint_port: number) => {
          return unixPost(sock, "/.well-known/elysiumx2-pqc/zk-challenge", {
            sid: "00".repeat(16), challenge: "11".repeat(16), endpoint_ip, endpoint_port, endpoint_host: "v6.example.test",
          });
        };
        expect((await zk("2001:db8:1234::10", 443)).status).toBe(200);
        expect((await zk("2001:db8:1234::99", 443)).status).toBe(403);
        expect((await zk("203.0.113.10", 443)).status).toBe(200);
        expect((await zk("198.51.100.7", 443)).status).toBe(403);
      } finally {
        await server.close();
      }
    } finally {
      await wizB.scrubAndClose("test cleanup");
    }
  });

  it("verifies AAAA mismatch fails the parallel IPv6 gate", async () => {
    const r = await checkIpv6ParallelVerification({
      rootDomain: "v6.example.test", boundIpv6: ["2001:db8::10"], tcp6Ports: [443], ipv6Sha3: "ab".repeat(32),
      childDsaSha3: "cd".repeat(32),
      aaaaLookupFn: async () => ["2001:db8::20"],
      lookupFn: async () => ["v=elysiumx2-pqc-v2-ipv6; ipv6_sha3=" + "ab".repeat(32) + "; child_dsa_sha3=" + "cd".repeat(32)],
    });
    expect(r.aaaaPassed).toBe(false);
    expect(r.txtV6Passed).toBe(true);
    expect(r.passed).toBe(false);
  });

  it("modify mode: authenticating the uploaded .py opens the Modify Actions Panel; actions re-sign, IPv6 barred when absent, live responder updates", async () => {
    const dir = makeTempDir("elysiumx2-v201-mod-");
    const stateDir = path.join(dir, "state");
    const certPath = makeCert(dir, "mod.example.test");
    const policy: EndpointFirewallPolicy = {
      root_domain: "mod.example.test", allowed_hosts: ["mod.example.test"], bound_ips: ["203.0.113.10"], bound_ports: [80, 443],
      scope: "SESSION_AUTH_ONLY",
    };
    const bundle = generateParentBundle({ rootDomain: "mod.example.test", endpointFirewall: policy, outputDir: dir });
    generateWrapArtifacts({
      certPath, standaloneParentKeyPem: bundle.parentKeyPem, domain: "mod.example.test",
      upstreamUrl: "http://127.0.0.1:80", listenHost: "127.0.0.1", listenPort: 41943,
      socketPath: path.join(dir, "live.sock"), endpointFirewall: policy, stateDir, kemSuite: "ML-KEM-1024",
    });
    const usbCopy = fs.readFileSync(bundle.filePath, "utf8");

    // Start the live Unix-socket responder before modification
    const cfg = JSON.parse(fs.readFileSync(path.join(stateDir, "wrapper.json"), "utf8"));
    const liveSock = path.join(dir, "responder.sock");
    const live = await startWrapperServer({ ...cfg, socketPath: liveSock, tlsMode: false });

    const wiz = await startWizardDaemon({
      stateDir, host: "127.0.0.1", uploadDir: path.join(dir, "upload"),
      networkInterfaces: NO_V6_IFACES, aaaaLookupFn: async () => [],
    });
    try {
      expect(wiz.mode).toBe("modify");
      const html = (await wizardRequest(wiz.port, "/?token=" + wiz.token)).body;
      for (const label of ["Add / Edit IPv4 Addresses", "Add / Edit Subdomains / URLs", "Add / Edit IPv6 Authorization",
        "Add / Edit Authorized Ports (incl. RPC)", "Rotate Tier-2 Child Certificate"]) {
        expect(html).toContain(label);
      }
      expect(html).toContain('id="modifyActionsPanel"');

      // Applying actions before authentication is rejected
      const early = await wizardRequest(wiz.port, "/api/modify/apply-action", { method: "POST", token: wiz.token, body: { action: "rotate" } });
      expect(early.status).toBe(403);

      const auth = await wizardRequest(wiz.port, "/api/modify/upload-sign", {
        method: "POST", token: wiz.token, body: { filename: bundle.filename, content: usbCopy },
      });
      expect(auth.status).toBe(200);
      const authData = JSON.parse(auth.body);
      expect(authData.authenticated).toBe(true);
      expect(authData.nextStep).toBe("modify-actions");
      expect(authData.actions.map((a: { id: string }) => a.id)).toEqual(["ipv4", "subdomains", "ipv6", "ports", "rotate"]);
      expect(authData.actions.find((a: { id: string }) => a.id === "ipv6").disabled).toBe(true);
      expect(wiz.isClosed()).toBe(false); // daemon stays up for the actions panel
      expect(fs.existsSync(path.join(dir, "upload", bundle.filename))).toBe(false); // uploaded .py shredded from disk

      const apply = async (body: Record<string, unknown>) => {
        const r = await wizardRequest(wiz.port, "/api/modify/apply-action", { method: "POST", token: wiz.token, body });
        return { status: r.status, data: JSON.parse(r.body) };
      };
      const v4 = await apply({ action: "ipv4", boundIps: ["203.0.113.10", "198.51.100.20"] });
      expect(v4.status).toBe(200);
      expect(v4.data.endpointFirewall.bound_ips).toEqual(["198.51.100.20", "203.0.113.10"]);

      const sub = await apply({ action: "subdomains", allowedHosts: ["mod.example.test", "api.mod.example.test"] });
      expect(sub.status).toBe(200);
      expect(sub.data.endpointFirewall.allowed_hosts).toContain("api.mod.example.test");

      const ports = await apply({ action: "ports", boundPorts: [80, 443, 50051] });
      expect(ports.status).toBe(200);
      expect(ports.data.endpointFirewall.bound_ports).toEqual([80, 443, 50051]);

      const v6 = await apply({ action: "ipv6", boundIpv6: ["2001:db8::10"] });
      expect(v6.status).toBe(400);
      expect(v6.data.error).toBe(IPV6_NOT_DETECTED_MESSAGE);

      const before = JSON.parse(fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8")) as ChildDelegation;
      await new Promise((r) => setTimeout(r, 20));
      const rot = await apply({ action: "rotate" });
      expect(rot.status).toBe(200);
      const after = JSON.parse(fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8")) as ChildDelegation;
      expect(after.endpoint_firewall?.allowed_hosts).toContain("api.mod.example.test");
      expect(after.endpoint_firewall?.bound_ports).toEqual([80, 443, 50051]);
      expect(after.parent_delegation_sig).toBeTruthy();
      expect(rot.data.dnsAnchorRecord).toContain("_elysiumx2-pqc.mod.example.test");
      expect(fs.readFileSync(path.join(stateDir, "dns-anchor.txt"), "utf8")).toContain("_elysiumx2-pqc.mod.example.test");
      void before;

      // Live responder picked up the re-signed delegation
      const disc = await unixGet(liveSock, "/.well-known/elysiumx2-pqc");
      const discJson = JSON.parse(disc.body);
      expect(discJson.endpoint_firewall.allowed_hosts).toContain("api.mod.example.test");
      const blocked = await unixPost(liveSock, "/.well-known/elysiumx2-pqc/zk-challenge", {
        sid: "00".repeat(16), challenge: "11".repeat(16), endpoint_ip: "192.0.2.55", endpoint_port: 443, endpoint_host: "mod.example.test",
      });
      expect(blocked.status).toBe(403);
      const allowed = await unixPost(liveSock, "/.well-known/elysiumx2-pqc/zk-challenge", {
        sid: "00".repeat(16), challenge: "11".repeat(16), endpoint_ip: "198.51.100.20", endpoint_port: 443, endpoint_host: "api.mod.example.test",
      });
      expect(allowed.status).toBe(200);

      const fin = await wizardRequest(wiz.port, "/api/modify/finish", { method: "POST", token: wiz.token, body: {} });
      expect(fin.status).toBe(200);
      await new Promise((r) => setTimeout(r, 150));
      expect(wiz.isClosed()).toBe(true);
    } finally {
      await wiz.scrubAndClose("test cleanup");
      await live.close();
    }
  });

  it("modify mode with IPv6 detected: IPv6 action binds bound_ipv6 + tcp6 and emits _elysiumx2-pqc-v6 anchor; python .py signer preserves IPv6 fields", async () => {
    const dir = makeTempDir("elysiumx2-v201-modv6-");
    const stateDir = path.join(dir, "state");
    const certPath = makeCert(dir, "mod6.example.test");
    const policy: EndpointFirewallPolicy = {
      root_domain: "mod6.example.test", allowed_hosts: ["mod6.example.test"], bound_ips: ["203.0.113.10"], bound_ports: [80, 443],
      scope: "SESSION_AUTH_ONLY",
    };
    const bundle = generateParentBundle({ rootDomain: "mod6.example.test", endpointFirewall: policy, outputDir: dir });
    generateWrapArtifacts({
      certPath, standaloneParentKeyPem: bundle.parentKeyPem, domain: "mod6.example.test",
      upstreamUrl: "http://127.0.0.1:80", listenHost: "127.0.0.1", listenPort: 41943,
      endpointFirewall: policy, stateDir, kemSuite: "ML-KEM-1024",
    });
    const wiz = await startWizardDaemon({
      stateDir, host: "127.0.0.1", uploadDir: path.join(dir, "upload"),
      networkInterfaces: V6_IFACES, aaaaLookupFn: async () => ["2001:db8:1234::10"],
    });
    try {
      const auth = JSON.parse((await wizardRequest(wiz.port, "/api/modify/upload-sign", {
        method: "POST", token: wiz.token, body: { filename: bundle.filename, content: fs.readFileSync(bundle.filePath, "utf8") },
      })).body);
      expect(auth.ipv6Status.detected).toBe(true);
      expect(auth.actions.find((a: { id: string }) => a.id === "ipv6").disabled).toBe(false);
      const r = await wizardRequest(wiz.port, "/api/modify/apply-action", {
        method: "POST", token: wiz.token, body: { action: "ipv6", boundIpv6: ["2001:db8:1234::10"], boundTcp6Ports: [443] },
      });
      expect(r.status).toBe(200);
      const data = JSON.parse(r.body);
      expect(data.endpointFirewall.bound_ipv6).toEqual(["2001:0db8:1234:0000:0000:0000:0000:0010"]);
      expect(data.endpointFirewall.bound_tcp6_ports).toEqual([443]);
      expect(data.dnsAnchorRecordV6).toContain("_elysiumx2-pqc-v6.mod6.example.test");

      // Air-gapped path: unsigned request carries IPv6 fields, offline python signer keeps them identical
      const un = JSON.parse((await wizardRequest(wiz.port, "/api/modify/unsigned-request", {
        method: "POST", token: wiz.token, body: { boundIps: ["203.0.113.10"], enableIpv6: true },
      })).body);
      expect(un.unsignedDelegation.endpoint_firewall.bound_ipv6.length).toBe(1);
      const signed = JSON.parse(execFileSync("python3", [bundle.filePath, "sign"], {
        input: JSON.stringify(un.unsignedDelegation), encoding: "utf8",
      })) as ChildDelegation;
      expect(signed.endpoint_firewall?.ep_v6_sha3).toBe(un.unsignedDelegation.endpoint_firewall.ep_v6_sha3);
      expect(signed.ep_sha3).toBe(endpointFirewallHash(signed.endpoint_firewall!));
      const leaf = fs.readFileSync(certPath, "utf8");
      expect(verifyChildDelegation(signed, spkiFromCertificate(leaf), Date.now(), {
        trustedParentSpki: new Uint8Array(Buffer.from(signed.parent_root_spki!, "base64")),
      }).valid).toBe(true);
    } finally {
      await wiz.scrubAndClose("test cleanup");
    }
  });
});

import http from "node:http";
function unixGet(socketPath: string, p: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath, path: p, method: "GET" }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end();
  });
}
function unixPost(socketPath: string, p: string, body: unknown): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const req = http.request({ socketPath, path: p, method: "POST", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(payload) } }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.write(payload);
    req.end();
  });
}
